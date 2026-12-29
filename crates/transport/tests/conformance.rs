//! The conformance suite on two offline harnesses:
//!
//! - two mock CRP relays carrying real signed events (verified by the
//!   manager through `client-events`);
//! - the `LegacyAdapter` itself, on a fake 6529.io that speaks the live frame
//!   contracts (`DROP_UPDATE` with `prev_serial_no`, reconnects, REST pages
//!   by serial), with two app sockets.
//!
//! The same suite runs against staging with `c6529 transport-conformance`.

use client_codec::{cjson, eth, event, grant, hex};
use client_core::api::{Api, ApiError, DropRecord, Nonce, Page as ApiPage, Session};
use client_core::store::StoreError;
use client_core::transport::{Inbound, Transport as FrameSource};
use client_events::verify::{GrantProof, SignedEvent};
use client_transport::conformance::{self, Harness, Outcome};
use client_transport::legacy::{LegacyAdapter, LegacyRest, LegacySocket};
use client_transport::manager::{Delivery, DeliveryManager};
use client_transport::mock::MockRelay;
use client_transport::model::*;
use client_transport::ports::{EventSink, RightsSource, StaticRights, SyncIndex, Transport};
use client_transport::sink::MemorySink;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WAVE: &str = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";

/// A fresh random key for one test run: these tests need no fixed vectors.
fn fresh_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).expect("OS randomness");
    k
}

/// Signs v1 POST events with throwaway keys, as a device would.
struct Device {
    grant: GrantProof,
    device: SigningKey,
    author: [u8; 20],
    seq: AtomicU64,
}

impl Device {
    fn new() -> Device {
        let wallet = k256::ecdsa::SigningKey::from_slice(&fresh_key()).unwrap();
        let author = eth::address_of(wallet.verifying_key());
        let device = SigningKey::from_bytes(&fresh_key());
        // App grants expire on a minute boundary.
        let minute = (now_ms() / 60_000) as i64 * 60;
        let app = grant::AppGrant {
            version: 1,
            wallet: author,
            device_key: device.verifying_key().to_bytes(),
            scopes: grant::DEFAULT_SCOPES.map(String::from).to_vec(),
            mls: None,
            issued_at_seconds: minute - 60,
            expires_at_seconds: minute + 86_400,
            origin: "6529 Desktop".into(),
        };
        let (sig, recid) = wallet.sign_prehash_recoverable(&app.digest());
        let mut sig65 = sig.to_bytes().to_vec();
        sig65.push(27 + recid.to_byte());
        Device {
            grant: GrantProof {
                id: hex::encode_0x(&app.digest()),
                message: app.message_text(),
                wallet_signature: hex::encode_0x(&sig65),
                chain_id: 1,
                wallet: eth::lower(&author),
                device_key: hex::encode_0x(&app.device_key),
                scopes: app.scopes.clone(),
                domain: "6529 Desktop".into(),
                expires_at: app.expires_at_seconds * 1000,
                revoked_at: None,
            },
            device,
            author,
            seq: AtomicU64::new(now_ms()),
        }
    }

    fn post(&self, text: &str) -> SignedEvent {
        let body = serde_json::json!({"wave_id": WAVE, "title": null, "drop_type": "CHAT",
            "parts": [{"content": text, "media": [], "quoted_drop": null}],
            "referenced_nfts": [], "mentioned_users": [], "metadata": [], "signature": null});
        let canonical = cjson::canonical_serde(&body, cjson::Mode::Js).unwrap();
        let (body_hash, body_size) = event::body_commitment(Some(&canonical));
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let fields = event::Fields {
            kind: 1,
            kind_version: 1,
            wave: WAVE.into(),
            author: self.author,
            key_type: 2,
            device_key: self.device.verifying_key().to_bytes(),
            auth_ref: hex::decode_fixed::<32>(&self.grant.id).unwrap(),
            seq,
            anchor: 0,
            claimed_time: seq,
            refs: vec![],
            body_hash,
            body_size,
        };
        let id = fields.event_id();
        SignedEvent {
            id: hex::encode_0x(&id),
            kind: 1,
            kind_version: 1,
            wave: WAVE.into(),
            author: eth::lower(&self.author),
            key_type: 2,
            device_key: hex::encode_0x(&fields.device_key),
            auth_ref: self.grant.id.clone(),
            seq,
            anchor: 0,
            claimed_time: seq,
            refs: vec![],
            body: Some(canonical),
            body_hash: hex::encode_0x(&body_hash),
            body_size,
            signature: hex::encode_0x(&self.device.sign(&id).to_bytes()),
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn key_of(e: &SignedEvent) -> DedupeKey {
    DedupeKey::Event(hex::decode_fixed::<32>(&e.id).unwrap())
}

fn print(name: &str, results: &[conformance::CaseResult]) {
    for r in results {
        println!("{name} {:<7} {:?} {}", r.name, r.outcome, r.detail);
    }
}

// ---------------------------------------------------------------- mock relays

struct MockHarness {
    relays: Vec<MockRelay>,
    device: Device,
    n: usize,
}

impl Harness for MockHarness {
    fn sources(&self) -> Vec<Arc<dyn Transport>> {
        self.relays
            .iter()
            .map(|r| Arc::new(r.clone()) as Arc<dyn Transport>)
            .collect()
    }
    fn rights(&self) -> Option<Arc<dyn RightsSource>> {
        Some(Arc::new(StaticRights {
            grants: vec![self.device.grant.clone()],
        }))
    }
    fn wave(&self) -> WaveRef {
        WAVE.into()
    }
    fn write(&mut self, n: usize) -> Result<Vec<(DedupeKey, Instant)>, String> {
        let mut out = Vec::new();
        for _ in 0..n {
            self.n += 1;
            let e = self.device.post(&format!("mock {}", self.n));
            let at = Instant::now();
            // The bridge feeds both relays.
            for r in &self.relays {
                r.ingest(e.clone(), Vec::new());
            }
            out.push((key_of(&e), at));
        }
        Ok(out)
    }
    fn lose_next(&mut self, i: usize, n: usize) -> bool {
        self.relays[i].lose_next(n);
        true
    }
    fn break_link(&mut self, i: usize) -> bool {
        self.relays[i].break_link();
        true
    }
    fn fail_publishes(&mut self, i: usize, n: usize) -> bool {
        self.relays[i].fail_next_publishes(n);
        true
    }
    fn signed_event(&mut self) -> Option<(SignedEvent, Option<DedupeKey>)> {
        self.n += 1;
        let e = self.device.post(&format!("published {}", self.n));
        let k = key_of(&e);
        Some((e, Some(k)))
    }
    fn patience(&self) -> Duration {
        Duration::from_secs(2)
    }
}

#[test]
fn mock_relays_pass_the_suite() {
    let mut h = MockHarness {
        relays: vec![MockRelay::new("a"), MockRelay::new("b")],
        device: Device::new(),
        n: 0,
    };
    let (results, sink) = conformance::run(&mut h, MemorySink::default(), 20);
    print("mock", &results);
    for r in &results {
        assert_eq!(r.outcome, Outcome::Pass, "{}: {}", r.name, r.detail);
    }
    // 20 + 6 + 5 + 4 writes and 1 publish, each stored once.
    assert_eq!(sink.event_count(WAVE), 36);
}

#[test]
fn a_forged_event_is_not_stored() {
    let relay = MockRelay::new("a");
    let device = Device::new();
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let mut m = client_transport::manager::DeliveryManager::new(
        vec![Arc::new(relay.clone()) as Arc<dyn Transport>],
        Some(rights),
        MemorySink::default(),
    );
    m.follow(WAVE).unwrap();
    let mut forged = device.post("real");
    forged.body = Some(forged.body.unwrap().replace("real", "fake"));
    relay.ingest(forged, Vec::new());
    relay.ingest(device.post("genuine"), Vec::new());
    let mut rejected = 0;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && m.sink.event_count(WAVE) < 1 {
        for d in m.poll(Duration::from_millis(100)) {
            if let client_transport::manager::Delivery::Rejected { reason, .. } = d {
                assert!(reason.contains("body"), "{reason}");
                rejected += 1;
            }
        }
    }
    assert_eq!((rejected, m.sink.event_count(WAVE)), (1, 1));
}

#[test]
fn a_cursor_too_old_resyncs_through_history() {
    let relay = MockRelay::new("a");
    relay.set_replay_max(2);
    let device = Device::new();
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let mut m = client_transport::manager::DeliveryManager::new(
        vec![Arc::new(relay.clone()) as Arc<dyn Transport>],
        Some(rights),
        MemorySink::default(),
    );
    m.follow(WAVE).unwrap();
    relay.ingest(device.post("one"), Vec::new());
    let _ = m.poll(Duration::from_millis(500));
    m.unfollow(WAVE);
    for i in 0..5 {
        relay.ingest(device.post(&format!("while away {i}")), Vec::new());
    }
    m.follow(WAVE).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && m.sink.event_count(WAVE) < 6 {
        let _ = m.poll(Duration::from_millis(100));
    }
    assert_eq!(m.sink.event_count(WAVE), 6);
    assert!(m.stats.resyncs >= 1);
}

/// A sink whose next `fail` writes fail, as when the disk is full.
#[derive(Default)]
struct FailingSink {
    inner: MemorySink,
    fail: usize,
}

impl FailingSink {
    fn write(&mut self) -> Result<(), StoreError> {
        if self.fail > 0 {
            self.fail -= 1;
            return Err(StoreError("disk full".into()));
        }
        Ok(())
    }
}

impl SyncIndex for FailingSink {
    fn events_in(&self, wave: &WaveRef, w: TimeWindow) -> Vec<(u64, client_events::EventId)> {
        self.inner.events_in(wave, w)
    }
    fn legacy_top(&self, wave: &WaveRef) -> Option<i64> {
        self.inner.legacy_top(wave)
    }
}

impl EventSink for FailingSink {
    fn put(&mut self, item: &Envelope) -> Result<bool, StoreError> {
        self.write()?;
        self.inner.put(item)
    }
    fn remove(&mut self, wave: &WaveRef, target: &ItemRef) -> Result<(), StoreError> {
        self.write()?;
        self.inner.remove(wave, target)
    }
    fn holds_legacy_serial(&self, wave: &WaveRef, serial: i64) -> bool {
        self.inner.holds_legacy_serial(wave, serial)
    }
}

fn failing(sources: Vec<Arc<dyn Transport>>, device: &Device) -> DeliveryManager<FailingSink> {
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let mut m = DeliveryManager::new(sources, Some(rights), FailingSink::default());
    m.follow(WAVE).unwrap();
    m
}

/// Polls for `d`, returning everything delivered.
fn poll_for(m: &mut DeliveryManager<FailingSink>, d: Duration) -> Vec<Delivery> {
    let end = Instant::now() + d;
    let mut out = Vec::new();
    while Instant::now() < end {
        out.extend(m.poll(Duration::from_millis(50)));
    }
    out
}

fn count(out: &[Delivery], f: impl Fn(&Delivery) -> bool) -> usize {
    out.iter().filter(|d| f(d)).count()
}

#[test]
fn a_copy_from_a_second_source_is_stored_after_a_failed_write() {
    let relays = [MockRelay::new("a"), MockRelay::new("b")];
    let device = Device::new();
    let sources = relays
        .iter()
        .map(|r| Arc::new(r.clone()) as Arc<dyn Transport>)
        .collect();
    let mut m = failing(sources, &device);
    m.sink.fail = 1;
    let e = device.post("kept");
    for r in &relays {
        r.ingest(e.clone(), Vec::new());
    }
    // Shorter than the first retry delay: the second copy is what saves it.
    let mut out = poll_for(&mut m, Duration::from_millis(500));
    assert_eq!(m.sink.inner.event_count(WAVE), 1);
    // The kept copy is dropped, not written again.
    out.extend(poll_for(&mut m, Duration::from_millis(1000)));
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 1);
    assert_eq!(count(&out, |d| matches!(d, Delivery::Duplicate { .. })), 0);
}

#[test]
fn a_failed_write_is_tried_again() {
    let relay = MockRelay::new("a");
    let device = Device::new();
    let mut m = failing(vec![Arc::new(relay.clone())], &device);
    m.sink.fail = 2;
    relay.ingest(device.post("kept"), Vec::new());
    let out = poll_for(&mut m, Duration::from_millis(500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Unsaved { .. })), 1);
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 0);
    // The second try fails too, without a second report; the third works.
    let out = poll_for(&mut m, Duration::from_millis(3500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Unsaved { .. })), 0);
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 1);
    assert_eq!(m.sink.inner.event_count(WAVE), 1);
}

#[test]
fn failed_updates_and_deletions_are_tried_again() {
    let h = LegacyHarness::new();
    let device = Device::new();
    let mut m = failing(vec![h.adapters[0].clone()], &device);
    let d = h.api.0.lock().unwrap().create("first");
    let _ = poll_for(&mut m, Duration::from_millis(300));
    assert_eq!(m.sink.inner.legacy_count(WAVE), 1);
    let push = |f: Inbound| {
        h.api.0.lock().unwrap().sockets[0]
            .lock()
            .unwrap()
            .push_back(f)
    };

    m.sink.fail = 1;
    let mut rated = d.clone();
    rated.json = rated.json.replace("first", "rated");
    push(Inbound::Drop {
        wave_id: WAVE.into(),
        drop: Box::new(rated.clone()),
        prev_serial: None,
    });
    let out = poll_for(&mut m, Duration::from_millis(1500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Updated { .. })), 1);
    assert_eq!(m.sink.inner.legacy[WAVE][&d.serial_no].json, rated.json);

    // A deletion that fails is applied later, and drops an unsaved copy.
    m.sink.fail = 2;
    let e = h
        .api
        .0
        .lock()
        .unwrap()
        .create("deleted before it was saved");
    push(Inbound::Deleted {
        wave_id: WAVE.into(),
        drop_id: e.id.clone(),
    });
    let out = poll_for(&mut m, Duration::from_millis(1500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Removed { .. })), 1);
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 0);
    assert_eq!(m.sink.inner.legacy_count(WAVE), 1);
}

// ------------------------------------------------- a fake 6529.io for legacy

#[derive(Default)]
struct Server {
    drops: Vec<DropRecord>,
    serial: i64,
    sockets: Vec<Arc<Mutex<VecDeque<Inbound>>>>,
}

impl Server {
    fn create(&mut self, content: &str) -> DropRecord {
        // Global serials: other waves take some, as on 6529.io.
        self.serial += 3;
        let prev = self.drops.last().map(|d| d.serial_no);
        let json = serde_json::json!({"id": format!("d{}", self.serial), "serial_no": self.serial,
            "created_at": now_ms(), "wave": {"id": WAVE}, "parts": [{"content": content}]});
        let d = DropRecord::from_api(WAVE, &json).unwrap();
        self.drops.push(d.clone());
        for s in &self.sockets {
            s.lock().unwrap().push_back(Inbound::Drop {
                wave_id: WAVE.into(),
                drop: Box::new(d.clone()),
                prev_serial: Some(prev),
            });
        }
        d
    }
}

#[derive(Clone, Default)]
struct FakeApi(Arc<Mutex<Server>>);

impl Api for FakeApi {
    fn wave_drops(&self, _: &str, page: ApiPage) -> Result<Vec<DropRecord>, ApiError> {
        let s = self.0.lock().unwrap();
        let mut v: Vec<DropRecord> = match page {
            ApiPage::Newest { limit } => {
                s.drops.iter().rev().take(limit as usize).cloned().collect()
            }
            ApiPage::Older { serial, limit } => s
                .drops
                .iter()
                .rev()
                .filter(|d| d.serial_no < serial)
                .take(limit as usize)
                .cloned()
                .collect(),
            ApiPage::Newer { serial, limit } => s
                .drops
                .iter()
                .filter(|d| d.serial_no > serial)
                .take(limit as usize)
                .cloned()
                .collect(),
        };
        v.sort_by_key(|d| d.serial_no);
        Ok(v)
    }
    fn create_drop(&self, _: &serde_json::Value) -> Result<DropRecord, ApiError> {
        unreachable!()
    }
    fn drop_by_id(&self, id: &str) -> Result<DropRecord, ApiError> {
        let s = self.0.lock().unwrap();
        s.drops
            .iter()
            .find(|d| d.id == id)
            .cloned()
            .ok_or(ApiError::Http {
                status: 404,
                body: String::new(),
            })
    }
    fn signed_events(&self, _: &str) -> Result<serde_json::Value, ApiError> {
        unreachable!()
    }
    fn session_nonce(&self, _: &str) -> Result<Nonce, ApiError> {
        unreachable!()
    }
    fn session_login(&self, _: &str, _: &Nonce, _: &str) -> Result<Session, ApiError> {
        unreachable!()
    }
}

impl LegacyRest for FakeApi {
    fn send(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        assert_eq!((method, path), ("POST", "/drops"));
        assert!(
            body["device_signature"]["signature"].is_string(),
            "the signature rides along"
        );
        let content = body["parts"][0]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let d = self.0.lock().unwrap().create(&content);
        Ok(serde_json::from_str(&d.json).unwrap())
    }
}

struct FakeSocket {
    inbox: Arc<Mutex<VecDeque<Inbound>>>,
    down_until: Option<Instant>,
}

impl FrameSource for FakeSocket {
    fn subscribe(&mut self, _: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn next(&mut self, timeout: Duration) -> Result<Option<Inbound>, String> {
        if let Some(t) = self.down_until {
            if Instant::now() < t {
                // Frames sent while down are lost, as on a dead socket.
                self.inbox.lock().unwrap().clear();
                std::thread::sleep(timeout.min(t - Instant::now()));
                return Ok(None);
            }
            self.down_until = None;
            return Ok(Some(Inbound::Reconnected));
        }
        let got = self.inbox.lock().unwrap().pop_front();
        if got.is_none() {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
        }
        Ok(got)
    }
}

impl LegacySocket for FakeSocket {
    fn send_typing(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn kill(&mut self) {
        self.down_until = Some(Instant::now() + Duration::from_millis(300));
    }
    fn is_connected(&self) -> bool {
        self.down_until.is_none()
    }
}

struct LegacyHarness {
    api: FakeApi,
    adapters: Vec<Arc<LegacyAdapter>>,
    device: Device,
    n: usize,
}

impl LegacyHarness {
    fn new() -> LegacyHarness {
        let api = FakeApi::default();
        let adapters = (0..2)
            .map(|i| {
                let inbox = Arc::new(Mutex::new(VecDeque::new()));
                api.0.lock().unwrap().sockets.push(inbox.clone());
                Arc::new(LegacyAdapter::start(
                    format!("legacy:fake-{i}"),
                    Arc::new(api.clone()),
                    Box::new(FakeSocket {
                        inbox,
                        down_until: None,
                    }),
                ))
            })
            .collect();
        LegacyHarness {
            api,
            adapters,
            device: Device::new(),
            n: 0,
        }
    }
}

impl Harness for LegacyHarness {
    fn sources(&self) -> Vec<Arc<dyn Transport>> {
        self.adapters
            .iter()
            .map(|a| a.clone() as Arc<dyn Transport>)
            .collect()
    }
    fn rights(&self) -> Option<Arc<dyn RightsSource>> {
        None
    }
    fn wave(&self) -> WaveRef {
        WAVE.into()
    }
    fn write(&mut self, n: usize) -> Result<Vec<(DedupeKey, Instant)>, String> {
        let mut out = Vec::new();
        for _ in 0..n {
            self.n += 1;
            let at = Instant::now();
            let d = self
                .api
                .0
                .lock()
                .unwrap()
                .create(&format!("legacy {}", self.n));
            out.push((DedupeKey::of_drop(&d), at));
        }
        Ok(out)
    }
    fn lose_next(&mut self, i: usize, n: usize) -> bool {
        self.adapters[i].drop_next_frames(n);
        true
    }
    fn break_link(&mut self, i: usize) -> bool {
        self.adapters[i].kill_link();
        std::thread::sleep(Duration::from_millis(50));
        true
    }
    fn fail_publishes(&mut self, i: usize, n: usize) -> bool {
        self.adapters[i].fail_next_publishes(n);
        true
    }
    fn signed_event(&mut self) -> Option<(SignedEvent, Option<DedupeKey>)> {
        self.n += 1;
        Some((self.device.post(&format!("published {}", self.n)), None))
    }
    fn patience(&self) -> Duration {
        Duration::from_secs(2)
    }
}

#[test]
fn the_legacy_adapter_passes_the_suite_on_a_fake_server() {
    let mut h = LegacyHarness::new();
    let (results, sink) = conformance::run(&mut h, MemorySink::default(), 20);
    print("legacy-fake", &results);
    for r in &results {
        assert_eq!(r.outcome, Outcome::Pass, "{}: {}", r.name, r.detail);
    }
    assert_eq!(sink.legacy_count(WAVE), h.api.0.lock().unwrap().drops.len());
    let stats = h.adapters[0].stats();
    assert!(stats.gaps >= 1, "{stats:?}");
    assert_eq!(stats.dropped_for_test, 3);
}

#[test]
fn legacy_refuses_a_second_live_wave_and_routes_typing() {
    let h = LegacyHarness::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let a = &h.adapters[0];
    a.subscribe(Filter::wave(WAVE), None, tx.clone()).unwrap();
    assert!(matches!(
        a.subscribe(Filter::wave("other"), None, tx.clone()),
        Err(TransportError::Unsupported(_))
    ));
    a.subscribe(Filter::Activity(vec![]), None, tx).unwrap();
    assert!(
        a.send_ephemeral(&WAVE.to_string(), EphemeralKind::Typing)
            .is_ok()
    );
    assert!(
        a.send_ephemeral(&"other".to_string(), EphemeralKind::Typing)
            .is_err()
    );
    assert_eq!(a.caps().max_live_waves, 1);
    assert!(matches!(
        a.fetch_body(&[0; 32]),
        Err(TransportError::Unsupported(_))
    ));
    drop(rx);
}
