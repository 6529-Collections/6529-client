//! Live operation: the delivery service's WebSocket hints, decoded by the
//! core, carried by the transport crate's `LegacyAdapter` and fed to
//! `Engine::hint`, drive every sync. Nothing here calls `sync`, `on_wake` or
//! `maintain`; polling is off unless a test is about polling.

mod support;

use client_core::transport::{Inbound, Transport as FrameSource, decode_frame};
use client_e2ee::live::{POLL_IDLE_MS, POLL_OPEN_MS, WAKE_DEBOUNCE_MS};
use client_e2ee::records::{ConversationKind, GroupStatus, MessageKind};
use client_e2ee::{Engine, EngineStatus, Wake};
use client_transport::legacy::{LegacyAdapter, LegacyRest, LegacySocket};
use client_transport::model::{Filter, Tagged};
use client_transport::ports::Transport;
use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::*;

struct NoRest;

impl client_core::api::Api for NoRest {
    fn wave_drops(
        &self,
        _: &str,
        _: client_core::api::Page,
    ) -> Result<Vec<client_core::api::DropRecord>, client_core::api::ApiError> {
        Ok(Vec::new())
    }
    fn create_drop(
        &self,
        _: &serde_json::Value,
    ) -> Result<client_core::api::DropRecord, client_core::api::ApiError> {
        unreachable!()
    }
    fn signed_events(&self, _: &str) -> Result<serde_json::Value, client_core::api::ApiError> {
        unreachable!()
    }
    fn session_nonce(
        &self,
        _: &str,
    ) -> Result<client_core::api::Nonce, client_core::api::ApiError> {
        unreachable!()
    }
    fn session_login(
        &self,
        _: &str,
        _: &client_core::api::Nonce,
        _: &str,
    ) -> Result<client_core::api::Session, client_core::api::ApiError> {
        unreachable!()
    }
}

impl LegacyRest for NoRest {
    fn send(
        &self,
        _: &str,
        _: &str,
        _: &serde_json::Value,
    ) -> Result<serde_json::Value, client_core::api::ApiError> {
        unreachable!()
    }
}

/// One profile's app socket: plays back what the fake service sent it.
struct Socket(Arc<Mutex<VecDeque<Inbound>>>);

impl FrameSource for Socket {
    fn subscribe(&mut self, _: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn next(&mut self, t: Duration) -> Result<Option<Inbound>, String> {
        let got = self.0.lock().unwrap().pop_front();
        if got.is_none() {
            std::thread::sleep(t.min(Duration::from_millis(2)));
        }
        Ok(got)
    }
}

impl LegacySocket for Socket {
    fn send_typing(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn kill(&mut self) {}
    fn is_connected(&self) -> bool {
        true
    }
}

/// A device with its own app socket and an `Inbox` subscription on it.
struct LiveDevice {
    d: Device,
    frames: Arc<Mutex<VecDeque<Inbound>>>,
    _adapter: LegacyAdapter,
    rx: mpsc::Receiver<Tagged>,
    /// Frames of the service's log already played to this socket.
    read: usize,
    in_flight: usize,
    /// Frames to lose, as a socket that is down would.
    lose: bool,
}

impl LiveDevice {
    fn new(w: &World, d: Device) -> LiveDevice {
        let frames = Arc::new(Mutex::new(VecDeque::new()));
        let adapter = LegacyAdapter::start(
            "legacy:fake".into(),
            Arc::new(NoRest),
            Box::new(Socket(frames.clone())),
        );
        let (tx, rx) = mpsc::channel();
        adapter
            .subscribe(Filter::Inbox(String::new()), None, tx)
            .unwrap();
        let read = w.ds.state.lock().unwrap().groups.frames.len();
        LiveDevice {
            d,
            frames,
            _adapter: adapter,
            rx,
            read,
            in_flight: 0,
            lose: false,
        }
    }

    fn engine(&mut self) -> &mut Engine {
        &mut self.d.engine
    }

    /// Plays the frames the service sent this profile to the socket, waits
    /// for the adapter to deliver them, and hints the engine. Returns how
    /// many signals arrived.
    fn pump(&mut self, w: &World) -> usize {
        let new: Vec<String> = {
            let s = w.ds.state.lock().unwrap();
            let out = s.groups.frames[self.read..]
                .iter()
                .filter(|(p, _)| *p == self.d.profile)
                .map(|(_, f)| f.clone())
                .collect();
            self.read = s.groups.frames.len();
            out
        };
        if !self.lose {
            let mut q = self.frames.lock().unwrap();
            for f in new {
                for ev in decode_frame(&f) {
                    q.push_back(ev);
                    self.in_flight += 1;
                }
            }
        }
        let mut n = 0;
        while self.in_flight > 0 {
            let t = self
                .rx
                .recv_timeout(Duration::from_secs(5))
                .expect("the adapter delivers every frame");
            self.in_flight -= 1;
            n += 1;
            let wake = Wake::from_signal(&t.signal).expect("an E2EE hint or a resync");
            self.d.engine.hint(wake).unwrap();
        }
        n
    }
}

/// Plays hints and runs due work until the world is quiet, moving the clock
/// to the next due task. Never syncs on its own.
fn run_live(w: &World, devices: &mut [&mut LiveDevice]) {
    for _ in 0..200 {
        let mut signals = 0;
        for d in devices.iter_mut() {
            signals += d.pump(w);
        }
        let next = devices.iter().filter_map(|d| d.d.engine.next_due()).min();
        match next {
            None if signals == 0 => return,
            None => {}
            Some(at) => {
                let now = w.clock.now();
                if at > now {
                    w.clock.advance(at - now);
                }
                for d in devices.iter_mut() {
                    d.engine().run_due().unwrap();
                }
            }
        }
    }
    panic!("the world did not go quiet");
}

fn ready(w: &World, keys: &StateKeyFactory, user: &User, name: &str, polling: bool) -> LiveDevice {
    let mut d = w.device(user, name, keys);
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    d.engine.start_background(polling);
    LiveDevice::new(w, d)
}

fn texts(e: &Engine, g: &str) -> Vec<String> {
    e.messages(g)
        .into_iter()
        .filter(|m| m.kind == MessageKind::Message && !m.undecryptable && !m.deleted)
        .map(|m| m.text)
        .collect()
}

fn members(e: &Engine, g: &str) -> usize {
    e.conversation(g)
        .map_or(0, |c| c.members.values().map(Vec::len).sum())
}

#[test]
fn hints_alone_carry_messages_adds_removals_and_updates() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1", false);
    let mut b = ready(&w, &keys, &bob, "b1", false);
    let g = a
        .engine()
        .create_conversation(&["bob".into()], ConversationKind::Group, Some("live"))
        .unwrap();
    // The Welcome hint brings bob in.
    run_live(&w, &mut [&mut a, &mut b]);
    assert_eq!(
        b.engine().conversation(&g).map(|c| c.status),
        Some(GroupStatus::Active)
    );
    // Messages both ways, by group-event hints.
    a.engine().send(&g, "from alice", &[], None).unwrap();
    run_live(&w, &mut [&mut a, &mut b]);
    assert_eq!(texts(&b.d.engine, &g), ["from alice"]);
    b.engine().send(&g, "from bob", &[], None).unwrap();
    run_live(&w, &mut [&mut a, &mut b]);
    assert_eq!(texts(&a.d.engine, &g), ["from alice", "from bob"]);

    // A new device of bob's: the device hint gets it added (bob adds his
    // own devices at once), and its Welcome hint brings it in.
    let mut b2 = ready(&w, &keys, &bob, "b2", false);
    run_live(&w, &mut [&mut a, &mut b, &mut b2]);
    assert_eq!(members(&a.d.engine, &g), 3);
    assert_eq!(
        b2.engine().conversation(&g).map(|c| c.status),
        Some(GroupStatus::Active)
    );
    a.engine().send(&g, "three devices", &[], None).unwrap();
    run_live(&w, &mut [&mut a, &mut b, &mut b2]);
    assert_eq!(texts(&b2.d.engine, &g), ["three devices"]);

    // An update: alice renames, bob's devices follow.
    a.engine().rename(&g, "renamed live").unwrap();
    run_live(&w, &mut [&mut a, &mut b, &mut b2]);
    for e in [&b.d.engine, &b2.d.engine] {
        assert_eq!(
            e.conversation(&g).and_then(|c| c.name).as_deref(),
            Some("renamed live")
        );
    }

    // A removal: bob revokes his second device; the revoke hint makes a
    // member commit its removal.
    let b2_key = b2.engine().device_key().unwrap().to_string();
    b.engine().revoke_device(&b2_key).unwrap();
    run_live(&w, &mut [&mut a, &mut b, &mut b2]);
    assert_eq!(members(&a.d.engine, &g), 2);
    b.engine().send(&g, "two devices again", &[], None).unwrap();
    run_live(&w, &mut [&mut a, &mut b]);
    assert_eq!(
        texts(&a.d.engine, &g),
        [
            "from alice",
            "from bob",
            "three devices",
            "two devices again"
        ]
    );
    // Every device agrees, and nothing polled.
    let (ca, cb) = (
        a.d.engine.conversation(&g).unwrap(),
        b.d.engine.conversation(&g).unwrap(),
    );
    assert_eq!((ca.epoch, &ca.safety_code), (cb.epoch, &cb.safety_code));
    for d in [&a, &b] {
        let s = d.d.engine.live_stats();
        assert_eq!(s.polls, 0);
        assert!(s.hints > 0);
    }
}

#[test]
fn a_burst_of_hints_for_one_group_is_one_catch_up() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1", false);
    let mut b = ready(&w, &keys, &bob, "b1", false);
    let g = a
        .engine()
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    run_live(&w, &mut [&mut a, &mut b]);
    // What one hint costs: one catch-up.
    a.engine().send(&g, "zero", &[], None).unwrap();
    let logs = w.ds.count("e2ee/groups/:g/log");
    assert_eq!(b.pump(&w), 1);
    w.clock.advance(WAKE_DEBOUNCE_MS);
    b.engine().run_due().unwrap();
    let one = w.ds.count("e2ee/groups/:g/log") - logs;
    for text in ["one", "two", "three"] {
        a.engine().send(&g, text, &[], None).unwrap();
    }
    assert_eq!(b.pump(&w), 3, "three hints");
    let logs = w.ds.count("e2ee/groups/:g/log");
    // The first hint armed the 50 ms timer; the others joined it.
    assert_eq!(
        b.engine().next_due(),
        Some(w.clock.now() + WAKE_DEBOUNCE_MS)
    );
    w.clock.advance(WAKE_DEBOUNCE_MS);
    b.engine().run_due().unwrap();
    assert_eq!(texts(&b.d.engine, &g), ["zero", "one", "two", "three"]);
    assert_eq!(w.ds.count("e2ee/groups/:g/log") - logs, one, "one catch-up");
}

#[test]
fn a_resync_recovers_hints_lost_while_the_socket_was_down() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1", false);
    let mut b = ready(&w, &keys, &bob, "b1", false);
    let g = a
        .engine()
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    run_live(&w, &mut [&mut a, &mut b]);
    b.lose = true;
    a.engine()
        .send(&g, "while you were away", &[], None)
        .unwrap();
    run_live(&w, &mut [&mut a, &mut b]);
    assert!(texts(&b.d.engine, &g).is_empty(), "the hint was lost");
    // The socket comes back: the adapter signals a resync.
    b.lose = false;
    b.frames.lock().unwrap().push_back(Inbound::Reconnected);
    b.in_flight += 1;
    run_live(&w, &mut [&mut a, &mut b]);
    assert_eq!(texts(&b.d.engine, &g), ["while you were away"]);
    assert_eq!(b.d.engine.live_stats().resyncs, 1);
}

#[test]
fn polling_follows_the_web_cadence() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1", true);
    let mut b = ready(&w, &keys, &bob, "b1", true);
    // Idle: every 30 s.
    assert_eq!(b.engine().next_due(), Some(w.clock.now() + POLL_IDLE_MS));
    let g = a
        .engine()
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    // Bob misses the Welcome hint; his idle poll finds it.
    b.lose = true;
    b.pump(&w);
    w.clock.advance(POLL_IDLE_MS);
    b.engine().run_due().unwrap();
    assert_eq!(b.d.engine.live_stats().polls, 1);
    assert_eq!(
        b.engine().conversation(&g).map(|c| c.status),
        Some(GroupStatus::Active)
    );
    // An open conversation on a quiet socket: every 5 s.
    w.clock.advance(61_000);
    b.engine().set_open_conversation(Some(&g)).unwrap();
    assert_eq!(b.engine().next_due(), Some(w.clock.now() + POLL_OPEN_MS));
    a.engine().send(&g, "polled", &[], None).unwrap();
    b.pump(&w);
    w.clock.advance(POLL_OPEN_MS);
    b.engine().run_due().unwrap();
    assert_eq!(texts(&b.d.engine, &g), ["polled"]);
    // Hints arriving again: back to 30 s after the next poll.
    b.lose = false;
    a.engine().send(&g, "hinted", &[], None).unwrap();
    b.pump(&w);
    w.clock.advance(POLL_OPEN_MS);
    b.engine().run_due().unwrap();
    assert_eq!(texts(&b.d.engine, &g), ["polled", "hinted"]);
    assert_eq!(b.engine().next_due(), Some(w.clock.now() + POLL_IDLE_MS));
    // Stopped: no poll and no hints.
    b.engine().stop_background();
    assert_eq!(b.engine().next_due(), None);
    a.engine().send(&g, "ignored", &[], None).unwrap();
    b.pump(&w);
    assert_eq!(b.engine().next_due(), None);
}

#[test]
fn an_own_device_is_added_as_soon_as_its_key_packages_arrive() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1", false);
    let mut b = ready(&w, &keys, &bob, "b1", false);
    let g = a
        .engine()
        .create_conversation(&["bob".into()], ConversationKind::Group, Some("race"))
        .unwrap();
    run_live(&w, &mut [&mut a, &mut b]);
    // A new device registers, and its hint arrives before its KeyPackages.
    let mut b2 = ready(&w, &keys, &bob, "b2", false);
    let b2_key = b2.engine().device_key().unwrap().to_string();
    w.ds.state.lock().unwrap().withheld.insert(b2_key.clone());
    b.pump(&w);
    let t0 = w.clock.now();
    w.clock.advance(WAKE_DEBOUNCE_MS);
    b.engine().run_due().unwrap();
    assert_eq!(members(&b.d.engine, &g), 2, "nothing to claim yet");
    // The upload lands; bob's device tries again a second later, well
    // before alice's 8.4 delay (5 to 30 s) for other people's devices.
    w.ds.state.lock().unwrap().withheld.remove(&b2_key);
    let retry = b.engine().next_due().unwrap();
    assert_eq!(retry, w.clock.now() + 1_000);
    w.clock.advance(retry - w.clock.now());
    b.engine().run_due().unwrap();
    assert_eq!(members(&b.d.engine, &g), 3);
    assert!(w.clock.now() - t0 < 5_000);
    run_live(&w, &mut [&mut a, &mut b, &mut b2]);
    assert_eq!(
        b2.engine().conversation(&g).map(|c| c.status),
        Some(GroupStatus::Active)
    );
}
