//! Native-only adapter. Not an RPC, not available to web content.
//! The host binds a real OS tap and the verified, unlocked local main scene to
//! one selection. Revoke before changing scene, session, tap, account or origin.
pub mod scene;
use super::HttpApi;
use crate::wave_owner::{OwnerRead, WaveRead};
pub use crate::wave_reader::{Generation, Profile, Projection};
use crate::wave_reader::{Pending, Phase};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub enum Client {
    Native,
    Desktop,
}

/// Borrowed from the native owner, never reconstructed from a URL or web state.
pub struct Selection<'a> {
    /// Synchronous native predicates scoped to this immutable selection.
    pub trusted_scene: &'a (dyn Fn() -> bool + Sync),
    pub consume_consent: &'a (dyn Fn(Generation) -> bool + Sync),
    pub client: Client,
    pub viewer: Profile<'a>,
    pub retained: &'a [Profile<'a>],
    pub notification: u64,
    pub wave: &'a str,
    pub serial: Option<u64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    v: u8,
    address: String,
    profile_id: String,
    client_type: String,
    notification_id: u64,
    wave_id: String,
    serial_no: u64,
    challenge: String,
}

impl Receipt {
    fn matches(&self, s: &Selection<'_>, challenge: &str) -> bool {
        let kind = match s.client {
            Client::Native => "native",
            Client::Desktop => "desktop",
        };
        self.v == 1
            && self.challenge == challenge
            && self.client_type == kind
            && self.address.eq_ignore_ascii_case(s.viewer.address)
            && self.profile_id == s.viewer.id
            && self.wave_id == s.wave
            && self.notification_id == s.notification
            && (1..=9_007_199_254_740_991).contains(&self.serial_no)
            && s.serial.is_none_or(|v| v == self.serial_no)
    }
}

fn revision() -> Option<Generation> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).ok()?;
    (id != [0; 16]).then_some(id)
}

impl HttpApi {
    /// Synchronously invalidate the pending reader. Does not end a session,
    /// modify account persistence or interfere with sign-out recovery.
    pub fn revoke_reader(&self) {
        if let Ok(mut epoch) = self.reader_epoch.lock() {
            *epoch = Arc::new(());
        }
    }

    fn reader_current(&self, expected: &Arc<()>) -> bool {
        self.token
            .lock()
            .is_ok_and(|t| t.as_ref().is_some_and(|v| !v.is_empty()))
            && self
                .reader_epoch
                .lock()
                .is_ok_and(|v| Arc::ptr_eq(&v, expected))
    }

    // A separate, fixed-endpoint request. No shared URL input or redirect.
    fn receipt(&self, epoch: &Arc<()>, s: &Selection<'_>) -> Option<Receipt> {
        if !self.staging_native_client
            || self.base != super::Environment::Staging.api_base()
            || !matches!(s.client, Client::Native)
            || !(s.trusted_scene)()
            || !self.reader_current(epoch)
            || !(1..9_007_199_254_740_991).contains(&s.notification)
        {
            return None;
        }
        let challenge = format!("{:032x}", u128::from_be_bytes(revision()?));
        let body = self.fetch_reader_receipt(epoch, s, &challenge)?;
        let receipt: Receipt = serde_json::from_slice(&body).ok()?;
        ((s.trusted_scene)() && self.reader_current(epoch) && receipt.matches(s, &challenge))
            .then_some(receipt)
    }

    fn fetch_reader_receipt(
        &self,
        epoch: &Arc<()>,
        s: &Selection<'_>,
        challenge: &str,
    ) -> Option<Vec<u8>> {
        #[cfg(test)]
        if let Some(response) = self.reader_response {
            return Some(response(challenge));
        }
        let url = format!(
            "{}/auth/native-reader/{}?challenge={challenge}",
            self.base, s.notification
        );
        let req = self
            .headers(self.agent.get(&url), true)
            .header("cache-control", "no-store")
            .config()
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(6)))
            .build();
        if !self.reader_current(epoch) {
            return None;
        }
        let mut res = req.call().ok()?;
        if res.status().as_u16() != 200
            || !res
                .headers()
                .get("cache-control")?
                .to_str()
                .ok()?
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("no-store"))
        {
            return None;
        }
        res.body_mut().with_config().limit(4096).read_to_vec().ok()
    }

    /// Called once from the trusted native delivery handler on a blocking lane.
    /// Revoke on all rejected deliveries too. Never accept a renderer tap.
    pub fn prepare_reader<'a>(&'a self, selected: Selection<'a>) -> Option<Offer<'a>> {
        let epoch = {
            let mut slot = self.reader_epoch.lock().ok()?;
            *slot = Arc::new(());
            slot.clone()
        };
        self.offer_for_epoch(epoch, selected)
    }

    fn offer_for_epoch<'a>(&'a self, epoch: Arc<()>, selected: Selection<'a>) -> Option<Offer<'a>> {
        let receipt = self.receipt(&epoch, &selected)?;
        let mut pending = Pending::default();
        let generation = pending
            .offer(prove(&selected, Phase::Requested))?
            .generation;
        if !self.reader_current(&epoch) {
            return None;
        }
        Some(Offer {
            api: self,
            epoch,
            selected,
            pending,
            generation,
            serial: receipt.serial_no,
            started: Instant::now(),
        })
    }
}

// The endpoint verifies visibility, parent groups, direct non-DM status and
// DROP_CREATED before returning a receipt. Missing facts never reach this step.
fn prove<'a>(s: &Selection<'a>, phase: Phase) -> Option<crate::wave_reader::Observation<'a>> {
    let trusted = (s.trusted_scene)();
    let generation = revision()?;
    OwnerRead {
        generation,
        packaged_main_frame: trusted,
        foreground_unlocked: trusted,
        retained_direct_v2: s.retained,
        active: s.viewer,
        recipient: s.viewer,
        wave_id: s.wave,
        phase,
        response: Some(WaveRead {
            generation,
            viewer: s.viewer,
            id: s.wave,
            fresh_direct_visible_wave: true,
            subscribed_actions: &["DROP_CREATED"],
        }),
    }
    .observe()
}

/// Opaque, move-only and never serialized. The generation is local to this
/// HttpApi. A restarted process must receive a new OS tap and consent.
pub struct ConfirmedProjection<'a> {
    api: &'a HttpApi,
    epoch: Arc<()>,
    trusted_scene: &'a (dyn Fn() -> bool + Sync),
    started: Instant,
    ticket: Generation,
    inner: Projection<'a>,
    serial: u64,
    has_serial_hint: bool,
}

impl ConfirmedProjection<'_> {
    /// Consume once on the serialized native scene lane. The callback receives
    /// only profile ID, Wave ID, verified serial, whether to navigate to the
    /// drop, and a new revision. Never export the native ticket or wallet.
    pub fn deliver(
        self,
        owner: &HttpApi,
        ticket: Generation,
        emit: impl FnOnce(&str, &str, u64, bool, Generation),
    ) -> bool {
        if !std::ptr::eq(owner, self.api)
            || self.ticket != ticket
            || self.inner.generation == ticket
            || !(self.trusted_scene)()
            || !owner.reader_current(&self.epoch)
            || self.started.elapsed() >= Duration::from_secs(10)
        {
            return false;
        }
        emit(
            self.inner.target.id,
            self.inner.wave_id,
            self.serial,
            self.has_serial_hint,
            self.inner.generation,
        );
        true
    }
}

pub struct Offer<'a> {
    api: &'a HttpApi,
    epoch: Arc<()>,
    selected: Selection<'a>,
    pending: Pending<'a>,
    generation: Generation,
    serial: u64,
    started: Instant,
}

impl<'a> Offer<'a> {
    pub fn ticket(&self) -> Generation {
        self.generation
    }

    /// Show only the server-confirmed row to the matching native prompt.
    /// Even a Wave-only route must verify that the row stays the same.
    pub fn verified_serial(&self, ticket: Generation) -> Option<u64> {
        (ticket == self.generation
            && (self.selected.trusted_scene)()
            && self.api.reader_current(&self.epoch)
            && self.started.elapsed() < Duration::from_secs(10))
        .then_some(self.serial)
    }

    /// Call only for an explicit native confirmation of this exact offer.
    /// Consent can finish after the scene changes or the offer expires.
    /// Only [`ConfirmedProjection::deliver`] can release the route to the UI.
    /// The owner must also compare its current scene on the UI thread during delivery.
    pub fn confirm_v2(mut self, ticket: Generation) -> Option<ConfirmedProjection<'a>> {
        if ticket != self.generation || self.started.elapsed() >= Duration::from_secs(10) {
            return None;
        }
        let response = self.api.receipt(&self.epoch, &self.selected)?;
        if response.serial_no != self.serial {
            return None;
        }
        let result = self
            .pending
            .finish(ticket, prove(&self.selected, Phase::Connected))?;
        if !self.api.reader_current(&self.epoch)
            || self.started.elapsed() >= Duration::from_secs(10)
        {
            return None;
        }
        if !(self.selected.trusted_scene)()
            || !(self.selected.consume_consent)(ticket)
            || !self.api.reader_current(&self.epoch)
        {
            return None;
        }
        Some(ConfirmedProjection {
            api: self.api,
            epoch: self.epoch,
            trusted_scene: self.selected.trusted_scene,
            started: self.started,
            ticket,
            inner: result,
            serial: response.serial_no,
            has_serial_hint: self.selected.serial.is_some(),
        })
    }
}

impl std::fmt::Debug for Selection<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selection").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ConfirmedProjection<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmedProjection")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Offer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Offer").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bind_exact_account_row_and_nonce() {
        let viewer = Profile {
            address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            id: "reader",
            handle: None,
        };
        let selected = Selection {
            client: Client::Native,
            viewer,
            retained: &[viewer],
            notification: 8,
            wave: "00000000-0000-4000-8000-000000000123",
            serial: Some(17),
            trusted_scene: &|| true,
            consume_consent: &|_| false,
        };
        let mut receipt = Receipt {
            v: 1,
            address: viewer.address.into(),
            profile_id: "reader".into(),
            client_type: "native".into(),
            notification_id: 8,
            wave_id: selected.wave.into(),
            serial_no: 17,
            challenge: "nonce".into(),
        };
        receipt.address = "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa".into();
        assert!(receipt.matches(&selected, "nonce"));
        receipt.address = "0xbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
        assert!(!receipt.matches(&selected, "nonce"));
        receipt.address = viewer.address.into();
        assert!(receipt.matches(&selected, "nonce"));
        assert!(!receipt.matches(&selected, "old"));
        receipt.v = 2;
        assert!(!receipt.matches(&selected, "nonce"));
        receipt.v = 1;
        receipt.serial_no = 18;
        assert!(!receipt.matches(&selected, "nonce"));
        receipt.serial_no = 17;
        receipt.profile_id = "other".into();
        assert!(!receipt.matches(&selected, "nonce"));
        let inactive = Selection {
            trusted_scene: &|| false,
            ..selected
        };
        assert!(prove(&inactive, Phase::Requested).is_none());
    }

    #[test]
    fn different_link_or_malformed_serial_does_not_authorize() {
        let viewer = Profile {
            address: "0x1111111111111111111111111111111111111111",
            id: "reader",
            handle: None,
        };
        let people = [viewer];
        let mut s = Selection {
            client: Client::Native,
            viewer,
            retained: &people,
            notification: 8,
            wave: "00000000-0000-4000-8000-000000000123",
            serial: None,
            trusted_scene: &|| true,
            consume_consent: &|_| false,
        };
        let mut receipt = Receipt {
            v: 1,
            address: viewer.address.into(),
            profile_id: "reader".into(),
            client_type: "native".into(),
            notification_id: 8,
            wave_id: s.wave.into(),
            serial_no: 17,
            challenge: "nonce".into(),
        };
        assert!(receipt.matches(&s, "nonce"));
        for bad in [0, 9_007_199_254_740_992, u64::MAX] {
            receipt.serial_no = bad;
            assert!(!receipt.matches(&s, "nonce"));
        }
        receipt.serial_no = 17;
        s.serial = Some(18);
        assert!(!receipt.matches(&s, "nonce"));
        s.serial = Some(17);
        assert!(receipt.matches(&s, "nonce"));
        receipt.notification_id = 7;
        assert!(!receipt.matches(&s, "nonce"));
        receipt.notification_id = 8;
        receipt.wave_id = "00000000-0000-4000-8000-000000000124".into();
        assert!(!receipt.matches(&s, "nonce"));
    }

    #[test]
    fn move_only_delivery_is_bound_to_ticket_scene_and_process() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let create = || HttpApi::new(super::super::Environment::Staging, None, "http://127.0.0.1");
        let api = create();
        let replacement = create();
        let login = |owner: &HttpApi| owner.set_token(Some("synthetic-fixture".to_owned()));
        login(&api);
        login(&replacement);
        let epoch = api.reader_epoch.lock().unwrap().clone();
        let active = AtomicBool::new(true);
        let current = || active.load(Ordering::SeqCst);
        let viewer = Profile {
            address: "0x1111111111111111111111111111111111111111",
            id: "reader",
            handle: None,
        };
        let wave = "00000000-0000-4000-8000-000000000123";
        let make = |hint| ConfirmedProjection {
            api: &api,
            epoch: epoch.clone(),
            ticket: [1; 16],
            trusted_scene: &current,
            started: Instant::now(),
            inner: Projection {
                version: 1,
                generation: [2; 16],
                active: viewer,
                target: viewer,
                wave_id: wave,
            },
            serial: 17,
            has_serial_hint: hint,
        };
        let reject =
            |_: &str, _: &str, _: u64, _: bool, _: Generation| -> () { panic!("unexpected route") };
        for hint in [false, true] {
            assert!(make(hint).deliver(&api, [1; 16], |p, w, n, show, rev| {
                assert_eq!((p, w, n, show, rev), ("reader", wave, 17, hint, [2; 16]));
            }));
        }
        assert!(!make(true).deliver(&replacement, [1; 16], reject));
        assert!(!make(true).deliver(&api, [2; 16], reject));
        let mut expired = make(true);
        expired.started -= Duration::from_secs(10);
        assert!(!expired.deliver(&api, [1; 16], reject));
        let before_background = make(true);
        active.store(false, Ordering::SeqCst);
        assert!(!before_background.deliver(&api, [1; 16], reject));
        active.store(true, Ordering::SeqCst);
        let before_revocation = make(true);
        api.revoke_reader();
        assert!(!before_revocation.deliver(&api, [1; 16], reject));
        login(&api);
        assert!(!make(true).deliver(&api, [1; 16], reject));
        api.set_token(None);
        assert!(!make(true).deliver(&api, [1; 16], reject));
    }
}
