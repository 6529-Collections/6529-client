//! Owned native handoff for an OS delivery. No persistence, DTO deserialization,
//! sign-in or IPC here. UI transitions and dispatch must share the same serial
//! executor. A scene is non-reusable, even when A logs out then A logs in.
use super::{Client, Generation, HttpApi, Profile, Selection};
use crate::session::SessionKeeper;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::sync::{Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The caller must obtain this from the unlocked retained direct session list.
/// Handles, notification payloads and JS are not account providers.
#[derive(PartialEq, Eq)]
pub struct DirectAccount {
    pub address: String,
    pub profile_id: String,
}
impl DirectAccount {
    fn profile(&self) -> Profile<'_> {
        Profile {
            address: &self.address,
            id: &self.profile_id,
            handle: None,
        }
    }
}

pub struct Scene {
    inner: Arc<State>,
}
struct State {
    session: Weak<Mutex<SessionKeeper>>,
    live: AtomicBool,
    taken: AtomicBool,
    api: Arc<HttpApi>,
    client: Client,
    retained: Vec<DirectAccount>,
    selected: usize,
    epoch: Arc<()>,
}

impl State {
    fn current(&self) -> bool {
        if !self.live.load(Ordering::Acquire) || !self.api.reader_current(&self.epoch) {
            return false;
        }
        let Some(session) = self.session.upgrade() else {
            return false;
        };
        let Ok(keeper) = session.try_lock() else {
            return false;
        };
        let Ok(clock) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return false;
        };
        let selected = &self.retained[self.selected];
        keeper.permits_reader(&selected.address, clock.as_secs() as i64)
            && self
                .api
                .token
                .try_lock()
                .is_ok_and(|t| t.as_deref() == Some(keeper.access_token()))
            && self.api.reader_current(&self.epoch)
            && self.live.load(Ordering::Acquire)
    }
}

pub struct Attempt {
    state: Arc<State>,
    notification: u64,
    wave: String,
    hint: Option<u64>,
}
pub struct Dispatch {
    state: Arc<State>,
    wave: String,
    revision: Generation,
    serial: u64,
    had_hint: bool,
    started: Instant,
}

impl Scene {
    pub fn is_current(&self) -> bool {
        self.inner.current()
    }

    /// One active scene and one HttpApi per native reader. Call after token
    /// installation and before arming a single pending OS action.
    pub fn bind(
        api: Arc<HttpApi>,
        owner: &Arc<Mutex<SessionKeeper>>,
        client: Client,
        retained: Vec<DirectAccount>,
        selected: usize,
    ) -> Option<Self> {
        let epoch = {
            let mut slot = api.reader_epoch.lock().ok()?;
            *slot = Arc::new(());
            Arc::clone(&slot)
        };
        retained.get(selected)?;
        if !api.reader_current(&epoch) {
            return None;
        }
        let state = State {
            session: Arc::downgrade(owner),
            live: AtomicBool::new(true),
            taken: AtomicBool::new(false),
            api,
            client,
            retained,
            selected,
            epoch,
        };
        state.current().then(|| Self {
            inner: Arc::new(state),
        })
    }

    /// Called synchronously by the authenticated native scene on the OS action,
    /// never on a delayed renderer notification. Taking an attempt supersedes
    /// any earlier scene. A new tap requires a fresh bind.
    pub fn tap(&self, notification: u64, wave: String, hint: Option<u64>) -> Option<Attempt> {
        if !self.inner.current() || self.inner.taken.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(Attempt {
            state: self.inner.clone(),
            notification,
            wave,
            hint,
        })
    }

    /// Call before locking, signing out, changing selections/permissions,
    /// changing transport or losing the verified foreground main frame.
    pub fn invalidate(&self) {
        self.inner.live.store(false, Ordering::Release);
    }

    /// Final dispatch runs on the same serial UI lane as invalidation.
    /// The only route data released is the confirmed v2 projection.
    pub fn dispatch(
        &self,
        event: Dispatch,
        emit: impl FnOnce(&str, &str, u64, bool, Generation),
    ) -> bool {
        let s = &self.inner;
        if !Arc::ptr_eq(s, &event.state)
            || !s.current()
            || event.started.elapsed() >= Duration::from_secs(10)
        {
            return false;
        }
        self.invalidate();
        emit(
            &s.retained[s.selected].profile_id,
            &event.wave,
            event.serial,
            event.had_hint,
            event.revision,
        );
        true
    }
}
impl Drop for Scene {
    fn drop(&mut self) {
        self.invalidate();
    }
}

impl Attempt {
    /// Blocking worker only. The native prompt adapter must return explicit
    /// consent for this exact delivery, defaulting to denial on timeout.
    /// Consent never crosses the WebView or another process.
    pub fn resolve(self, prompt: impl FnOnce(&str, &str, u64, bool) -> bool) -> Option<Dispatch> {
        let s = &self.state;
        let trusted = || s.current();
        if !trusted() {
            return None;
        }
        let profiles: Vec<_> = s.retained.iter().map(DirectAccount::profile).collect();
        let viewer = profiles[s.selected];
        let consent = std::sync::Mutex::new(None);
        let consume = |ticket| consent.lock().is_ok_and(|mut v| v.take() == Some(ticket));
        let selection = Selection {
            trusted_scene: &trusted,
            consume_consent: &consume,
            client: s.client,
            viewer,
            retained: &profiles,
            notification: self.notification,
            wave: &self.wave,
            serial: self.hint,
        };
        // Validate local membership and Wave grammar before starting I/O.
        crate::wave_reader::Pending::default().offer(super::prove(
            &selection,
            crate::wave_reader::Phase::Requested,
        ))?;
        let offer = s.api.offer_for_epoch(s.epoch.clone(), selection)?;
        let ticket = offer.ticket();
        let serial = offer.verified_serial(ticket)?;
        if !prompt(viewer.id, &self.wave, serial, self.hint.is_some()) || !trusted() {
            return None;
        }
        *consent.lock().ok()? = Some(ticket);
        let proof = offer.confirm_v2(ticket)?;
        let started = proof.started;
        let mut queued = None;
        proof.deliver(&s.api, ticket, |_, wave, serial, had_hint, revision| {
            queued = Some(Dispatch {
                state: s.clone(),
                wave: wave.to_owned(),
                serial,
                had_hint,
                revision,
                started,
            });
        });
        queued
    }
}

// Staging account adapter. Never use an arbitrary URL, Desktop token issuer,
// WebView registration or renderer-provided claims as a session source.
impl HttpApi {
    pub fn staging_native_epoch(
        &self,
        owner: &Arc<Mutex<SessionKeeper>>,
        selected: &DirectAccount,
    ) -> Option<Arc<()>> {
        if !self.staging_native_client
            || self.base != crate::api::Environment::Staging.api_base()
            || self.origin != "https://staging.6529.io"
            || selected.profile_id.is_empty()
        {
            return None;
        }
        let observed = self.reader_epoch.try_lock().ok()?.clone();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
        let keeper = owner.try_lock().ok()?;
        let token_matches = self.token.try_lock().ok()?.as_deref() == Some(keeper.access_token());
        if !keeper.permits_reader(&selected.address, now)
            || !token_matches
            || !self.reader_current(&observed)
        {
            return None;
        }
        Some(observed)
    }

    // Dropping a delayed callback from an earlier account must not cancel
    // the later owner's active request.
    pub fn drop_staging_reader(&self, expected: &Arc<()>) {
        if let Ok(mut epoch) = self.reader_epoch.lock()
            && Arc::ptr_eq(&epoch, expected)
        {
            *epoch = Arc::new(());
        }
    }
}

impl Scene {
    pub fn staging_handoff(
        api: Arc<HttpApi>,
        owner: &Arc<Mutex<SessionKeeper>>,
        retained: Vec<DirectAccount>,
        selected: usize,
        expected: &Arc<()>,
    ) -> Option<(Self, Arc<()>)> {
        let checked = api.staging_native_epoch(owner, retained.get(selected)?)?;
        if !Arc::ptr_eq(expected, &checked) {
            return None;
        }
        let mut state = State {
            session: Arc::downgrade(owner),
            live: AtomicBool::new(true),
            taken: AtomicBool::new(false),
            api,
            client: Client::Native,
            retained,
            selected,
            epoch: checked,
        };
        // Validate before committing the new identity. In particular, temporary
        // keeper contention must not orphan the saved binding's expected epoch.
        state.epoch = state.next_epoch()?;
        let epoch = state.epoch.clone();
        let scene = Self {
            inner: Arc::new(state),
        };
        Some((scene, epoch))
    }
}

impl State {
    fn next_epoch(&self) -> Option<Arc<()>> {
        if !self.current() {
            return None;
        }
        // Never undo a concurrent sign-out, token refresh or account change.
        // No fallible step follows publication. Each use rechecks current().
        let mut slot = self.api.reader_epoch.try_lock().ok()?;
        if !Arc::ptr_eq(&slot, &self.epoch) {
            return None;
        }
        *slot = Arc::new(());
        Some(slot.clone())
    }
}

impl std::fmt::Debug for DirectAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectAccount").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Scene {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scene").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Attempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attempt").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatch").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod handoff_tests {
    use super::*;

    #[test]
    fn only_a_current_scene_can_dispatch_after_consent() {
        const ADDRESS: &str = "0x1111111111111111111111111111111111111111";
        const WAVE: &str = "00000000-0000-4000-8000-000000000123";
        let token = crate::session::test_token(serde_json::json!({
            "sub": ADDRESS, "exp": i64::MAX
        }));
        let session = Arc::new(Mutex::new(SessionKeeper::new(&crate::api::Session {
            address: ADDRESS.into(),
            access_token: token.clone(),
            native_refresh_token: Some("fixture".into()),
        })));
        let mut api = HttpApi::staging_native(None);
        api.set_token(Some(token));
        api.reader_response = Some(|challenge| {
            serde_json::to_vec(&serde_json::json!({
                "v":1, "address":ADDRESS, "profile_id":"reader", "client_type":"native",
                "notification_id":8, "wave_id":WAVE, "serial_no":17, "challenge":challenge
            }))
            .unwrap()
        });
        let api = Arc::new(api);
        let bind = || {
            Scene::bind(
                api.clone(),
                &session,
                Client::Native,
                vec![DirectAccount {
                    address: ADDRESS.into(),
                    profile_id: "reader".into(),
                }],
                0,
            )
            .unwrap()
        };
        for revoke in [false, true] {
            let scene = bind();
            let attempt = scene.tap(8, WAVE.into(), Some(17)).unwrap();
            assert!(scene.tap(8, WAVE.into(), Some(17)).is_none());
            let event = attempt
                .resolve(|profile, wave, serial, hint| {
                    assert_eq!((profile, wave, serial, hint), ("reader", WAVE, 17, true));
                    true
                })
                .unwrap();
            if revoke {
                api.revoke_reader();
            }
            let mut emitted = false;
            let delivered = scene.dispatch(event, |profile, wave, serial, hint, _| {
                assert_eq!((profile, wave, serial, hint), ("reader", WAVE, 17, true));
                emitted = true;
            });
            assert_eq!((delivered, emitted), (!revoke, !revoke));
            assert!(!scene.is_current());
        }
        let scene = bind();
        let attempt = scene.tap(8, WAVE.into(), None).unwrap();
        assert!(attempt.resolve(|_, _, _, _| false).is_none());
    }

    #[test]
    fn failed_final_validation_leaves_the_saved_epoch_usable() {
        let api = Arc::new(HttpApi::staging_native(None));
        api.set_token(Some("fixture".to_owned()));
        let epoch = api.reader_epoch.lock().unwrap().clone();
        let state = State {
            session: Weak::new(),
            live: AtomicBool::new(true),
            taken: AtomicBool::new(false),
            api: api.clone(),
            client: Client::Native,
            retained: vec![],
            selected: 0,
            epoch: epoch.clone(),
        };
        assert!(state.next_epoch().is_none());
        assert!(api.reader_current(&epoch));
        api.drop_staging_reader(&epoch);
        let replacement = api.reader_epoch.lock().unwrap().clone();
        assert!(!Arc::ptr_eq(&replacement, &epoch));
        assert!(state.next_epoch().is_none());
        assert!(api.reader_current(&replacement));
    }
}
