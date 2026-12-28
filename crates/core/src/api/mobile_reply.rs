//! Staging-only parsing of the ordinary completed native session response.
//! No separate login or refresh request, storage adapter, or renderer registration.
use super::{ApiError, HttpApi, Session};

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct WireReply {
    address: String,
    role: Option<String>,
    client_type: String,
    access_token: String,
    access_token_expires_at: String,
    native_refresh_token: String,
    refresh_token_expires_at: String,
}

/// Only the direct native transport can create one of these.
/// Renderer and event data can never deserialize to this type.
pub struct NativeReply(WireReply);

impl std::fmt::Debug for NativeReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeReply").finish_non_exhaustive()
    }
}

fn denied() -> ApiError {
    ApiError::Decode("Native session response unavailable".into())
}

// Private child of the trusted first-party transport. The raw value must be
// its own successful response, never a renderer message or a persisted value.
impl NativeReply {
    pub(super) fn parse(
        api: &HttpApi,
        address: &str,
        value: serde_json::Value,
    ) -> Result<Self, ApiError> {
        if !api.staging_native_client {
            return Err(denied());
        }
        api.accept_mobile_reply(&value, address)?;
        let accepted: WireReply = serde_json::from_value(value).map_err(|_| denied())?;
        if accepted.access_token.trim().is_empty()
            || accepted.native_refresh_token.trim().is_empty()
            || accepted.access_token_expires_at.trim().is_empty()
            || accepted.refresh_token_expires_at.trim().is_empty()
        {
            return Err(denied());
        }
        Ok(Self(accepted))
    }

    pub fn for_coordinator<S: serde::Serializer>(&self, dest: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&self.0, dest)
    }

    /// The existing session coordinator owns the ordinary login completion.
    /// Keep its original wire metadata until it acknowledges the exact selection.
    /// Cancellation, storage failure, or stale selection prevents activation.
    pub(crate) fn finish(
        self,
        current: impl Fn() -> bool,
        complete: impl FnOnce(&NativeReply) -> bool,
    ) -> Result<Session, ApiError> {
        if !current() || !complete(&self) || !current() {
            return Err(denied());
        }
        Ok(self.into_session())
    }

    pub(super) fn into_session(self) -> Session {
        Session {
            address: self.0.address,
            access_token: self.0.access_token,
            native_refresh_token: Some(self.0.native_refresh_token),
        }
    }
}

// This native-only path is selected instead of the ordinary web login request.
// The account owner must invalidate the lane synchronously before changing viewer.
// Each exchange has its own staging transport so a delayed response can never
// replace a newer viewer's token, even when the same wallet returns.
use super::{Api, Nonce, native_reader::scene::DirectAccount};
use crate::session::SessionKeeper;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
pub struct AccountLane {
    active: Option<Arc<AtomicBool>>,
}
pub struct Attempt {
    active: Arc<AtomicBool>,
    address: String,
    api: Arc<HttpApi>,
}
pub struct WalletChallenge {
    source: Attempt,
    nonce: Nonce,
}
pub struct Completion {
    source: Attempt,
    reply: NativeReply,
}
pub struct Accepted {
    pub api: Arc<HttpApi>,
    pub keeper: Arc<Mutex<SessionKeeper>>,
}
impl Drop for Accepted {
    fn drop(&mut self) {
        self.api.set_token(None);
    }
}
impl Drop for AccountLane {
    fn drop(&mut self) {
        self.cancel();
    }
}
impl AccountLane {
    pub fn cancel(&mut self) {
        if let Some(active) = self.active.take() {
            active.store(false, Ordering::Release);
        }
    }
    pub fn begin(&mut self, address: &str, gate: Option<String>) -> Result<Attempt, ApiError> {
        self.cancel();
        if address.len() != 42
            || !address.starts_with("0x")
            || !address[2..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(denied());
        }
        let active = Arc::new(AtomicBool::new(true));
        self.active = Some(active.clone());
        Ok(Attempt {
            active,
            address: address.to_owned(),
            api: Arc::new(HttpApi::staging_native(gate)),
        })
    }

    /// Run only on the serialized native account executor. The caller's
    /// ordinary account transaction must atomically check its own generation
    /// before committing. The reader never creates an independent store.
    fn commit(
        &mut self,
        pending: Completion,
        selected: &DirectAccount,
        current: impl Fn() -> bool,
        ordinary_commit: impl FnOnce(&NativeReply) -> bool,
    ) -> Result<Accepted, ApiError> {
        let Completion { source, reply } = pending;
        if !self
            .active
            .as_ref()
            .is_some_and(|id| Arc::ptr_eq(id, &source.active))
        {
            return Err(denied());
        }
        self.cancel();
        if !current()
            || !source.address.eq_ignore_ascii_case(&selected.address)
            || !source.address.eq_ignore_ascii_case(&reply.0.address)
            || selected.profile_id.is_empty()
        {
            return Err(denied());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| denied())?
            .as_secs() as i64;
        let claims = crate::session::claims(&reply.0.access_token).ok_or_else(denied)?;
        if claims.role.is_some()
            || claims.exp.is_none_or(|exp| exp <= now)
            || !claims
                .sub
                .as_deref()
                .is_some_and(|sub| sub.eq_ignore_ascii_case(&source.address))
        {
            return Err(denied());
        }
        let session = reply.finish(&current, ordinary_commit)?;
        let keeper = Arc::new(Mutex::new(SessionKeeper::new(&session)));
        let accepted = Accepted {
            api: source.api,
            keeper,
        };
        accepted.api.set_token(Some(session.access_token));
        if !current()
            || accepted
                .api
                .staging_native_epoch(&accepted.keeper, selected)
                .is_none()
        {
            return Err(denied());
        }
        Ok(accepted)
    }
}

impl Attempt {
    pub fn is_cancelled(&self) -> bool {
        self.current().is_err()
    }
    fn current(&self) -> Result<(), ApiError> {
        if self.active.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(denied())
        }
    }
    /// Run HTTP outside the UI executor. No signer or account material is
    /// requested until an explicit, ordinary native sign-in has been chosen.
    pub fn challenge(self) -> Result<WalletChallenge, ApiError> {
        self.current()?;
        let nonce = self.api.session_nonce(&self.address)?;
        self.current()?;
        Ok(WalletChallenge {
            source: self,
            nonce,
        })
    }

    /// The ordinary coordinator owns the refresh request id and all rotation
    /// recovery. No automatic retry and no app-owned credential copy.
    pub fn refresh(self, refresh: &str, request_id: &str) -> Result<Completion, ApiError> {
        self.current()?;
        if refresh.is_empty() || request_id.is_empty() {
            return Err(denied());
        }
        let reply = self
            .api
            .begin_native_refresh(&self.address, refresh, request_id)?;
        // A stale completed rotation must return to the original coordinator
        // for its normal recovery; the reader can never arm a stale selection.
        Ok(Completion {
            source: self,
            reply,
        })
    }
}
impl WalletChallenge {
    pub fn message(&self) -> Result<&str, ApiError> {
        self.source.current()?;
        Ok(&self.nonce.signable_message)
    }
    pub fn complete(self, signature: &str) -> Result<Completion, ApiError> {
        self.source.current()?;
        if signature.is_empty() {
            return Err(denied());
        }
        let reply =
            self.source
                .api
                .begin_native_login(&self.source.address, &self.nonce, signature)?;
        Ok(Completion {
            source: self.source,
            reply,
        })
    }
}

// A native account driver supplies the existing serialized save (or rotation)
// transaction. The driver must check both predicates immediately before its
// ordinary atomic commit and honor its own rollback/recovery policy. It cannot
// substitute an IPC flag or use the reader as another refresh token store.
pub trait NativePersistence {
    fn persist<'a>(
        &'a mut self,
        value: &'a NativeReply,
        still_selected: &'a dyn Fn() -> bool,
    ) -> impl std::future::Future<Output = Result<(), ApiError>> + 'a;
}

/// Never crosses a renderer or ABI boundary. This single-use value owns the
/// same response across suspension. No borrow of a read lane spans an await.
pub struct PendingSave {
    pending: Completion,
    profile_id: String,
}

pub struct PersistenceReceipt(PendingSave);

impl Completion {
    fn direct_now(&self, address: &str) -> Result<(), ApiError> {
        self.source.current()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| denied())?
            .as_secs() as i64;
        let claims = crate::session::claims(&self.reply.0.access_token).ok_or_else(denied)?;
        if claims.role.is_some()
            || claims.exp.is_none_or(|exp| exp <= now)
            || !claims
                .sub
                .as_deref()
                .is_some_and(|sub| sub.eq_ignore_ascii_case(address))
            || !self.source.address.eq_ignore_ascii_case(address)
            || !self.reply.0.address.eq_ignore_ascii_case(address)
        {
            return Err(denied());
        }
        Ok(())
    }
}

impl AccountLane {
    pub fn pending_save(
        &self,
        pending: Completion,
        selected: &DirectAccount,
        foreground_selected: impl Fn() -> bool,
    ) -> Result<PendingSave, ApiError> {
        if !self
            .active
            .as_ref()
            .is_some_and(|id| Arc::ptr_eq(id, &pending.source.active))
            || !foreground_selected()
            || selected.profile_id.is_empty()
            || selected.profile_id.len() > 128
            || !selected
                .profile_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(denied());
        }
        pending.direct_now(&selected.address)?;
        Ok(PendingSave {
            pending,
            profile_id: selected.profile_id.clone(),
        })
    }

    pub fn attach(
        &mut self,
        receipt: PersistenceReceipt,
        selected: &DirectAccount,
        foreground_selected: impl Fn() -> bool,
    ) -> Result<Accepted, ApiError> {
        let PersistenceReceipt(PendingSave {
            pending,
            profile_id,
        }) = receipt;
        if profile_id != selected.profile_id {
            return Err(denied());
        }
        pending.direct_now(&selected.address)?;
        // The non-serializable receipt is evidence of the already completed
        // owner transaction. The ordinary save must never be issued twice.
        self.commit(pending, selected, &foreground_selected, |accepted| {
            foreground_selected()
                && profile_id == selected.profile_id
                && accepted.0.address.eq_ignore_ascii_case(&selected.address)
        })
    }
}

impl PendingSave {
    pub async fn persist(
        self,
        driver: &mut impl NativePersistence,
        foreground_selected: impl Fn() -> bool,
    ) -> Result<PersistenceReceipt, ApiError> {
        {
            let valid = || {
                foreground_selected()
                    && self
                        .pending
                        .direct_now(&self.pending.source.address)
                        .is_ok()
            };
            if !valid() {
                return Err(denied());
            }
            driver.persist(&self.pending.reply, &valid).await?;
            if !valid() {
                return Err(denied());
            }
        }
        Ok(PersistenceReceipt(self))
    }
}

impl std::fmt::Debug for AccountLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountLane").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Attempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attempt").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for WalletChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletChallenge").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Completion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Completion").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accepted").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PendingSave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSave").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PersistenceReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistenceReceipt").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Environment;
    use std::cell::Cell;
    fn sample() -> serde_json::Value {
        serde_json::json!({
            "address":"sample-wallet", "role":null, "client_type":"native",
            "access_token":"inert-a", "native_refresh_token":"inert-b",
            "access_token_expires_at":"2030-01-01T00:00:00.000Z",
            "refresh_token_expires_at":"2030-01-02T00:00:00.000Z"
        })
    }
    #[test]
    fn metadata_survives_exactly_once_and_diagnostics_omit_session_values() {
        let api = HttpApi::staging_native(None);
        let reply = NativeReply::parse(&api, "sample-wallet", sample()).unwrap();
        assert_eq!(format!("{reply:?}"), "NativeReply { .. }");
        let count = Cell::new(0);
        let result = reply.finish(
            || true,
            |v| {
                count.set(count.get() + 1);
                v.for_coordinator(serde_json::value::Serializer).unwrap() == sample()
            },
        );
        assert!(result.is_ok());
        assert_eq!(count.get(), 1);
    }
    #[test]
    fn identity_change_or_failed_commit_denies_activation() {
        let api = HttpApi::staging_native(None);
        let reply = || NativeReply::parse(&api, "sample-wallet", sample()).unwrap();
        assert!(
            reply()
                .finish(|| false, |_| panic!("stale completion"))
                .is_err()
        );
        assert!(reply().finish(|| true, |_| false).is_err());
        let live = Cell::new(true);
        assert!(
            reply()
                .finish(
                    || live.get(),
                    |_| {
                        live.set(false);
                        true
                    }
                )
                .is_err()
        );
    }
    #[test]
    fn incomplete_proxy_cross_client_and_wrong_account_never_reach_the_owner() {
        let api = HttpApi::staging_native(None);
        let desktop = HttpApi::new(Environment::Staging, None, "https://staging.6529.io");
        assert!(NativeReply::parse(&desktop, "sample-wallet", sample()).is_err());
        assert!(NativeReply::parse(&api, "another", sample()).is_err());
        for key in sample().as_object().unwrap().keys() {
            let mut partial = sample();
            partial.as_object_mut().unwrap().remove(key);
            assert!(NativeReply::parse(&api, "sample-wallet", partial).is_err());
        }
        for (key, value) in [
            ("role", "proxy"),
            ("client_type", "desktop"),
            ("access_token", ""),
            ("native_refresh_token", ""),
            ("access_token_expires_at", ""),
            ("refresh_token_expires_at", ""),
            ("unexpected", "extra"),
        ] {
            let mut altered = sample();
            altered[key] = serde_json::Value::String(value.into());
            assert!(NativeReply::parse(&api, "sample-wallet", altered).is_err());
        }
    }
}

#[cfg(test)]
mod commit_tests {
    use super::*;
    use std::cell::Cell;
    pub(super) const ADDRESS: &str = "0x0000000000000000000000000000000000000001";
    pub(super) fn account() -> DirectAccount {
        DirectAccount {
            address: ADDRESS.into(),
            profile_id: "local-profile".into(),
        }
    }
    pub(super) fn pending(lane: &mut AccountLane, sub: &str, exp: i64) -> Completion {
        let source = lane.begin(ADDRESS, None).unwrap();
        let key = crate::session::test_token(serde_json::json!({"sub":sub,"exp":exp}));
        let reply = NativeReply::parse(&source.api, ADDRESS, serde_json::json!({
             "address": ADDRESS, "client_type":"native", "role":null, "access_token":key,
             "access_token_expires_at":"2099-01-01T00:00:00.000Z",
             "native_refresh_token":"inert", "refresh_token_expires_at":"2099-02-01T00:00:00.000Z"
        })).unwrap();
        Completion { source, reply }
    }
    #[test]
    fn current_commit_sets_exact_transport_once_and_drop_revokes() {
        let mut lane = AccountLane::default();
        let p = pending(&mut lane, ADDRESS, 4070908800);
        let calls = Cell::new(0);
        let owner = lane
            .commit(
                p,
                &account(),
                || true,
                |_| {
                    calls.set(calls.get() + 1);
                    true
                },
            )
            .unwrap();
        assert_eq!(calls.get(), 1);
        let api = owner.api.clone();
        let keeper = owner.keeper.clone();
        assert!(api.staging_native_epoch(&keeper, &account()).is_some());
        drop(owner);
        assert!(api.staging_native_epoch(&keeper, &account()).is_none());
    }
    #[test]
    fn old_attempt_never_commits_or_poison_new_selection() {
        let mut lane = AccountLane::default();
        let old = pending(&mut lane, ADDRESS, 4070908800);
        let next = pending(&mut lane, ADDRESS, 4070908800);
        assert!(
            lane.commit(old, &account(), || true, |_| panic!("stale"))
                .is_err()
        );
        assert!(lane.commit(next, &account(), || true, |_| true).is_ok());
        let revoked = pending(&mut lane, ADDRESS, 4070908800);
        lane.cancel();
        assert!(
            lane.commit(revoked, &account(), || true, |_| panic!("revoked"))
                .is_err()
        );
    }
    #[test]
    fn expired_mismatch_and_failed_save_cannot_arm() {
        let mut lane = AccountLane::default();
        for (sub, exp, success) in [
            (ADDRESS, 1, true),
            ("someone", 4070908800, true),
            (ADDRESS, 4070908800, false),
        ] {
            let p = pending(&mut lane, sub, exp);
            assert!(lane.commit(p, &account(), || true, |_| success).is_err());
        }
    }
    #[test]
    fn invalidation_before_exchange_never_opens_transport() {
        let mut lane = AccountLane::default();
        let a = lane.begin(ADDRESS, None).unwrap();
        let b = lane.begin(ADDRESS, None).unwrap();
        assert!(lane.begin("invalid", None).is_err());
        assert!(a.is_cancelled());
        assert!(b.is_cancelled());
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::commit_tests::{ADDRESS, account, pending};
    use super::*;
    use std::cell::Cell;
    use std::future::{Future, poll_fn};
    use std::task::{Context, Poll, Waker};

    struct Synthetic<'a> {
        starts: &'a Cell<usize>,
        writes: &'a Cell<usize>,
        fail: bool,
    }
    impl NativePersistence for Synthetic<'_> {
        async fn persist<'a>(
            &'a mut self,
            value: &'a NativeReply,
            valid: &'a dyn Fn() -> bool,
        ) -> Result<(), ApiError> {
            assert_eq!(value.0.address, ADDRESS);
            self.starts.set(self.starts.get() + 1);
            let mut first = true;
            poll_fn(|cx| {
                if std::mem::take(&mut first) {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            if !valid() || self.fail {
                return Err(denied());
            }
            self.writes.set(self.writes.get() + 1);
            Ok(())
        }
    }

    #[test]
    fn interrupted_save_does_not_attach_or_overwrite_on_return() {
        for case in [
            "logout",
            "reentry",
            "paused",
            "storage",
            "changed_after_save",
            "old_receipt",
            "ok",
        ] {
            let mut lane = AccountLane::default();
            let item = pending(&mut lane, ADDRESS, 4070908800);
            let task = lane.pending_save(item, &account(), || true).unwrap();
            let starts = Cell::new(0);
            let writes = Cell::new(0);
            let mut driver = Synthetic {
                starts: &starts,
                writes: &writes,
                fail: case == "storage",
            };
            let live = Cell::new(true);
            let mut fut = std::pin::pin!(task.persist(&mut driver, || live.get()));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            match case {
                "logout" => lane.cancel(),
                "reentry" => {
                    let _ = lane.begin(ADDRESS, None).unwrap();
                }
                "paused" => live.set(false),
                _ => {}
            }
            let Poll::Ready(reply) = fut.as_mut().poll(&mut cx) else {
                panic!("save pending");
            };
            assert_eq!(starts.get(), 1);
            if matches!(case, "logout" | "reentry" | "paused" | "storage") {
                assert!(reply.is_err());
                assert_eq!(writes.get(), 0);
                continue;
            }
            let mut direct = account();
            if case == "changed_after_save" {
                direct.profile_id = "other".into();
            }
            if case == "old_receipt" {
                let _ = lane.begin(ADDRESS, None).unwrap();
            }
            assert_eq!(
                lane.attach(reply.unwrap(), &direct, || true).is_ok(),
                case == "ok"
            );
            assert_eq!(writes.get(), 1);
        }
    }

    #[test]
    fn no_persistence_for_wrong_lane_address_expiry_or_background() {
        let mut lane = AccountLane::default();
        let item = pending(&mut lane, ADDRESS, 4070908800);
        assert!(
            AccountLane::default()
                .pending_save(item, &account(), || true)
                .is_err()
        );
        for (who, exp, active) in [
            (ADDRESS, 1, true),
            ("wrong", 4070908800, true),
            (ADDRESS, 4070908800, false),
        ] {
            let item = pending(&mut lane, who, exp);
            assert!(lane.pending_save(item, &account(), || active).is_err());
        }
    }
}
