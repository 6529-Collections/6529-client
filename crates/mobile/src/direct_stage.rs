//! Staging-only, read-only attachment to a native session. No IPC registration.
//! The host supplies the existing keeper and HttpApi after committing the same
//! ordinary native session. Neither a handle nor session claims are authority.
//! Call every method synchronously on the native session/scene executor.
use super::platform;
use client_core::{
    api::{
        HttpApi,
        native_reader::scene::{DirectAccount, Scene},
    },
    session::SessionKeeper,
};
use std::sync::{Arc, Mutex, Weak};

#[derive(Clone)]
pub struct Selection(Arc<()>);

impl PartialEq for Selection {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Selection {}

pub struct NativeTap {
    pub notification: u64,
    pub recipient: String,
    pub wave: String,
    pub hint: Option<u64>,
}

// No token, wallet signer, cookie or refresh storage. The ordinary session
// owner remains responsible for auth and persistence. Dropping it disables taps.
struct Binding {
    api: Weak<HttpApi>,
    keeper: Weak<Mutex<SessionKeeper>>,
    accounts: Vec<DirectAccount>,
    selected: usize,
    epoch: Arc<()>,
    operation: Option<i64>,
}

#[derive(Default)]
pub struct StagingReader {
    selection: Option<Selection>,
    active: Option<Binding>,
}

impl StagingReader {
    /// Call BEFORE any reselect, login, share redemption, or renewal. This
    /// local object identifies the specific transition including A -> B -> A.
    pub fn changing(&mut self) -> Selection {
        self.invalidate();
        let change = Selection(Arc::new(()));
        self.selection = Some(change.clone());
        change
    }

    /// Only the native account coordinator calls this after the authenticated
    /// response, account persistence and foreground account selection agree.
    /// A denied, stale or late callback never overwrites the newer account.
    pub fn committed(
        &mut self,
        change: &Selection,
        api: &Arc<HttpApi>,
        keeper: &Arc<Mutex<SessionKeeper>>,
        accounts: Vec<DirectAccount>,
        selected: usize,
    ) -> bool {
        if self.selection.as_ref() != Some(change) || self.active.is_some() {
            return false;
        }
        let Some(account) = accounts.get(selected) else {
            self.invalidate();
            return false;
        };
        let Some(epoch) = api.staging_native_epoch(keeper, account) else {
            self.invalidate();
            return false;
        };
        self.active = Some(Binding {
            api: Arc::downgrade(api),
            keeper: Arc::downgrade(keeper),
            accounts,
            selected,
            epoch,
            operation: None,
        });
        true
    }

    /// Accept only an independently observed native OS action in the matching
    /// visible document. Do not enroll a session or switch accounts here.
    pub fn tap(&mut self, change: &Selection, action: NativeTap) -> Option<i64> {
        if self.selection.as_ref() != Some(change) {
            return None;
        }
        let bound = self.active.as_mut()?;
        if let Some(old) = bound.operation.take() {
            platform::core6529_reader_v2(old, 0);
        }
        let target = &bound.accounts[bound.selected];
        if action.recipient != target.profile_id
            || !(1..9_007_199_254_740_991).contains(&action.notification)
            || action
                .hint
                .is_some_and(|n| !(1..=9_007_199_254_740_991).contains(&n))
        {
            return None;
        }
        let api = bound.api.upgrade()?;
        let keeper = bound.keeper.upgrade()?;
        let list = bound
            .accounts
            .iter()
            .map(|account| DirectAccount {
                address: account.address.clone(),
                profile_id: account.profile_id.clone(),
            })
            .collect();
        let (scene, next) =
            Scene::staging_handoff(api, &keeper, list, bound.selected, &bound.epoch)?;
        bound.epoch = next;
        let op = platform::install(
            scene,
            target.address.to_ascii_lowercase(),
            target.profile_id.clone(),
            action.notification,
            action.wave,
            action.hint,
        )?;
        bound.operation = Some(op);
        Some(op)
    }

    /// Use on logout, removal, role/proxy change, lock, suspension, navigation
    /// or revocation. Re-entry requires a new committed direct selection.
    pub fn invalidate(&mut self) {
        self.selection = None;
        if let Some(binding) = self.active.take() {
            if let Some(api) = binding.api.upgrade() {
                api.drop_staging_reader(&binding.epoch);
            }
            if let Some(op) = binding.operation {
                platform::core6529_reader_v2(op, 0);
            }
        }
    }
}

impl Drop for StagingReader {
    fn drop(&mut self) {
        self.invalidate();
    }
}

use client_core::api::{
    ApiError,
    mobile_reply::{Accepted, AccountLane, Attempt, Completion, PendingSave, PersistenceReceipt},
};

pub(super) fn validate_roster(retained: &mut [DirectAccount], selected: usize) -> bool {
    if !(1..=5).contains(&retained.len()) || selected >= retained.len() {
        return false;
    }
    for a in retained.iter_mut() {
        if a.address.len() != 42
            || !a.address.starts_with("0x")
            || !a.address[2..].bytes().all(|b| b.is_ascii_hexdigit())
            || !(1..=128).contains(&a.profile_id.len())
            || !a
                .profile_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return false;
        }
        a.address.make_ascii_lowercase();
    }
    for (i, account) in retained.iter().enumerate() {
        if retained[..i].iter().any(|a| {
            a.address == account.address || a.profile_id.eq_ignore_ascii_case(&account.profile_id)
        }) {
            return false;
        }
    }
    true
}

/// Owned by the native application account executor. Never exposed through
/// WebView messages. Only the existing credential coordinator is eligible to
/// acknowledge its own session transaction; nothing here persists credentials.
#[derive(Default)]
pub struct DirectReader {
    exchange: AccountLane,
    owner: Option<Accepted>,
    reader: StagingReader,
}
impl DirectReader {
    /// Start a deliberate login or an ordinary staged refresh. This is done
    /// before a network operation so outgoing viewer work is already retired.
    pub fn changing(
        &mut self,
        address: &str,
        gate: Option<String>,
    ) -> Result<(Selection, Attempt), ApiError> {
        self.clear();
        let attempt = self.exchange.begin(address, gate)?;
        Ok((self.reader.changing(), attempt))
    }

    /// Take the save operation out of the foreground coordinator. This drops
    /// the reader borrow before the owner awaits its existing persistence.
    pub fn pending_save(
        &self,
        change: &Selection,
        pending: Completion,
        selected: &DirectAccount,
        current: impl Fn() -> bool,
    ) -> Option<PendingSave> {
        if self.reader.selection.as_ref() != Some(change) || self.owner.is_some() {
            return None;
        }
        self.exchange.pending_save(pending, selected, current).ok()
    }

    /// Caller validates the retained list independently from any notification.
    /// No identity or selection comes from an OS action or from the renderer.
    pub fn commit(
        &mut self,
        change: &Selection,
        result: PersistenceReceipt,
        retained: Vec<DirectAccount>,
        selected: usize,
        current: impl Fn() -> bool,
    ) -> bool {
        if self.reader.selection.as_ref() != Some(change) || self.owner.is_some() {
            return false;
        }
        let ok = self.accept(change, result, retained, selected, current);
        if !ok {
            self.clear();
        }
        ok
    }

    fn accept(
        &mut self,
        change: &Selection,
        result: PersistenceReceipt,
        mut retained: Vec<DirectAccount>,
        selected: usize,
        current: impl Fn() -> bool,
    ) -> bool {
        if !current() || !validate_roster(&mut retained, selected) {
            return false;
        }
        let account = &retained[selected];
        let Ok(owner) = self.exchange.attach(result, account, &current) else {
            return false;
        };
        if !current()
            || !self
                .reader
                .committed(change, &owner.api, &owner.keeper, retained, selected)
            || !current()
        {
            return false;
        }
        self.owner = Some(owner);
        true
    }

    /// Route exactly one verified action. The same selected-generation test
    /// must also run at user confirmation in the native scene.
    pub fn tap(
        &mut self,
        change: &Selection,
        action: NativeTap,
        current: impl Fn() -> bool,
    ) -> Option<i64> {
        if self.reader.selection.as_ref() != Some(change) || self.owner.is_none() {
            return None;
        }
        if !current() {
            self.clear();
            return None;
        }
        let op = self.reader.tap(change, action)?;
        if !current() {
            self.clear();
            return None;
        }
        Some(op)
    }

    /// Call on lock, document loss, viewer change, proxy switch, logout, or
    /// account permission revocation before dispatching any subsequent intent.
    pub fn clear(&mut self) {
        self.exchange.cancel();
        self.reader.invalidate();
        self.owner = None;
    }
}
impl Drop for DirectReader {
    fn drop(&mut self) {
        self.clear();
    }
}

impl std::fmt::Debug for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selection").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NativeTap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeTap").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for StagingReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagingReader").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for DirectReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectReader").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_profile_reentry_never_reuses_an_old_transition() {
        let mut owner = StagingReader::default();
        let first = owner.changing();
        let second = owner.changing();
        let again = owner.changing();
        assert!(first != second && second != again && first != again);
        for change in [&first, &second, &again] {
            assert!(
                owner
                    .tap(
                        change,
                        NativeTap {
                            notification: 1,
                            recipient: "sample".into(),
                            wave: String::new(),
                            hint: None,
                        }
                    )
                    .is_none()
            );
        }
        owner.invalidate();
        assert!(owner.selection.is_none() && owner.active.is_none());
    }
}

#[cfg(test)]
mod reader_lifecycle_tests {
    use super::*;
    #[test]
    fn superseded_change_and_scene_loss_retire_work_before_http() {
        let mut r = DirectReader::default();
        let addr = "0x0000000000000000000000000000000000000001";
        let (first, a) = r.changing(addr, None).unwrap();
        let (second, b) = r.changing(addr, None).unwrap();
        assert!(first != second);
        assert!(a.is_cancelled());
        r.clear();
        assert!(b.is_cancelled());
        assert!(r.owner.is_none() && r.reader.selection.is_none());
    }
}
