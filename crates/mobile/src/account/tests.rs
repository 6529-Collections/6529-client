use super::*;
use client_core::api::mobile_reply::NativeReply;
use std::cell::Cell;

const WHO: &str = "0x0000000000000000000000000000000000000001";

#[derive(Default)]
struct Disk {
    saved: Cell<bool>,
    broken: Cell<bool>,
    pending: Cell<bool>,
    deleting: Cell<bool>,
    error: Cell<bool>,
    writes: Cell<usize>,
}

struct Vault(Rc<Disk>);
struct Save(Rc<Disk>);

impl NativePersistence for Save {
    async fn persist<'a>(
        &'a mut self,
        _: &'a NativeReply,
        valid: &'a dyn Fn() -> bool,
    ) -> Result<(), ApiError> {
        if !valid() || self.0.broken.get() || self.0.deleting.get() {
            return Err(denied());
        }
        self.0.saved.set(true);
        self.0.pending.set(false);
        self.0.writes.set(self.0.writes.get() + 1);
        Ok(())
    }
}

struct Renew;
impl Rotation for Renew {
    fn exchange(self, _: Attempt) -> Result<Completion, ApiError> {
        Err(denied())
    }
}

impl Store for Vault {
    type Save = Save;
    type Renewal = Renew;

    fn prepare(
        &mut self,
        key: &Account,
        action: Action,
    ) -> Result<Prepared<Save, Renew>, ApiError> {
        assert_eq!(key.backend(), "https://api.staging.6529.io/api");
        assert_eq!(key.client(), "native");
        assert_eq!(key.address(), WHO);
        assert_eq!(key.profile(), "viewer");
        let store = &self.0;
        if store.broken.get()
            || store.deleting.get()
            || store.pending.get() != (action == Action::Recover)
        {
            return Err(denied());
        }
        let mut rotation = None;
        if action != Action::Login {
            if !store.saved.get() {
                return Err(denied());
            }
            rotation = Some(Renew);
            store.pending.set(true);
        }
        Ok(Prepared {
            save: Save(store.clone()),
            rotation,
        })
    }

    fn disconnect(&mut self, key: &Account) -> Result<(), ApiError> {
        assert_eq!(key.address(), WHO);
        self.0.deleting.set(true);
        if self.0.error.get() {
            return Err(denied());
        }
        self.0.saved.set(false);
        self.0.pending.set(false);
        self.0.deleting.set(false);
        Ok(())
    }
}

fn who() -> Vec<DirectAccount> {
    vec![DirectAccount {
        address: WHO.to_string(),
        profile_id: "viewer".into(),
    }]
}

#[test]
fn pending_does_not_arm_and_interruption_does_not_revive() {
    let disk = Rc::new(Disk::default());
    let mut owner = AccountOwner::new(Vault(disk));
    let (started, work) = owner.begin(who(), 0, Action::Login, None, || true).unwrap();
    let first = owner.generation().unwrap();
    assert!(owner.active().is_none());
    assert_eq!(owner.status(), Status::Pending);
    assert!(matches!(work, Exchange::Login(_)));
    owner.interrupt();
    assert!(!started.current());
    assert_eq!(owner.status(), Status::Inactive);
    let (fresh, _) = owner.begin(who(), 0, Action::Login, None, || true).unwrap();
    assert!(owner.disconnect(&first).is_err());
    drop(started);
    assert!(fresh.current());
    drop(fresh);
    assert_eq!(owner.status(), Status::Inactive);
}

#[test]
fn restore_error_cannot_enroll_or_overwrite_a_saved_entry() {
    let disk = Rc::new(Disk::default());
    disk.saved.set(true);
    disk.broken.set(true);
    let mut owner = AccountOwner::new(Vault(disk.clone()));
    assert!(owner.begin(who(), 0, Action::Login, None, || true).is_err());
    assert!(owner.active().is_none());
    assert!(disk.saved.get());
    assert_eq!(disk.writes.get(), 0);
}

#[test]
fn interrupted_renewal_requires_an_explicit_recovery_after_restart() {
    let disk = Rc::new(Disk::default());
    disk.saved.set(true);
    let mut owner = AccountOwner::new(Vault(disk.clone()));
    let (prior, _) = owner.begin(who(), 0, Action::Renew, None, || true).unwrap();
    assert!(disk.pending.get());
    drop(owner);
    assert!(!prior.current());
    let mut next = AccountOwner::new(Vault(disk.clone()));
    for op in [Action::Login, Action::Renew] {
        assert!(next.begin(who(), 0, op, None, || true).is_err());
    }
    let (fresh, work) = next
        .begin(who(), 0, Action::Recover, None, || true)
        .unwrap();
    assert!(fresh.current());
    assert!(matches!(work, Exchange::Renew(..)));
    assert!(next.active().is_none());
}

#[test]
fn disconnect_fails_closed_and_retries_cleanup_only() {
    let disk = Rc::new(Disk::default());
    disk.saved.set(true);
    disk.error.set(true);
    let mut owner = AccountOwner::new(Vault(disk.clone()));
    let (old, _) = owner.begin(who(), 0, Action::Renew, None, || true).unwrap();
    let id = owner.generation().unwrap();
    assert!(old.current() && !disk.deleting.get());
    assert!(owner.disconnect(&id).is_err());
    assert!(disk.deleting.get() && !old.current());
    assert_eq!(owner.status(), Status::CleanupRequired);
    assert!(
        owner
            .begin(who(), 0, Action::Recover, None, || true)
            .is_err()
    );
    let mut other = AccountOwner::new(Vault(disk.clone()));
    assert!(other.begin(who(), 0, Action::Login, None, || true).is_err());
    disk.error.set(false);
    owner.disconnect(&id).unwrap();
    owner.disconnect(&id).unwrap();
    assert_eq!(owner.status(), Status::Inactive);
    assert!(!disk.saved.get() && !disk.pending.get() && !disk.deleting.get());
    assert!(owner.active().is_none());
}

#[test]
fn diagnostics_cannot_format_account_or_provider_data() {
    let disk = Rc::new(Disk::default());
    let mut owner = AccountOwner::new(Vault(disk));
    let (ticket, work) = owner.begin(who(), 0, Action::Login, None, || true).unwrap();
    let generation = owner.generation().unwrap();
    let key = Account {
        address: WHO.into(),
        profile: "viewer".into(),
    };
    let provider = Prepared {
        save: WHO,
        rotation: Some("private"),
    };
    assert_eq!(
        format!("{owner:?} {key:?} {ticket:?} {work:?} {generation:?} {provider:?}"),
        "AccountOwner { .. } Account { .. } Pending { .. } Exchange { .. } Generation { .. } Prepared { .. }"
    );
}
