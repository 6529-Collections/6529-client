//! Single foreground direct-account owner. No account authority is derived
//! from notification contents, browser storage, IPC or a restored label.
use crate::{
    coordinator::{Capture, Coordinator, Delivery},
    direct_stage::{NativeTap, validate_roster},
};
use client_core::api::{
    ApiError, Environment,
    mobile_reply::{Attempt, Completion, NativePersistence, WalletChallenge},
    native_reader::scene::DirectAccount,
};
use std::{cell::Cell, rc::Rc};

/// A store must additionally scope its records to this app installation.
/// These identifiers are public metadata, never evidence of authentication.
pub struct Account {
    address: String,
    profile: String,
}

impl Account {
    pub fn backend(&self) -> &'static str {
        Environment::Staging.api_base()
    }
    pub fn client(&self) -> &'static str {
        "native"
    }
    pub fn address(&self) -> &str {
        &self.address
    }
    pub fn profile(&self) -> &str {
        &self.profile
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Login,
    Renew,
    Recover,
}

/// The secure provider supplies a single-use worker job, bound to an
/// authenticated account and its durably journaled refresh request ID.
/// Only this worker should invoke Attempt::refresh. Never use a second store.
pub trait Rotation: Send {
    fn exchange(self, attempt: Attempt) -> Result<Completion, ApiError>;
}

pub struct Prepared<S, R> {
    pub save: S,
    pub rotation: Option<R>,
}

/// Called on the serial account lane. A restore error must never be treated
/// as an empty store. A pending rotation blocks new exchanges until explicit
/// recovery with the original request ID, or an explicit disconnect.
/// Save must atomically compare the active account, durable generation,
/// validity predicate and disconnect tombstone at its commit point.
pub trait Store {
    type Save: NativePersistence;
    type Renewal: Rotation;

    fn prepare(
        &mut self,
        key: &Account,
        action: Action,
    ) -> Result<Prepared<Self::Save, Self::Renewal>, ApiError>;

    /// Atomically tombstone the generation before cleanup. Idempotent.
    /// On failure, deny restores and retain a durable cleanup intent.
    /// This is local removal, not a claim of server revocation.
    fn disconnect(&mut self, key: &Account) -> Result<(), ApiError>;
}

/// Send only the exchange to a worker. There is no arbitrary choice of
/// exchange method after preparing the account transaction.
pub enum Exchange<R> {
    Login(Login),
    Renew(Renewal<R>),
}

pub struct Login(Attempt);
pub struct Renewal<R>(Attempt, R);

impl Login {
    pub fn challenge(self) -> Result<WalletChallenge, ApiError> {
        self.0.challenge()
    }
}

impl<R: Rotation> Renewal<R> {
    pub fn exchange(self) -> Result<Completion, ApiError> {
        self.1.exchange(self.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Inactive,
    Pending,
    Active,
    CleanupRequired,
}

struct Selection {
    key: Account,
    capture: Capture,
    committed: Cell<bool>,
}

/// Native identity token. Not serializable and cannot outlive its selection.
#[derive(Clone)]
pub struct Generation(std::rc::Weak<Selection>);

/// Keep this on the UI executor. Revoke on cancellation, task loss or error.
/// A delayed completion can never activate a replacement.
pub struct Pending<S> {
    selection: Rc<Selection>,
    save: S,
}
pub type Started<V> = (Pending<<V as Store>::Save>, Exchange<<V as Store>::Renewal>);

impl<S> Pending<S> {
    pub fn current(&self) -> bool {
        self.selection.capture.current()
    }
}

impl<S: NativePersistence> Pending<S> {
    pub async fn accept(mut self, reply: Completion) -> Result<(), ApiError> {
        let selection = &self.selection;
        selection.capture.accept(reply, &mut self.save).await?;
        if !selection.capture.current() {
            return Err(denied());
        }
        selection.committed.set(true);
        Ok(())
    }
}

impl<S> Drop for Pending<S> {
    fn drop(&mut self) {
        if !self.selection.committed.get() {
            self.selection.capture.revoke();
        }
    }
}

/// Exactly one trusted native owner per activity scene. The account provider
/// retains the encrypted journal. Recreating this object restores no grants.
pub struct AccountOwner<V> {
    coordinator: Coordinator,
    store: V,
    selection: Option<Rc<Selection>>,
    cleanup_required: bool,
}

impl<V: Store> AccountOwner<V> {
    pub fn new(store: V) -> Self {
        Self {
            coordinator: Coordinator::default(),
            store,
            selection: None,
            cleanup_required: false,
        }
    }

    /// Only for a direct profile verified by the native account provider.
    /// The foreground predicate must permanently fail for a lost scene.
    pub fn begin(
        &mut self,
        mut accounts: Vec<DirectAccount>,
        selected: usize,
        action: Action,
        gate: Option<String>,
        foreground: impl Fn() -> bool + 'static,
    ) -> Result<Started<V>, ApiError> {
        self.interrupt();
        if self.cleanup_required || !validate_roster(&mut accounts, selected) || !foreground() {
            return Err(denied());
        }
        let account = &accounts[selected];
        let key = Account {
            address: account.address.clone(),
            profile: account.profile_id.clone(),
        };
        let (capture, attempt) = self
            .coordinator
            .begin(accounts, selected, gate, foreground)?;
        let selection = Rc::new(Selection {
            key,
            capture,
            committed: Cell::new(false),
        });
        self.selection = Some(selection.clone());
        let Ok(prepared) = self.store.prepare(&selection.key, action) else {
            self.interrupt();
            return Err(denied());
        };
        let ticket = Pending {
            selection,
            save: prepared.save,
        };
        if !ticket.current() {
            return Err(denied());
        }
        let work = match (action, prepared.rotation) {
            (Action::Login, None) => Exchange::Login(Login(attempt)),
            (Action::Renew | Action::Recover, Some(provider)) => {
                Exchange::Renew(Renewal(attempt, provider))
            }
            _ => return Err(denied()),
        };
        Ok((ticket, work))
    }

    pub fn status(&self) -> Status {
        if self.cleanup_required {
            return Status::CleanupRequired;
        }
        match self.selection.as_ref() {
            Some(s) if s.capture.current() => {
                if s.committed.get() {
                    Status::Active
                } else {
                    Status::Pending
                }
            }
            _ => Status::Inactive,
        }
    }

    pub fn active(&self) -> Option<&Account> {
        if self.status() != Status::Active {
            return None;
        }
        self.selection.as_ref().map(|s| &s.key)
    }

    /// Bind disconnect and delayed notification callbacks before dispatch.
    /// This is available even while pending for an explicit sign-out.
    pub fn generation(&self) -> Option<Generation> {
        self.selection
            .as_ref()
            .map(|s| Generation(Rc::downgrade(s)))
    }

    fn matches(&self, generation: &Generation) -> bool {
        self.selection
            .as_ref()
            .is_some_and(|s| generation.0.ptr_eq(&Rc::downgrade(s)))
    }

    pub fn tap(&self, generation: &Generation, action: NativeTap) -> Option<Delivery> {
        if !self.matches(generation) {
            return None;
        }
        self.active()?;
        self.selection.as_ref()?.capture.tap(action)
    }

    /// Lock, loss of scene or account transition. Retain the store key for
    /// explicit local removal. Returning to foreground requires a fresh begin.
    pub fn interrupt(&mut self) {
        self.coordinator.clear();
    }

    /// Disconnect the selected account only. Repeating after a storage error
    /// retries removal, never login. No network operation occurs here.
    pub fn disconnect(&mut self, generation: &Generation) -> Result<(), ApiError> {
        if let Some(selection) = self.selection.as_ref() {
            if !self.matches(generation) {
                return Err(denied());
            }
            self.coordinator.clear();
            self.cleanup_required = true;
            self.store.disconnect(&selection.key)?;
            self.selection = None;
            self.cleanup_required = false;
        }
        Ok(())
    }
}

fn denied() -> ApiError {
    ApiError::Decode("Native selection unavailable".into())
}

// Never format a provider, account identifier, pending exchange or grant.
macro_rules! opaque {
    ($name:ident $(<$($param:ident),+>)?) => {
        impl $(<$($param),+>)? std::fmt::Debug for $name $(<$($param),+>)? {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

opaque!(Account);
opaque!(Prepared<S, R>);
opaque!(Exchange<R>);
opaque!(Login);
opaque!(Renewal<R>);
opaque!(Generation);
opaque!(Pending<S>);
opaque!(AccountOwner<V>);

#[cfg(test)]
mod tests;
