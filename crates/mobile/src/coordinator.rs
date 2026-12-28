//! Native foreground account owner. All methods run on one native UI executor.
//! Only the typed login/refresh attempt is moved to a blocking worker. No
//! account setter, raw reply, generation, or task crosses a WebView boundary.
use crate::direct_stage::{DirectReader, NativeTap, Selection, validate_roster};
use crate::platform::core6529_reader_v2;
use client_core::api::{
    ApiError,
    mobile_reply::{Attempt, Completion, NativePersistence},
    native_reader::scene::DirectAccount,
};
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
};

/// Own this in the native account service. Dropping it retires all callbacks.
#[derive(Default)]
pub struct Coordinator {
    owner: Option<Rc<Binding>>,
}

/// Scene callbacks are weak and identify exactly one account transition, even
/// when the same wallet is selected again. Do not derive identity from a tap.
#[derive(Clone)]
pub struct Capture(Weak<Binding>);

struct Binding {
    reader: RefCell<DirectReader>,
    tag: Selection,
    accounts: Vec<DirectAccount>,
    selected: usize,
    foreground: Box<dyn Fn() -> bool>,
    revoked: Cell<bool>,
    saved: Cell<bool>,
    operation: Cell<Option<i64>>,
}

impl Binding {
    fn revoke(&self) {
        if !self.revoked.replace(true) {
            self.operation.set(None);
            self.reader.borrow_mut().clear();
        }
    }

    fn current(&self) -> bool {
        // The host may synchronously report a transition during its check.
        // Never hold a reader borrow across a host call or suspension.
        if self.revoked.get() || !(self.foreground)() {
            self.revoke();
            return false;
        }
        !self.revoked.get()
    }
}

impl Coordinator {
    /// Invalidate before login, refresh, profile change, lock, loss of scene,
    /// document replacement or sign-out. Native logout remains host-owned.
    pub fn clear(&mut self) {
        if let Some(old) = self.owner.take() {
            old.revoke();
        }
    }

    /// Accounts must come from the trusted direct-account provider. Capture
    /// its exact generation AND native scene/document identity in foreground.
    /// The predicate must stay false after either changes. Do not capture the
    /// coordinator strongly. Wire scene loss to Capture::revoke synchronously.
    pub fn begin(
        &mut self,
        mut accounts: Vec<DirectAccount>,
        selected: usize,
        gate: Option<String>,
        foreground: impl Fn() -> bool + 'static,
    ) -> Result<(Capture, Attempt), ApiError> {
        self.clear();
        if !validate_roster(&mut accounts, selected) || !foreground() {
            return Err(unavailable());
        }
        let mut reader = DirectReader::default();
        let (tag, attempt) = reader.changing(&accounts[selected].address, gate)?;
        let binding = Rc::new(Binding {
            reader: RefCell::new(reader),
            tag,
            accounts,
            selected,
            foreground: Box::new(foreground),
            revoked: Cell::new(false),
            saved: Cell::new(false),
            operation: Cell::new(None),
        });
        if !binding.current() {
            return Err(unavailable());
        }
        let capture = Capture(Rc::downgrade(&binding));
        self.owner = Some(binding);
        Ok((capture, attempt))
    }
}

impl Drop for Coordinator {
    fn drop(&mut self) {
        self.clear();
    }
}

fn unavailable() -> ApiError {
    ApiError::Decode("Direct account no longer available".into())
}

impl Capture {
    fn live(&self) -> Option<Rc<Binding>> {
        self.0.upgrade().filter(|b| b.current())
    }

    /// This applies to the pending account too and cannot authorize a route.
    pub fn current(&self) -> bool {
        self.live().is_some()
    }

    pub fn revoke(&self) {
        if let Some(b) = self.0.upgrade() {
            b.revoke();
        }
    }

    /// Accept only the ordinary native transport's typed completion. The
    /// existing persistence driver must check validity atomically at commit.
    /// No second save or login is attempted. If the selection was superseded,
    /// the host still owns its usual refresh recovery policy.
    pub async fn accept(
        &self,
        completed: Completion,
        driver: &mut impl NativePersistence,
    ) -> Result<(), ApiError> {
        let b = self.live().ok_or_else(unavailable)?;
        let save = b
            .reader
            .borrow()
            .pending_save(&b.tag, completed, &b.accounts[b.selected], || {
                !b.revoked.get()
            })
            .ok_or_else(unavailable)?;
        let receipt = match save.persist(driver, || b.current()).await {
            Ok(receipt) => receipt,
            Err(err) => {
                b.revoke();
                return Err(err);
            }
        };
        if !b.current() {
            return Err(unavailable());
        }
        let copies = b
            .accounts
            .iter()
            .map(|a| DirectAccount {
                address: a.address.clone(),
                profile_id: a.profile_id.clone(),
            })
            .collect();
        let committed = b
            .reader
            .borrow_mut()
            .commit(&b.tag, receipt, copies, b.selected, || !b.revoked.get());
        if !committed || !b.current() {
            b.revoke();
            return Err(unavailable());
        }
        b.saved.set(true);
        Ok(())
    }

    /// Call once for a fresh native action. A replacement invalidates its
    /// predecessor even if malformed. Report a non-action via cancel_tap().
    pub fn tap(&self, tap: NativeTap) -> Option<Delivery> {
        let b = self.live()?;
        self.cancel_tap();
        if !b.saved.get()
            || tap.recipient != b.accounts[b.selected].profile_id
            || tap.wave.len() != 36
            || !tap.wave.bytes().enumerate().all(|(i, v)| match i {
                8 | 13 | 18 | 23 => v == b'-',
                _ => v.is_ascii_digit() || (b'a'..=b'f').contains(&v),
            })
        {
            return None;
        }
        let bound = NativeTap {
            notification: tap.notification,
            recipient: tap.recipient.clone(),
            wave: tap.wave.clone(),
            hint: tap.hint,
        };
        let id = b
            .reader
            .borrow_mut()
            .tap(&b.tag, tap, || !b.revoked.get())?;
        b.operation.set(Some(id));
        let delivery = Delivery {
            capture: self.clone(),
            id,
            address: b.accounts[b.selected].address.clone(),
            bound,
        };
        delivery.current().then_some(delivery)
    }

    pub fn cancel_tap(&self) {
        if let Some(b) = self.0.upgrade()
            && let Some(id) = b.operation.take()
        {
            core6529_reader_v2(id, 0);
        }
    }
}

/// Keep this object for exactly one native prompt. The host must recheck
/// current() inside each UI callback and before navigation. Dropping it
/// cancels an outstanding operation, never a newer selection.
pub struct Delivery {
    capture: Capture,
    id: i64,
    address: String,
    bound: NativeTap,
}

impl Delivery {
    pub fn current(&self) -> bool {
        self.capture
            .live()
            .is_some_and(|b| b.operation.get() == Some(self.id))
    }

    /// The native host constructs the platform reader from this one tuple.
    /// The notification ID, Wave and hint cannot be supplied separately.
    pub fn binding(&self) -> Option<(i64, &str, &NativeTap)> {
        self.current()
            .then_some((self.id, &self.address, &self.bound))
    }

    /// Before polling, pass only this pair to the native UI adapter. Retain
    /// the delivery on its original executor and recheck current() throughout.
    /// The binding must match the armed job in this library.
    pub fn pending_route(&self) -> Option<(i64, [u8; 224])> {
        let (id, address, tap) = self.binding()?;
        let frame = crate::platform::pending_route(id, address, tap)?;
        self.current().then_some((id, frame))
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        if let Some(b) = self.capture.0.upgrade()
            && b.operation.get() == Some(self.id)
        {
            self.capture.cancel_tap();
        }
    }
}

impl std::fmt::Debug for Coordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Coordinator").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Capture").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
