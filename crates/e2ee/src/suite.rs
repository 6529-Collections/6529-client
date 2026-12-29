//! Moving this device to a new MLS ciphersuite while keeping its history
//! (D172, plan C+), as the web does (frontend #4748).
//!
//! When the host's current suite (`EngineOptions::ciphersuite`) is not one
//! the stored device's grant admits, the device cannot join groups on it.
//! So, on engine start:
//!
//! - **Dropped:** the device record (its key and grant), the MLS state (every
//!   group's keys and the device's KeyPackages), the outbox with its unsent
//!   local echoes and changes, and the backup state (it is tied to the
//!   device key).
//! - **Kept:** every conversation and message and the read cursors. The trust
//!   pins carry over into the next device record.
//! - **Marked:** each conversation on another suite becomes `superseded`:
//!   readable, and read-only (`E2EE_SUPERSEDED`).
//!
//! The engine then needs enrollment, with the usual single prompt.
//! [`Engine::upgrade`] reports the move until then, so a UI can show upgrade
//! copy. Afterwards `restart(g)` continues a superseded conversation on the
//! current suite. It does so once: later calls return the same successor.

use crate::engine::{Engine, Extra, GroupRuntime, SUITE_MOVE};
use crate::error::{E2eeError, Result};
use crate::messages::settle_all;
use crate::records::{GroupStatus, StoredDevice, SuiteMove};

/// What `upgrade` reports: the device moved off an earlier suite and has
/// not enrolled again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upgrade {
    /// Conversations kept read-only.
    pub superseded: usize,
}

impl Engine {
    /// Drops `old` and everything tied to its key, keeps the history, and
    /// marks the conversations on other suites superseded, in one write.
    pub(crate) fn move_to_current_suite(&mut self, old: StoredDevice) -> Result<()> {
        if self.disposed {
            return Err(E2eeError::code("E2EE_DISPOSED"));
        }
        let current = self.opts.ciphersuite;
        let mut changed = Vec::new();
        let mut settled = Vec::new();
        let mut superseded = 0;
        for g in self.store.groups()? {
            // Unsent changes go with the outbox too.
            let ahead = !(g.settled.is_empty() && g.sent_changes.is_empty());
            let mut rt = GroupRuntime::new(g);
            settle_all(&mut rt, &self.opts.profile_id, &old.device_key);
            settled.extend(rt.messages.into_values());
            let mut g = rt.record;
            let readable = matches!(
                g.status,
                GroupStatus::Active | GroupStatus::Invalid | GroupStatus::Restored
            );
            if g.ciphersuite != current && readable {
                g.status = GroupStatus::Superseded;
                g.pending_commit = None;
                g.delayed = false;
                superseded += 1;
                changed.push(g);
            } else if ahead {
                changed.push(g);
            }
        }
        // Unsent local echoes go with the outbox: they can never be sent.
        let unsent: Vec<(String, String)> = self
            .store
            .outbox()?
            .into_iter()
            .map(|o| (o.g, o.id))
            .collect();
        let record = SuiteMove {
            superseded,
            from: old.grant.signed_suites(),
            to: current,
            at: self.now(),
            trust: old.trust.clone(),
        };
        match self
            .store
            .supersede_device(self.state_version, &changed, &settled, &unsent, &record)
        {
            Ok(()) => self.state_version += 1,
            Err(crate::store::StoreError::Conflict) => {
                self.disposed = true;
                return Err(E2eeError::Store(crate::store::StoreError::Conflict));
            }
            Err(e) => return Err(e.into()),
        }
        self.device = None;
        self.mls = None;
        self.last_state = None;
        self.timers.clear();
        Ok(())
    }

    /// Non-`None` while this device has moved off an earlier suite and not
    /// enrolled again (the web's `getUpgrade`).
    pub fn upgrade(&self) -> Option<Upgrade> {
        if self.status == crate::types::EngineStatus::Ready {
            return None;
        }
        self.store
            .get_aux::<SuiteMove>(SUITE_MOVE)
            .ok()
            .flatten()
            .map(|m| Upgrade {
                superseded: m.superseded,
            })
    }

    /// The successor of superseded conversation `g`: the conversation that
    /// continues it on the current suite, made on the first call (the web's
    /// `restart` on a superseded conversation). People who cannot be reached
    /// on the current suite yet are skipped; `E2EE_NO_DEVICES` (or the
    /// policy's code) when nobody can be.
    pub(crate) fn restart_superseded(&mut self, g: &str) -> Result<String> {
        let rt = self
            .groups
            .get(g)
            .ok_or(E2eeError::code("E2EE_NO_CONVERSATION"))?;
        if let Some(next) = rt.record.successor.clone()
            && self.groups.contains_key(&next)
        {
            return Ok(next);
        }
        let targets = self.restart_targets(rt);
        let kind = rt.record.metadata.kind;
        let name = rt.record.metadata.name.clone();
        let next = self.create_conversation(&targets, kind, name.as_deref())?;
        if next == g {
            return Err(E2eeError::code("E2EE_SUPERSEDED"));
        }
        let now = self.now();
        let mut old = self
            .groups
            .remove(g)
            .ok_or(E2eeError::code("E2EE_NO_CONVERSATION"))?;
        let mut new = self
            .groups
            .remove(&next)
            .ok_or(E2eeError::code("E2EE_NO_CONVERSATION"))?;
        old.record.successor = Some(next.clone());
        old.record.updated_at = now;
        new.record.predecessor = Some(g.to_string());
        let r = self.checkpoint(&mut [&mut old, &mut new], Extra::skip_wasm());
        self.groups.insert(g.to_string(), old);
        self.groups.insert(next.clone(), new);
        r?;
        Ok(next)
    }
}
