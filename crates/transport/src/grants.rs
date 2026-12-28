//! Grant proofs learned from relays, as a [`RightsSource`].
//!
//! CRP carries each event's grant proof with it. A proof is self-verifying
//! (the wallet signed it, and its id is the digest of what was signed), so a
//! relay cannot invent one: the cache keeps only proofs whose terms match
//! their signed message and whose wallet signature verifies or needs a
//! contract-wallet check, and `check_event` checks them again for every
//! event.

use crate::model::WaveRef;
use crate::ports::{Anchor, RightsSource, Tier, WavePolicyView};
use client_events::revocation::SignedRevocation;
use client_events::verify::{GrantCheck, GrantProof, check_grant};
use std::collections::HashMap;
use std::sync::Mutex;

/// Verified grant proofs, and verified revocations, by lowercase grant id.
#[derive(Debug, Default)]
pub struct GrantCache {
    grants: Mutex<HashMap<String, GrantProof>>,
    revocations: Mutex<HashMap<String, SignedRevocation>>,
}

impl GrantCache {
    /// Keeps a proof if it checks out; returns whether it does.
    pub fn insert(&self, g: &GrantProof) -> bool {
        if check_grant(g) == GrantCheck::Invalid {
            return false;
        }
        if let Ok(mut m) = self.grants.lock() {
            m.entry(g.id.to_ascii_lowercase())
                .or_insert_with(|| g.clone());
        }
        true
    }

    /// Keeps a revocation if the grant's wallet signed it; returns whether
    /// it did.
    pub fn insert_revocation(&self, r: &SignedRevocation, g: &GrantProof) -> bool {
        if r.verify(g).is_err() {
            return false;
        }
        self.insert(g);
        if let Ok(mut m) = self.revocations.lock() {
            m.insert(r.grant_id.to_ascii_lowercase(), r.clone());
        }
        true
    }

    /// How many revocations are held.
    pub fn revocation_count(&self) -> usize {
        self.revocations.lock().map_or(0, |m| m.len())
    }

    pub fn len(&self) -> usize {
        self.grants.lock().map_or(0, |m| m.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl RightsSource for GrantCache {
    fn finalized_head(&self) -> Anchor {
        0
    }
    fn grant(&self, auth_ref: &str) -> Option<GrantProof> {
        self.grants
            .lock()
            .ok()
            .and_then(|m| m.get(&auth_ref.to_ascii_lowercase()).cloned())
    }
    fn revocation_cutoff(&self, _: &str) -> Option<u64> {
        None
    }
    fn wave_policy_at(&self, _: &WaveRef, _: Anchor) -> Option<WavePolicyView> {
        None
    }
    fn tier_at(&self, _: &WaveRef, _: &str, _: Anchor) -> Tier {
        Tier::T0
    }
    fn revocation(&self, auth_ref: &str) -> Option<SignedRevocation> {
        self.revocations
            .lock()
            .ok()
            .and_then(|m| m.get(&auth_ref.to_ascii_lowercase()).cloned())
    }
}
