//! Device records fetched from the delivery service, with this client's own
//! verification of every grant and revocation (the web's
//! `lib/e2ee/engine/directory.ts`). The server says which profile a device
//! belongs to; the client checks that a wallet granted the key and that a
//! revocation was signed by a device allowed to revoke it.

use crate::api::{ApiDevice, E2eeApi};
use crate::error::{E2eeError, Result};
use crate::grant::{GrantVerification, parse_credential_identity, verify_grant};
use crate::mls::{revoke_digest, verify_ed25519};
use crate::records::Leaf;
use std::collections::HashMap;

const DEVICE_TTL_MS: i64 = 5 * 60_000;
const PROFILE_DEVICES_TTL_MS: i64 = 5 * 60_000;

/// Whether a wallet is pinned for a person (`engine/trust.rs`): `None` while
/// this profile has pinned no wallet for that person yet.
pub type PinnedWallet<'a> = &'a dyn Fn(&str, &str) -> Option<bool>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationState {
    None,
    Verified,
    Unverified,
}

/// The 2.3 / 8.1 check of one leaf.
#[derive(Clone, Debug)]
pub struct LeafCheck {
    pub ok: bool,
    pub profile_id: Option<String>,
    pub record: Option<ApiDevice>,
    pub reason: Option<&'static str>,
}

struct Cached<T> {
    value: T,
    fetched_at: i64,
}

/// The device directory (caches by device and by profile).
#[derive(Default)]
pub struct DeviceDirectory {
    devices: HashMap<String, Cached<ApiDevice>>,
    missing: HashMap<String, i64>,
    profiles: HashMap<String, Cached<Vec<ApiDevice>>>,
    verifications: HashMap<String, GrantVerification>,
    revocations: HashMap<String, RevocationState>,
    /// Bumps whenever cached device data changes.
    pub version: u64,
}

impl std::fmt::Debug for DeviceDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceDirectory")
            .field("devices", &self.devices.len())
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

fn is_not_found(e: &E2eeError) -> bool {
    matches!(e, E2eeError::Api(a) if a.status == 404)
}

impl DeviceDirectory {
    /// Seeds records obtained elsewhere (claims, /me, profile lists).
    pub fn seed(&mut self, records: &[ApiDevice], now: i64) {
        for record in records {
            let key = record.device_key.to_ascii_lowercase();
            let changed = self.devices.get(&key).is_none_or(|p| {
                p.value.revoked_at != record.revoked_at
                    || p.value.grant_id != record.grant_id
                    || p.value.label != record.label
            });
            if changed {
                self.version += 1;
                self.verifications
                    .retain(|k, _| !k.starts_with(&format!("{key}:")));
                self.revocations.remove(&key);
            }
            self.devices.insert(
                key.clone(),
                Cached {
                    value: record.clone(),
                    fetched_at: now,
                },
            );
            self.missing.remove(&key);
        }
    }

    pub fn cached(&self, device_key: &str) -> Option<&ApiDevice> {
        self.devices
            .get(&device_key.to_ascii_lowercase())
            .map(|c| &c.value)
    }

    pub fn profile_of(&self, device_key: &str) -> Option<String> {
        self.cached(device_key).map(|d| d.profile_id.clone())
    }

    pub fn invalidate_device(&mut self, device_key: &str) {
        let key = device_key.to_ascii_lowercase();
        if let Some(c) = self.devices.get_mut(&key) {
            c.fetched_at = i64::MIN / 2;
        }
        self.missing.remove(&key);
        self.revocations.remove(&key);
    }

    pub fn invalidate_profile(&mut self, profile_id: &str) {
        let prefix = format!("{profile_id}|");
        self.profiles.retain(|k, _| !k.starts_with(&prefix));
        for c in self.devices.values_mut() {
            if c.value.profile_id == profile_id {
                c.fetched_at = i64::MIN / 2;
            }
        }
    }

    /// `None` when the server does not know the device; a network failure
    /// is `E2eeError::Retryable`.
    pub fn get_device(
        &mut self,
        api: &dyn E2eeApi,
        device_key: &str,
        now: i64,
        max_age_ms: Option<i64>,
    ) -> Result<Option<ApiDevice>> {
        let max_age = max_age_ms.unwrap_or(DEVICE_TTL_MS);
        let key = device_key.to_ascii_lowercase();
        if let Some(c) = self.devices.get(&key)
            && now - c.fetched_at <= max_age
        {
            return Ok(Some(c.value.clone()));
        }
        if !self.devices.contains_key(&key)
            && let Some(at) = self.missing.get(&key)
            && now - at <= max_age
        {
            return Ok(None);
        }
        match api.get_device(&key) {
            Ok(record) => {
                self.seed(std::slice::from_ref(&record), now);
                Ok(Some(record))
            }
            Err(e) => {
                let e = E2eeError::Api(e);
                if is_not_found(&e) {
                    self.missing.insert(key, now);
                    return Ok(None);
                }
                if let Some(c) = self.devices.get(&key)
                    && !e.is_networkish()
                {
                    return Ok(Some(c.value.clone()));
                }
                Err(E2eeError::Retryable("device lookup failed".into()))
            }
        }
    }

    /// The profile's devices that can join groups on `suite` (cached per
    /// profile and suite).
    pub fn get_profile_devices(
        &mut self,
        api: &dyn E2eeApi,
        profile_id: &str,
        suite: u16,
        now: i64,
    ) -> Result<Vec<ApiDevice>> {
        let cache_key = format!("{profile_id}|{suite}");
        if let Some(c) = self.profiles.get(&cache_key)
            && now - c.fetched_at <= PROFILE_DEVICES_TTL_MS
        {
            return Ok(c.value.clone());
        }
        match api.get_profile_devices(profile_id, suite) {
            Ok(devices) => {
                self.seed(&devices, now);
                self.profiles.insert(
                    cache_key,
                    Cached {
                        value: devices.clone(),
                        fetched_at: now,
                    },
                );
                Ok(devices)
            }
            Err(e) => {
                if let Some(c) = self.profiles.get(&cache_key) {
                    return Ok(c.value.clone());
                }
                if e.status == 404 {
                    return Ok(vec![]);
                }
                Err(E2eeError::Retryable("profile devices lookup failed".into()))
            }
        }
    }

    /// Grant verification at `at_ms` (cached per device and grant when it
    /// is "now").
    pub fn verify(
        &mut self,
        record: &ApiDevice,
        now: i64,
        at_ms: Option<i64>,
    ) -> GrantVerification {
        let key = format!(
            "{}:{}",
            record.device_key.to_ascii_lowercase(),
            record.grant_id
        );
        let at = at_ms.unwrap_or(now);
        if at_ms.is_none()
            && let Some(c) = self.verifications.get(&key)
            && c.ok
            && record.grant.expires_at * 1000 > at
        {
            return c.clone();
        }
        let result = verify_grant(record, at, None);
        if at_ms.is_none() {
            self.verifications.insert(key, result.clone());
        }
        result
    }

    /// The cached "verified by this client" flag (no network).
    pub fn is_verified(&self, device_key: &str) -> bool {
        self.cached(device_key).is_some_and(|r| {
            let key = format!("{}:{}", r.device_key.to_ascii_lowercase(), r.grant_id);
            self.verifications.get(&key).is_some_and(|v| v.verified)
        })
    }

    /// Forgets revocation verdicts (the pinned wallets changed).
    pub fn reset_revocations(&mut self) {
        if !self.revocations.is_empty() {
            self.revocations.clear();
            self.version += 1;
        }
    }

    /// A device revokes itself, or another device of the same person whose
    /// grant was signed by a wallet pinned for that person and verifies at
    /// the revocation time. Before anything is pinned for the person, the
    /// listed owner is all there is to go on.
    fn trusted_revoker(
        &mut self,
        revoker: &ApiDevice,
        record: &ApiDevice,
        revoked_at_secs: i64,
        now: i64,
        pinned: PinnedWallet<'_>,
    ) -> bool {
        if revoker.device_key.eq_ignore_ascii_case(&record.device_key) {
            return true;
        }
        if revoker.profile_id != record.profile_id {
            return false;
        }
        match pinned(&record.profile_id, &revoker.grant.wallet) {
            None => true,
            Some(false) => false,
            Some(true) => {
                let v = self.verify(revoker, now, Some(revoked_at_secs * 1000));
                v.ok && v.verified
            }
        }
    }

    /// A revocation counts only when its signature verifies (2.4).
    pub fn revocation_state(
        &mut self,
        api: &dyn E2eeApi,
        record: &ApiDevice,
        now: i64,
        pinned: PinnedWallet<'_>,
    ) -> Result<RevocationState> {
        let Some(revocation) = record
            .revocation
            .as_ref()
            .filter(|_| record.revoked_at.is_some())
        else {
            return Ok(if record.revoked_at.is_none() {
                RevocationState::None
            } else {
                RevocationState::Unverified
            });
        };
        let key = record.device_key.to_ascii_lowercase();
        if let Some(s) = self.revocations.get(&key) {
            return Ok(*s);
        }
        let mut state = RevocationState::Unverified;
        let digest = revoke_digest(
            &record.device_key,
            &revocation.revoker_device_key,
            u64::try_from(revocation.revoked_at).unwrap_or(0),
        );
        if let Some(d) = digest
            && verify_ed25519(&revocation.revoker_device_key, &d, &revocation.signature)
        {
            let revoker = if revocation.revoker_device_key.eq_ignore_ascii_case(&key) {
                Some(record.clone())
            } else {
                self.get_device(api, &revocation.revoker_device_key, now, None)?
            };
            if let Some(r) = revoker
                && self.trusted_revoker(&r, record, revocation.revoked_at, now, pinned)
            {
                state = RevocationState::Verified;
            }
        }
        self.revocations.insert(key, state);
        Ok(state)
    }

    /// 2.3 / 8.1: the credential parses, the device record matches it, the
    /// grant verifies at `at_ms`, and the device was not revoked before.
    pub fn check_leaf(
        &mut self,
        api: &dyn E2eeApi,
        leaf: &Leaf,
        at_ms: i64,
        now: i64,
        pinned: PinnedWallet<'_>,
    ) -> Result<LeafCheck> {
        let fail = |reason: &'static str, record: Option<ApiDevice>| LeafCheck {
            ok: false,
            profile_id: record.as_ref().map(|r| r.profile_id.clone()),
            record,
            reason: Some(reason),
        };
        let Some((wallet, grant_id)) = parse_credential_identity(&leaf.identity) else {
            return Ok(fail("credential", None));
        };
        let matches = |r: &ApiDevice| {
            r.grant.wallet.eq_ignore_ascii_case(&wallet)
                && r.grant_id.eq_ignore_ascii_case(&grant_id)
        };
        let mut record = self.get_device(api, &leaf.device_key, now, None)?;
        if record.as_ref().is_some_and(|r| !matches(r)) {
            // The grant may have been renewed since the record was cached.
            record = self.get_device(api, &leaf.device_key, now, Some(0))?;
        }
        let Some(record) = record else {
            return Ok(fail("unknown-device", None));
        };
        if !matches(&record) {
            return Ok(fail("credential-mismatch", Some(record)));
        }
        let v = self.verify(&record, now, Some(at_ms));
        if !v.ok {
            return Ok(fail(v.reason.unwrap_or("grant"), Some(record)));
        }
        if record.revoked_at.is_some_and(|r| r <= at_ms)
            && self.revocation_state(api, &record, now, pinned)? == RevocationState::Verified
        {
            return Ok(fail("revoked", Some(record)));
        }
        Ok(LeafCheck {
            ok: true,
            profile_id: Some(record.profile_id.clone()),
            record: Some(record),
            reason: None,
        })
    }
}
