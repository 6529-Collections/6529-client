//! Trust on first use for device owners (the web's
//! `lib/e2ee/engine/trust.ts`). The delivery service decides which profile a
//! device is listed under, and a device grant is signed by a wallet without
//! naming the profile. So the wallets that signed a person's devices are
//! pinned the first time this profile sees that person; afterwards only
//! devices signed by a pinned wallet are added automatically. A device
//! signed by any other wallet, or by a contract wallet this client could
//! not check, waits for the user's explicit "Add device".

use crate::api::ApiDevice;
use crate::claims::ClaimedPackage;
use crate::engine::{Engine, Extra};
use crate::error::{E2eeError, Result};
use crate::grant::parse_credential_identity;
use crate::records::{StoredMember, StoredTrust};
use std::collections::BTreeMap;

/// Bounds the explicit approve and ignore lists kept per profile.
const MAX_DEVICE_DECISIONS: usize = 500;
/// Bounds the wallets pinned per person (oldest dropped first).
const MAX_PINNED_WALLETS: usize = 16;

/// `trusted`, or why not: `new-wallet` or `unverified`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceTrust {
    Trusted,
    NewWallet,
    Unverified,
}

impl DeviceTrust {
    pub fn reason(self) -> &'static str {
        match self {
            DeviceTrust::Trusted => "trusted",
            DeviceTrust::NewWallet => "new-wallet",
            DeviceTrust::Unverified => "unverified",
        }
    }
}

pub fn classify_device(approved: bool, verified: bool, pinned: bool) -> DeviceTrust {
    if approved {
        DeviceTrust::Trusted
    } else if !verified {
        DeviceTrust::Unverified
    } else if pinned {
        DeviceTrust::Trusted
    } else {
        DeviceTrust::NewWallet
    }
}

/// Adds `key` as the newest entry (moving it if present), keeping `max`.
fn remember(list: &[String], key: &str, max: usize) -> Vec<String> {
    let mut out: Vec<String> = list.iter().filter(|x| *x != key).cloned().collect();
    out.push(key.to_string());
    let excess = out.len().saturating_sub(max);
    out.drain(..excess);
    out
}

impl Engine {
    fn trust(&self) -> StoredTrust {
        self.device
            .as_ref()
            .and_then(|d| d.trust.clone())
            .unwrap_or_default()
    }

    /// Whether this profile has seen (and pinned) `profile_id` before.
    pub(crate) fn has_pinned_wallets(&self, profile_id: &str) -> bool {
        self.trust()
            .wallets
            .get(profile_id)
            .is_some_and(|w| !w.is_empty())
    }

    /// Pinned wallets of `profile_id`; this device's own wallet always counts.
    pub(crate) fn is_pinned_wallet(&self, profile_id: &str, wallet: &str) -> bool {
        let key = wallet.to_ascii_lowercase();
        if profile_id == self.opts.profile_id
            && self.device.as_ref().is_some_and(|d| d.wallet == key)
        {
            return true;
        }
        self.trust()
            .wallets
            .get(profile_id)
            .is_some_and(|w| w.contains(&key))
    }

    /// Trust of a device whose grant is acceptable (the caller checked).
    pub(crate) fn device_trust(&mut self, device: &ApiDevice) -> DeviceTrust {
        let key = device.device_key.to_ascii_lowercase();
        let now = self.now();
        let verified = self.directory.verify(device, now, None).verified;
        classify_device(
            self.trust().approved.contains(&key),
            verified,
            self.is_pinned_wallet(&device.profile_id, &device.grant.wallet),
        )
    }

    pub(crate) fn is_ignored_device(&self, device_key: &str) -> bool {
        self.trust()
            .ignored
            .contains(&device_key.to_ascii_lowercase())
    }

    /// Persists the trust record with the device (no device-state export).
    fn save_trust(&mut self, next: StoredTrust) -> Result<()> {
        let Some(device) = self.device.as_mut() else {
            return Ok(());
        };
        device.trust = Some(next);
        self.checkpoint(&mut [], Extra::device_only())?;
        // Revocations are judged against pinned wallets: judge them again.
        self.directory.reset_revocations();
        Ok(())
    }

    /// First sighting: a person with no pinned wallet yet gets the wallets
    /// of the given verified devices pinned. Others are left unchanged.
    pub(crate) fn pin_first_sighting(&mut self, sightings: &[(String, String)]) -> Result<()> {
        let mut fresh: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (profile_id, wallet) in sightings {
            if self.has_pinned_wallets(profile_id) {
                continue;
            }
            let w = wallet.to_ascii_lowercase();
            let list = fresh.entry(profile_id.clone()).or_default();
            if !list.contains(&w) {
                list.push(w);
            }
        }
        if fresh.is_empty() {
            return Ok(());
        }
        let mut trust = self.trust();
        for (profile_id, list) in fresh {
            let start = list.len().saturating_sub(MAX_PINNED_WALLETS);
            trust.wallets.insert(profile_id, list[start..].to_vec());
        }
        self.save_trust(trust)
    }

    /// "Add device": pins the device's wallet for its owner and approves it.
    pub(crate) fn approve_device(&mut self, d: &crate::engine::UntrustedDevice) -> Result<()> {
        let mut trust = self.trust();
        let key = d.device_key.to_ascii_lowercase();
        let wallet = d.wallet.to_ascii_lowercase();
        let pins = trust
            .wallets
            .get(&d.profile_id)
            .cloned()
            .unwrap_or_default();
        trust.wallets.insert(
            d.profile_id.clone(),
            remember(&pins, &wallet, MAX_PINNED_WALLETS),
        );
        trust.approved = remember(&trust.approved, &key, MAX_DEVICE_DECISIONS);
        trust.ignored.retain(|x| *x != key);
        self.save_trust(trust)
    }

    /// "Ignore": keeps the device out and stops showing its notice.
    pub(crate) fn ignore_untrusted(&mut self, device_key: &str) -> Result<()> {
        let mut trust = self.trust();
        trust.ignored = remember(
            &trust.ignored,
            &device_key.to_ascii_lowercase(),
            MAX_DEVICE_DECISIONS,
        );
        self.save_trust(trust)
    }

    /// Leaves already in a group were checked when they joined it; a member
    /// seen here for the first time pins the wallets of their verified
    /// leaves.
    pub(crate) fn pin_leaves_on_first_sighting(&mut self, members: &[StoredMember]) -> Result<()> {
        let mut sightings = Vec::new();
        for m in members {
            let Some(profile_id) = m.profile_id.clone() else {
                continue;
            };
            if self.has_pinned_wallets(&profile_id) {
                continue;
            }
            let Some((wallet, _)) = parse_credential_identity(&m.identity) else {
                continue;
            };
            let Some(device) = self.get_device(&m.device_key)? else {
                continue;
            };
            if device.profile_id != profile_id
                || device.revoked_at.is_some()
                || !device.grant.wallet.eq_ignore_ascii_case(&wallet)
            {
                continue;
            }
            let now = self.now();
            if self.directory.verify(&device, now, None).verified {
                sightings.push((profile_id, wallet));
            }
        }
        self.pin_first_sighting(&sightings)
    }

    /// The claimed KeyPackages whose devices are trusted.
    pub(crate) fn only_trusted_packages(
        &mut self,
        packages: Vec<ClaimedPackage>,
    ) -> Vec<ClaimedPackage> {
        packages
            .into_iter()
            .filter(|p| self.device_trust(&p.device) == DeviceTrust::Trusted)
            .collect()
    }

    /// KeyPackages a new chat or new members may add: people seen for the
    /// first time pin the wallets of their verified devices, then only
    /// trusted devices remain.
    pub(crate) fn trusted_packages(
        &mut self,
        packages: Vec<ClaimedPackage>,
    ) -> Result<Vec<ClaimedPackage>> {
        let now = self.now();
        let mut sightings = Vec::new();
        for p in &packages {
            if self.directory.verify(&p.device, now, None).verified {
                sightings.push((p.device.profile_id.clone(), p.device.grant.wallet.clone()));
            }
        }
        self.pin_first_sighting(&sightings)?;
        Ok(self.only_trusted_packages(packages))
    }

    /// "Add device" on an untrusted device: trusts its wallet for its owner
    /// and approves it. Its addition to chats follows at the next
    /// maintenance.
    pub fn trust_device(&mut self, device_key: &str) -> Result<()> {
        self.require_ready()?;
        let key = device_key.to_ascii_lowercase();
        let Some(target) = self
            .untrusted
            .values()
            .flatten()
            .find(|d| d.device_key == key)
            .cloned()
        else {
            return Ok(());
        };
        self.approve_device(&target)?;
        for list in self.untrusted.values_mut() {
            list.retain(|d| d.device_key != key);
        }
        Ok(())
    }

    /// "Ignore": the device stays out and its notice goes away.
    pub fn ignore_device(&mut self, device_key: &str) -> Result<()> {
        self.require_ready()?;
        let key = device_key.to_ascii_lowercase();
        if !self
            .untrusted
            .values()
            .flatten()
            .any(|d| d.device_key == key)
        {
            return Err(E2eeError::with(
                "E2EE_INVALID_INPUT",
                "not an untrusted device",
            ));
        }
        self.ignore_untrusted(&key)?;
        for list in self.untrusted.values_mut() {
            list.retain(|d| d.device_key != key);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Ported from the web's `__tests__/lib/e2ee/trust.test.ts` (pure part).
    use super::*;

    #[test]
    fn classification_order_is_the_webs() {
        assert_eq!(classify_device(true, false, false), DeviceTrust::Trusted);
        assert_eq!(classify_device(false, false, true), DeviceTrust::Unverified);
        assert_eq!(classify_device(false, true, true), DeviceTrust::Trusted);
        assert_eq!(classify_device(false, true, false), DeviceTrust::NewWallet);
    }

    #[test]
    fn remember_moves_to_newest_and_caps() {
        let list: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        assert_eq!(remember(&list, "a", 3), ["b", "c", "a"]);
        assert_eq!(remember(&list, "d", 3), ["b", "c", "d"]);
    }
}
