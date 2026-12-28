//! The KeyPackage directory: claims (contract 4.2) with this client's own
//! grant check of every device (the web's `lib/e2ee/engine/claims.ts`).

use crate::api::{ApiDevice, ClaimTarget, PolicyStatus};
use crate::engine::Engine;
use crate::error::Result;
use std::collections::BTreeMap;

const MAX_TARGETS_PER_CLAIM: usize = 100;

/// One usable KeyPackage and its device record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedPackage {
    /// Base64 KeyPackage.
    pub key_package: String,
    pub device: ApiDevice,
}

/// The result of a claim: each target's policy status and at most one usable
/// KeyPackage per device, in claim order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimedPackages {
    pub status: BTreeMap<String, PolicyStatus>,
    pub packages: Vec<ClaimedPackage>,
}

/// Device key to device record (leaf verification and `roster_add`).
pub fn claimed_devices(packages: &[ClaimedPackage]) -> BTreeMap<String, ApiDevice> {
    packages
        .iter()
        .map(|p| (p.device.device_key.to_ascii_lowercase(), p.device.clone()))
        .collect()
}

impl Engine {
    /// An added device must be active, unexpired and carry an acceptable
    /// grant.
    pub(crate) fn is_usable_device(&mut self, device: &ApiDevice) -> bool {
        if device.revoked_at.is_some() {
            return false;
        }
        let now = self.now();
        self.directory.verify(device, now, None).ok
    }

    fn claim_batch(
        &mut self,
        targets: &[ClaimTarget],
        group: Option<&str>,
        suite: u16,
        out: &mut ClaimedPackages,
    ) -> Result<()> {
        let own = self.own_key()?;
        let results = self.api.claim_key_packages(targets, group, &own, suite)?;
        let now = self.now();
        for result in results {
            out.status.insert(result.profile_id.clone(), result.status);
            if result.status != PolicyStatus::Ok {
                continue;
            }
            let wanted = targets.iter().find(|t| t.profile_id == result.profile_id);
            for claimed in result.key_packages {
                let device = claimed.device;
                let key = device.device_key.to_ascii_lowercase();
                let allowed = key != own
                    && device.profile_id == result.profile_id
                    && crate::grant::grant_admits_suite(&device.grant, suite)
                    && wanted
                        .and_then(|w| w.device_keys.as_ref())
                        .is_none_or(|keys| keys.iter().any(|k| k.eq_ignore_ascii_case(&key)))
                    && !out
                        .packages
                        .iter()
                        .any(|p| p.device.device_key.eq_ignore_ascii_case(&key));
                self.directory.seed(std::slice::from_ref(&device), now);
                if allowed && self.is_usable_device(&device) {
                    out.packages.push(ClaimedPackage {
                        key_package: claimed.key_package,
                        device,
                    });
                }
            }
        }
        Ok(())
    }

    /// Claims one KeyPackage on `suite` per device of each target (in
    /// batches of 100 targets) and keeps only devices whose grants verify
    /// here and admit that suite.
    pub fn claim_key_packages(
        &mut self,
        targets: &[ClaimTarget],
        group: Option<&str>,
        suite: u16,
    ) -> Result<ClaimedPackages> {
        let mut out = ClaimedPackages::default();
        for batch in targets.chunks(MAX_TARGETS_PER_CLAIM) {
            self.claim_batch(batch, group, suite, &mut out)?;
        }
        Ok(out)
    }
}
