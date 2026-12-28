//! 8.2 to 8.5: required changes, commit retries and the stall rule,
//! self-updates, device adds and roster repair (the web's
//! `lib/e2ee/engine/maintenance.ts`).

use crate::api::{ApiDevice, ClaimTarget, RosterRepairRequest};
use crate::claims::claimed_devices;
use crate::commit::{CommitIntent, CommitOutcome};
use crate::directory::RevocationState;
use crate::engine::{Engine, GroupRuntime, UntrustedDevice};
use crate::error::{E2eeError, Result};
use crate::groups::is_active;
use crate::mls::{CommitOps, roster_digest, verify_ed25519};
use crate::records::GroupMetadata;
use crate::required::{
    DeviceStatus, MemberRef, RequiredChanges, RequiredChangesInput, compute_required_changes,
};
use crate::trust::DeviceTrust;
use std::collections::{BTreeMap, BTreeSet};

const STALL_MS: i64 = 20_000;
pub const STALL_RETRY_MS: i64 = 5_000;
pub const MAX_LEAVES_PER_COMMIT: usize = 200;
const OTHER_ADD_MIN_MS: i64 = 5_000;
const OTHER_ADD_SPAN_MS: f64 = 25_000.0;
const ROSTER_SPAN_MS: f64 = 10_000.0;

/// A metadata change: `None` when nothing is left to change.
pub type MetadataChange = Box<dyn Fn(&GroupMetadata) -> Result<Option<GroupMetadata>>>;

/// What a commit run wants to commit, planned again after every catch-up.
pub enum Planner {
    /// 8.2 required changes: removals, own adds (others' when asked) and a
    /// due self-update when allowed.
    Required {
        include_other_adds: bool,
        allow_self_update: bool,
    },
    /// Adds these claimed KeyPackages (devices not yet leaves).
    Adds(Vec<crate::claims::ClaimedPackage>),
    /// Removes every leaf of this profile.
    RemoveProfile(String),
    Metadata(MetadataChange),
}

impl std::fmt::Debug for Planner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Planner::Required {
                include_other_adds,
                allow_self_update,
            } => f
                .debug_struct("Required")
                .field("include_other_adds", include_other_adds)
                .field("allow_self_update", allow_self_update)
                .finish(),
            Planner::Adds(p) => f.debug_tuple("Adds").field(&p.len()).finish(),
            Planner::RemoveProfile(p) => f.debug_tuple("RemoveProfile").field(p).finish(),
            Planner::Metadata(_) => f.write_str("Metadata"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitRun {
    Done(Option<u64>),
    Delayed,
    Rejected(Option<String>),
}

impl Engine {
    fn device_statuses(&mut self, rt: &GroupRuntime) -> Result<BTreeMap<String, DeviceStatus>> {
        let mut out = BTreeMap::new();
        for m in &rt.record.members {
            let status = match self.get_device(&m.device_key)? {
                None => DeviceStatus {
                    revoked: false,
                    expires_at: None,
                    bad_grant: true,
                },
                Some(d) => {
                    let revoked = d.revoked_at.is_some() && {
                        let pinned = self.pinned_view();
                        let now = self.now();
                        self.directory
                            .revocation_state(&*self.api, &d, now, &pinned)?
                            == RevocationState::Verified
                    };
                    DeviceStatus {
                        revoked,
                        expires_at: Some(d.grant.expires_at * 1000),
                        bad_grant: false,
                    }
                }
            };
            out.insert(m.device_key.clone(), status);
        }
        Ok(out)
    }

    /// Trusted active devices per member principal; the others are listed
    /// for "Add device" unless they are leaves already or ignored.
    fn active_devices(
        &mut self,
        rt: &GroupRuntime,
        only_own: bool,
    ) -> Result<BTreeMap<String, Vec<String>>> {
        let principals: BTreeSet<String> = rt
            .record
            .members
            .iter()
            .filter_map(|m| m.profile_id.clone())
            .filter(|p| !only_own || *p == self.opts.profile_id)
            .collect();
        let leaves: BTreeSet<String> = rt
            .record
            .members
            .iter()
            .map(|m| m.device_key.clone())
            .collect();
        let sighted: Vec<_> = rt
            .record
            .members
            .iter()
            .filter(|m| {
                m.profile_id
                    .as_ref()
                    .is_some_and(|p| principals.contains(p))
            })
            .cloned()
            .collect();
        self.pin_leaves_on_first_sighting(&sighted)?;
        let mut out = BTreeMap::new();
        for profile in principals {
            let now = self.now();
            let suite = rt.record.ciphersuite;
            let devices: Vec<ApiDevice> = self
                .directory
                .get_profile_devices(&*self.api, &profile, suite, now)?;
            let mut keys = Vec::new();
            let mut untrusted = Vec::new();
            for d in devices {
                let key = d.device_key.to_ascii_lowercase();
                if d.profile_id != profile || !self.is_usable_device(&d) {
                    continue;
                }
                match self.device_trust(&d) {
                    DeviceTrust::Trusted => keys.push(key),
                    t if !leaves.contains(&key) && !self.is_ignored_device(&key) => {
                        untrusted.push(UntrustedDevice {
                            profile_id: d.profile_id.clone(),
                            device_key: key,
                            wallet: d.grant.wallet.to_ascii_lowercase(),
                            reason: t.reason(),
                        });
                    }
                    _ => {}
                }
            }
            out.insert(profile.clone(), keys);
            self.untrusted.insert(profile, untrusted);
        }
        Ok(out)
    }

    pub(crate) fn group_changes(
        &mut self,
        rt: &GroupRuntime,
        only_own_adds: bool,
    ) -> Result<RequiredChanges> {
        let status = self.device_statuses(rt)?;
        let active = self.active_devices(rt, only_own_adds)?;
        let own = self.own_key()?;
        let members: Vec<MemberRef> = crate::groups::member_refs(&rt.record);
        let leaving: BTreeSet<String> = rt.record.leaving.iter().cloned().collect();
        let bad: BTreeSet<String> = rt.record.bad_grants.iter().cloned().collect();
        Ok(compute_required_changes(&RequiredChangesInput {
            now: self.now(),
            own_device_key: &own,
            own_profile_id: &self.opts.profile_id,
            members: &members,
            leaving: &leaving,
            bad_grants: &bad,
            device_status: &status,
            activity: &rt.record.activity,
            last_self_update_at: rt.record.last_self_update_at,
            self_update_requested: rt.record.self_update_requested,
            active_devices: &active,
        }))
    }

    fn plan_required(
        &mut self,
        rt: &GroupRuntime,
        include_other_adds: bool,
        allow_self_update: bool,
    ) -> Result<Option<CommitIntent>> {
        let changes = self.group_changes(rt, !include_other_adds)?;
        let removals: Vec<String> = changes
            .strict_removals
            .iter()
            .chain(changes.idle_removals.iter())
            .cloned()
            .collect();
        let mut adds: Vec<(String, String)> = changes
            .own_adds
            .iter()
            .map(|k| (self.opts.profile_id.clone(), k.clone()))
            .collect();
        if include_other_adds {
            adds.extend(changes.other_adds.iter().cloned());
        }
        adds.truncate(MAX_LEAVES_PER_COMMIT);
        let mut targets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (p, k) in adds {
            targets.entry(p).or_default().push(k);
        }
        let claimed = if targets.is_empty() {
            vec![]
        } else {
            let t: Vec<ClaimTarget> = targets
                .into_iter()
                .map(|(profile_id, keys)| ClaimTarget {
                    profile_id,
                    device_keys: Some(keys),
                })
                .collect();
            self.claim_key_packages(&t, Some(&rt.record.g), rt.record.ciphersuite)?
                .packages
        };
        let mut ops = CommitOps::default();
        if !removals.is_empty() {
            ops.remove_device_keys = Some(removals.clone());
            // Leave proposals ride along by reference.
            ops.include_pending_proposals = Some(!rt.record.leaving.is_empty());
        }
        // The claimed record must still be trusted, not just the listed one.
        let packages = self.only_trusted_packages(claimed);
        // A new device registers before it uploads its KeyPackages, and its
        // device hint can arrive in between: retry soon (`controller`).
        let got: BTreeSet<String> = packages
            .iter()
            .map(|p| p.device.device_key.to_ascii_lowercase())
            .collect();
        let g = rt.record.g.clone();
        if changes.own_adds.iter().any(|k| !got.contains(k)) {
            self.own_adds_waiting.entry(g).or_insert(0);
        } else {
            self.own_adds_waiting.remove(&g);
        }
        if !packages.is_empty() {
            ops.add_key_packages = Some(packages.iter().map(|p| p.key_package.clone()).collect());
        }
        let self_update = allow_self_update && changes.self_update_due;
        if ops.is_empty() && !self_update {
            return Ok(None);
        }
        if self_update && removals.is_empty() {
            ops.self_update = Some(true);
        }
        Ok(Some(CommitIntent {
            ops,
            claimed: claimed_devices(&packages),
        }))
    }

    fn plan(&mut self, rt: &GroupRuntime, planner: &Planner) -> Result<Option<CommitIntent>> {
        match planner {
            Planner::Required {
                include_other_adds,
                allow_self_update,
            } => self.plan_required(rt, *include_other_adds, *allow_self_update),
            Planner::Adds(batch) => {
                let leaves: BTreeSet<&str> = rt
                    .record
                    .members
                    .iter()
                    .map(|m| m.device_key.as_str())
                    .collect();
                let remaining: Vec<_> = batch
                    .iter()
                    .filter(|p| !leaves.contains(p.device.device_key.to_ascii_lowercase().as_str()))
                    .cloned()
                    .collect();
                if remaining.is_empty() {
                    return Ok(None);
                }
                Ok(Some(CommitIntent {
                    ops: CommitOps {
                        add_key_packages: Some(
                            remaining.iter().map(|p| p.key_package.clone()).collect(),
                        ),
                        ..CommitOps::default()
                    },
                    claimed: claimed_devices(&remaining),
                }))
            }
            Planner::RemoveProfile(profile) => {
                let keys: Vec<String> = rt
                    .record
                    .members
                    .iter()
                    .filter(|m| m.profile_id.as_deref() == Some(profile.as_str()))
                    .map(|m| m.device_key.clone())
                    .collect();
                Ok((!keys.is_empty()).then(|| CommitIntent {
                    ops: CommitOps {
                        remove_device_keys: Some(keys),
                        ..CommitOps::default()
                    },
                    claimed: BTreeMap::new(),
                }))
            }
            Planner::Metadata(change) => Ok(change(&rt.record.metadata)?.map(|m| CommitIntent {
                ops: CommitOps {
                    metadata: Some(m),
                    ..CommitOps::default()
                },
                claimed: BTreeMap::new(),
            })),
        }
    }

    fn commit_attempt(&mut self, g: &str, planner: &Planner) -> Result<Option<CommitOutcome>> {
        if !self.groups.get(g).is_some_and(is_active) {
            return Ok(None);
        }
        self.with_group(g, |e, rt| {
            let attempt = (|| -> Result<Option<CommitOutcome>> {
                e.catch_up_group(rt)?;
                if !is_active(rt) {
                    return Ok(None);
                }
                match e.plan(rt, planner)? {
                    Some(intent) => Ok(Some(e.submit_commit(rt, &intent)?)),
                    None => Ok(None),
                }
            })();
            match attempt {
                Err(err) if err.is_networkish() => Ok(Some(CommitOutcome::Failed)),
                other => other,
            }
        })
    }

    fn backoff_ms(&mut self, attempt: u32) -> u64 {
        let base = (250_i64 << attempt.min(10)).min(STALL_RETRY_MS) as f64;
        (base * (0.5 + self.random() / 2.0)) as u64
    }

    /// Ends a stall (the web's `clearStallFor`, frontend #4750). A failing
    /// send owns its stall while something is left to send: only the send
    /// loop ends it (`flush`). An outbox emptied by catch-up (the send landed
    /// after all) releases it here.
    pub(crate) fn clear_stall(&mut self, g: &str) {
        if let Some(rt) = self.groups.get_mut(g) {
            if rt.outbox.is_empty() {
                rt.send_failing_since = None;
            }
            rt.stall_since = rt.send_failing_since;
            if rt.send_failing_since.is_none() {
                rt.record.delayed = false;
            }
        }
    }

    /// Notes a failed attempt; true once the 20 s stall rule trips (the
    /// conversation shows "delayed" and a retry is scheduled).
    pub(crate) fn note_stall(&mut self, g: &str) -> bool {
        let now = self.now();
        let Some(rt) = self.groups.get_mut(g) else {
            return false;
        };
        let since = *rt.stall_since.get_or_insert(now);
        if now - since < STALL_MS {
            return false;
        }
        rt.record.delayed = true;
        self.timers
            .insert(format!("retry:{g}"), now + STALL_RETRY_MS);
        true
    }

    /// 8.3: catch up, plan and submit until the commit is sequenced, nothing
    /// is left to do, or the stall rule trips.
    pub(crate) fn run_group_commit(&mut self, g: &str, planner: &Planner) -> Result<CommitRun> {
        let mut attempt = 0u32;
        let mut conflicts = 0u32;
        loop {
            match self.commit_attempt(g, planner)? {
                None => {
                    self.clear_stall(g);
                    return Ok(CommitRun::Done(None));
                }
                Some(CommitOutcome::Ok(seq)) => {
                    self.clear_stall(g);
                    return Ok(CommitRun::Done(Some(seq)));
                }
                Some(CommitOutcome::Rejected(code)) => {
                    self.clear_stall(g);
                    return Ok(CommitRun::Rejected(code));
                }
                Some(CommitOutcome::Conflict) => {
                    conflicts += 1;
                    if conflicts == 1 {
                        continue; // First 409: catch up and retry at once.
                    }
                }
                Some(CommitOutcome::Failed) => {}
            }
            if self.note_stall(g) {
                return Ok(CommitRun::Delayed);
            }
            let ms = self.backoff_ms(attempt);
            self.sleep(ms);
            attempt += 1;
        }
    }

    /// 8.5: the server's roster must match this device's view of the
    /// leaves; a mismatch is repaired with a roster signed by the commit key.
    pub(crate) fn repair_roster(&mut self, rt: &mut GroupRuntime) -> Result<()> {
        if !is_active(rt) || rt.record.pending_commit.is_some() {
            return Ok(());
        }
        rt.record.roster_check_needed = false;
        let own = self.own_key()?;
        let group = self.api.get_group(&rt.record.g, &own)?;
        if group.epoch != rt.record.epoch {
            rt.record.roster_check_needed = true;
            return Ok(());
        }
        let changes = self.group_changes(rt, true)?;
        let excluded: BTreeSet<&String> = changes.strict_removals.iter().collect();
        let leaves: Vec<String> = rt
            .record
            .members
            .iter()
            .map(|m| m.device_key.clone())
            .filter(|k| !excluded.contains(k))
            .collect();
        let server: BTreeSet<String> = group
            .roster
            .iter()
            .map(|r| r.device_key.to_ascii_lowercase())
            .collect();
        if leaves.len() == server.len() && leaves.iter().all(|k| server.contains(k)) {
            return Ok(());
        }
        let g = rt.record.g.clone();
        let signed = self.mls()?.sign_roster(&g, &leaves)?;
        let digest = roster_digest(&g, signed.epoch, &leaves)
            .ok_or(E2eeError::with("E2EE_INVALID_INPUT", "roster"))?;
        if !verify_ed25519(&rt.record.commit_key, &digest, &signed.signature) {
            return Err(E2eeError::with("E2EE_INVALID_INPUT", "roster signature"));
        }
        match self.api.repair_roster(
            &g,
            &RosterRepairRequest {
                epoch: signed.epoch,
                device_keys: leaves,
                requester_device_key: own,
                signature: signed.signature,
            },
        ) {
            Ok(_) => Ok(()),
            Err(e) if e.is_networkish() => {
                rt.record.roster_check_needed = true;
                Ok(())
            }
            Err(_) => Ok(()),
        }
    }

    pub(crate) fn other_add_delay_ms(&mut self) -> i64 {
        OTHER_ADD_MIN_MS + (self.random() * OTHER_ADD_SPAN_MS) as i64
    }

    pub(crate) fn roster_delay_ms(&mut self) -> i64 {
        (self.random() * ROSTER_SPAN_MS) as i64
    }
}
