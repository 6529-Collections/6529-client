//! Conversations: create, add and remove members, rename, admins, leave
//! (8.1 roles; the web's `lib/e2ee/engine/membership.ts` and
//! `conversation-creation.ts`).

use crate::api::{ClaimTarget, EntryKind, PolicyStatus, SubmitEntryRequest};
use crate::claims::{ClaimedPackage, ClaimedPackages};
use crate::engine::{Engine, Extra, GroupRuntime};
use crate::error::{E2eeError, Result};
use crate::groups::{is_active, new_group_record};
use crate::maintenance::{CommitRun, MAX_LEAVES_PER_COMMIT, Planner};
use crate::records::{ConversationKind, GroupMetadata, GroupStatus, NoticeType, StoredNotice};
use crate::validate::MAX_GROUP_NAME;
use client_codec::hex;
use std::collections::BTreeSet;

const MAX_ELIGIBILITY: usize = 100;

/// A person's reachability for encrypted messages (`E2eeEligibility`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eligibility {
    pub profile_id: String,
    pub status: PolicyStatus,
    pub reason: Option<String>,
}

fn policy_code(status: PolicyStatus) -> &'static str {
    match status {
        PolicyStatus::Blocked => "E2EE_BLOCKED",
        PolicyStatus::NoDevices => "E2EE_NO_DEVICES",
        _ => "E2EE_POLICY",
    }
}

fn normalize_name(name: Option<&str>) -> Result<Option<String>> {
    let trimmed = name.unwrap_or("").trim();
    if trimmed.chars().count() > MAX_GROUP_NAME {
        return Err(E2eeError::with("E2EE_INVALID_INPUT", "name"));
    }
    Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
}

fn principals(rt: &GroupRuntime) -> BTreeSet<String> {
    rt.record
        .members
        .iter()
        .filter_map(|m| m.profile_id.clone())
        .collect()
}

impl Engine {
    pub fn check_eligibility(&mut self, profile_ids: &[String]) -> Result<Vec<Eligibility>> {
        self.require_ready()?;
        let mut unique: Vec<String> = Vec::new();
        for p in profile_ids {
            if !unique.contains(p) {
                unique.push(p.clone());
            }
        }
        let mut out = Vec::new();
        let suite = self.opts.ciphersuite;
        for chunk in unique.chunks(MAX_ELIGIBILITY) {
            for r in self.api.check_eligibility(chunk, suite)? {
                out.push(Eligibility {
                    profile_id: r.profile_id,
                    status: r.status,
                    reason: r.reason,
                });
            }
        }
        Ok(out)
    }

    /// Keeps only trusted devices; a person reported reachable whose
    /// devices are all untrusted counts as having none.
    fn trusted_claim(&mut self, claim: ClaimedPackages) -> Result<ClaimedPackages> {
        let packages = self.trusted_packages(claim.packages)?;
        let mut status = claim.status;
        for (profile, value) in status.iter_mut() {
            let reachable = packages.iter().any(|p| p.device.profile_id == *profile);
            if *value == PolicyStatus::Ok && !reachable && *profile != self.opts.profile_id {
                *value = PolicyStatus::NoDevices;
            }
        }
        Ok(ClaimedPackages { status, packages })
    }

    /// Adds claimed KeyPackages in commits of at most 200 leaves (3.3).
    fn commit_adds(&mut self, g: &str, packages: &[ClaimedPackage]) -> Result<Option<String>> {
        for batch in packages.chunks(MAX_LEAVES_PER_COMMIT) {
            match self.run_group_commit(g, &Planner::Adds(batch.to_vec()))? {
                CommitRun::Rejected(code) => {
                    return Ok(Some(code.unwrap_or_else(|| "E2EE_COMMIT_FAILED".into())));
                }
                CommitRun::Delayed => return Ok(Some("E2EE_COMMIT_DELAYED".into())),
                CommitRun::Done(_) => {}
            }
        }
        Ok(None)
    }

    fn own_sibling_devices(&mut self) -> Result<Vec<String>> {
        let own = self.own_key()?;
        let profile = self.opts.profile_id.clone();
        let now = self.now();
        let suite = self.opts.ciphersuite;
        let devices = self
            .directory
            .get_profile_devices(&*self.api, &profile, suite, now)?;
        Ok(devices
            .into_iter()
            .filter(|d| !d.device_key.eq_ignore_ascii_case(&own) && self.is_usable_device(d))
            .map(|d| d.device_key.to_ascii_lowercase())
            .collect())
    }

    fn create_local_group(&mut self, metadata: &GroupMetadata) -> Result<()> {
        let g = metadata.g.clone();
        let suite = self.opts.ciphersuite;
        let summary = self.mls()?.create_group_for(suite, &g, metadata)?;
        let now = self.now();
        let mut rt = GroupRuntime::new(new_group_record(&summary, now, now, now));
        self.apply_summary(&mut rt, &summary);
        self.checkpoint(&mut [&mut rt], Extra::default())?;
        let own = self.own_key()?;
        if let Err(e) = self.api.create_group(&g, &summary.commit_key, &own) {
            self.mls()?.delete_group(&g)?;
            self.checkpoint(
                &mut [],
                Extra {
                    delete_groups: vec![g],
                    ..Extra::default()
                },
            )?;
            return Err(e.into());
        }
        rt.record.activity.insert(
            own,
            crate::records::LeafActivity {
                at: now,
                known: true,
            },
        );
        self.checkpoint(&mut [&mut rt], Extra::skip_wasm())?;
        self.groups.insert(g, rt);
        Ok(())
    }

    fn discard_local_group(&mut self, g: &str) -> Result<()> {
        if let Some(m) = self.mls.as_mut()
            && m.has_group(g)
        {
            m.delete_group(g)?;
        }
        self.groups.remove(g);
        self.checkpoint(
            &mut [],
            Extra {
                delete_groups: vec![g.to_string()],
                ..Extra::default()
            },
        )
    }

    /// Claims every target's KeyPackages (and this profile's other
    /// devices') before creating.
    fn claim_for_creation(
        &mut self,
        targets: &[String],
        kind: ConversationKind,
    ) -> Result<Vec<ClaimedPackage>> {
        let siblings = self.own_sibling_devices()?;
        let mut claim_targets: Vec<ClaimTarget> = targets
            .iter()
            .map(|p| ClaimTarget {
                profile_id: p.clone(),
                device_keys: None,
            })
            .collect();
        if !siblings.is_empty() {
            claim_targets.push(ClaimTarget {
                profile_id: self.opts.profile_id.clone(),
                device_keys: Some(siblings),
            });
        }
        let raw = self.claim_key_packages(&claim_targets, None, self.opts.ciphersuite)?;
        let claim = self.trusted_claim(raw)?;
        let statuses: Vec<PolicyStatus> = targets
            .iter()
            .map(|p| {
                claim
                    .status
                    .get(p)
                    .copied()
                    .unwrap_or(PolicyStatus::NoDevices)
            })
            .collect();
        let refused = statuses.iter().find(|s| **s != PolicyStatus::Ok).copied();
        let all_refused = !statuses.is_empty() && statuses.iter().all(|s| *s != PolicyStatus::Ok);
        if let Some(r) = refused
            && (kind == ConversationKind::Dm || all_refused)
        {
            return Err(E2eeError::code(policy_code(r)));
        }
        Ok(claim.packages)
    }

    /// Creates a DM or group and adds every target's devices (and this
    /// profile's other devices); returns the group id `g`.
    pub fn create_conversation(
        &mut self,
        profile_ids: &[String],
        kind: ConversationKind,
        name: Option<&str>,
    ) -> Result<String> {
        self.require_ready()?;
        let mut targets: Vec<String> = Vec::new();
        for p in profile_ids {
            if *p != self.opts.profile_id && !targets.contains(p) {
                targets.push(p.clone());
            }
        }
        if kind == ConversationKind::Dm {
            if targets.len() != 1 {
                return Err(E2eeError::code("E2EE_DM_TARGET"));
            }
            // The current session, if there is one (the web's
            // `ConversationCreator`); otherwise discover invitations before
            // creating (not a server pair lock).
            if let Some(existing) = self.find_dm(&targets[0]) {
                return Ok(existing);
            }
            self.sync()?;
            if let Some(existing) = self.find_dm(&targets[0]) {
                return Ok(existing);
            }
        }
        let mut gb = [0u8; 32];
        getrandom::fill(&mut gb).map_err(|_| E2eeError::code("E2EE_UNSUPPORTED"))?;
        let metadata = GroupMetadata {
            v: 1,
            g: hex::encode_0x(&gb),
            kind,
            name: if kind == ConversationKind::Dm {
                None
            } else {
                normalize_name(name)?
            },
            admins: if kind == ConversationKind::Dm {
                vec![self.opts.profile_id.clone(), targets[0].clone()]
            } else {
                vec![self.opts.profile_id.clone()]
            },
            created_by: self.opts.profile_id.clone(),
            history: "from_join".into(),
        };
        let g = metadata.g.clone();
        let packages = self.claim_for_creation(&targets, kind)?;
        self.create_local_group(&metadata)?;
        let failure = self.commit_adds(&g, &packages)?;
        let fatal = failure
            .as_deref()
            .is_some_and(|f| f != "E2EE_COMMIT_DELAYED");
        if fatal && self.groups.get(&g).is_some_and(|rt| rt.record.epoch == 0) {
            self.discard_local_group(&g)?;
            let code = if failure.as_deref() == Some("E2EE_BLOCKED") {
                "E2EE_BLOCKED"
            } else {
                "E2EE_POLICY"
            };
            return Err(E2eeError::with(code, failure.unwrap_or_default()));
        }
        Ok(g)
    }

    fn require_admin(&self, rt: &GroupRuntime) -> Result<()> {
        if rt.record.metadata.admins.contains(&self.opts.profile_id) {
            Ok(())
        } else {
            Err(E2eeError::code("E2EE_NOT_ADMIN"))
        }
    }

    pub(crate) fn require_active_group(&self, g: &str) -> Result<&GroupRuntime> {
        let rt = self
            .groups
            .get(&g.to_ascii_lowercase())
            .ok_or(E2eeError::code("E2EE_NO_CONVERSATION"))?;
        if rt.record.status == crate::records::GroupStatus::Superseded {
            // Read-only: made under an earlier suite (D172).
            return Err(E2eeError::code("E2EE_SUPERSEDED"));
        }
        if !is_active(rt) {
            return Err(E2eeError::code("E2EE_CONVERSATION_INACTIVE"));
        }
        Ok(rt)
    }

    fn require_group_kind(rt: &GroupRuntime) -> Result<()> {
        if rt.record.metadata.kind == ConversationKind::Group {
            Ok(())
        } else {
            Err(E2eeError::code("E2EE_NOT_ALLOWED"))
        }
    }

    pub fn add_members(&mut self, g: &str, profile_ids: &[String]) -> Result<Vec<Eligibility>> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        let existing = {
            let rt = self.require_active_group(&g)?;
            Self::require_group_kind(rt)?;
            self.require_admin(rt)?;
            principals(rt)
        };
        let mut unique: Vec<String> = Vec::new();
        for p in profile_ids {
            if !unique.contains(p) {
                unique.push(p.clone());
            }
        }
        let fresh: Vec<String> = unique
            .iter()
            .filter(|p| **p != self.opts.profile_id && !existing.contains(*p))
            .cloned()
            .collect();
        let claim = if fresh.is_empty() {
            None
        } else {
            let targets: Vec<ClaimTarget> = fresh
                .iter()
                .map(|p| ClaimTarget {
                    profile_id: p.clone(),
                    device_keys: None,
                })
                .collect();
            let suite = self
                .groups
                .get(&g)
                .map_or(self.opts.ciphersuite, |rt| rt.record.ciphersuite);
            let raw = self.claim_key_packages(&targets, Some(&g), suite)?;
            Some(self.trusted_claim(raw)?)
        };
        let failure = match &claim {
            Some(c) => self.commit_adds(&g, &c.packages)?,
            None => None,
        };
        Ok(unique
            .iter()
            .map(|p| {
                let mut status = claim
                    .as_ref()
                    .and_then(|c| c.status.get(p).copied())
                    .unwrap_or(PolicyStatus::Ok);
                if status == PolicyStatus::Ok && fresh.contains(p) {
                    match failure.as_deref() {
                        Some("E2EE_BLOCKED") => status = PolicyStatus::Blocked,
                        Some("E2EE_POLICY") => status = PolicyStatus::Policy,
                        _ => {}
                    }
                }
                Eligibility {
                    profile_id: p.clone(),
                    status,
                    reason: None,
                }
            })
            .collect())
    }

    fn commit_or_err(&mut self, g: &str, planner: Planner) -> Result<()> {
        match self.run_group_commit(g, &planner)? {
            CommitRun::Rejected(code) => Err(E2eeError::with(
                "E2EE_COMMIT_FAILED",
                code.unwrap_or_default(),
            )),
            _ => Ok(()),
        }
    }

    pub fn remove_member(&mut self, g: &str, profile_id: &str) -> Result<()> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        if profile_id == self.opts.profile_id {
            return Err(E2eeError::code("E2EE_NOT_ALLOWED"));
        }
        let rt = self.require_active_group(&g)?;
        self.require_admin(rt)?;
        self.commit_or_err(&g, Planner::RemoveProfile(profile_id.to_string()))
    }

    pub fn rename(&mut self, g: &str, name: &str) -> Result<()> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        let rt = self.require_active_group(&g)?;
        Self::require_group_kind(rt)?;
        self.require_admin(rt)?;
        let next = normalize_name(Some(name))?;
        self.commit_or_err(
            &g,
            Planner::Metadata(Box::new(move |m: &GroupMetadata| {
                Ok((m.name != next).then(|| GroupMetadata {
                    name: next.clone(),
                    ..m.clone()
                }))
            })),
        )
    }

    pub fn set_admin(&mut self, g: &str, profile_id: &str, admin: bool) -> Result<()> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        let rt = self.require_active_group(&g)?;
        Self::require_group_kind(rt)?;
        self.require_admin(rt)?;
        if admin && !principals(rt).contains(profile_id) {
            return Err(E2eeError::with("E2EE_INVALID_INPUT", "not-a-member"));
        }
        let target = profile_id.to_string();
        self.commit_or_err(
            &g,
            Planner::Metadata(Box::new(move |m: &GroupMetadata| {
                let has = m.admins.contains(&target);
                if has == admin {
                    return Ok(None);
                }
                let admins: Vec<String> = if admin {
                    m.admins.iter().cloned().chain([target.clone()]).collect()
                } else {
                    m.admins.iter().filter(|a| **a != target).cloned().collect()
                };
                if admins.is_empty() {
                    return Err(E2eeError::with("E2EE_NOT_ALLOWED", "last-admin"));
                }
                Ok(Some(GroupMetadata {
                    admins,
                    ..m.clone()
                }))
            })),
        )
    }

    /// A sole admin hands admin to another member before leaving a group.
    fn hand_over_admin(&mut self, g: &str) -> Result<()> {
        let Some(rt) = self.groups.get(g) else {
            return Ok(());
        };
        let meta = rt.record.metadata.clone();
        let me = self.opts.profile_id.clone();
        let others: Vec<String> = principals(rt).into_iter().filter(|p| *p != me).collect();
        let remaining = meta.admins.iter().any(|a| *a != me && others.contains(a));
        if meta.kind != ConversationKind::Group
            || !meta.admins.contains(&me)
            || others.is_empty()
            || remaining
        {
            return Ok(());
        }
        let heir = if others.contains(&meta.created_by) {
            meta.created_by.clone()
        } else {
            others[0].clone()
        };
        self.run_group_commit(
            g,
            &Planner::Metadata(Box::new(move |m: &GroupMetadata| {
                Ok((!m.admins.contains(&heir)).then(|| GroupMetadata {
                    admins: m.admins.iter().cloned().chain([heir.clone()]).collect(),
                    ..m.clone()
                }))
            })),
        )?;
        Ok(())
    }

    /// Proposes removing this profile's leaves (a leave, 8.1.2); false
    /// when another commit won the epoch first.
    fn propose_leave(&mut self, g: &str) -> Result<bool> {
        self.with_group(g, |e, rt| {
            e.catch_up_group(rt)?;
            if rt.record.status != GroupStatus::Active {
                return Ok(true);
            }
            let me = e.opts.profile_id.clone();
            let keys: Vec<String> = rt
                .record
                .members
                .iter()
                .filter(|m| m.profile_id.as_deref() == Some(me.as_str()))
                .map(|m| m.device_key.clone())
                .collect();
            let gid = rt.record.g.clone();
            let entries = e.mls()?.propose_remove(&gid, &keys)?;
            e.checkpoint(&mut [&mut *rt], Extra::default())?;
            let own = e.own_key()?;
            for (i, entry) in entries.iter().enumerate() {
                let request = SubmitEntryRequest {
                    kind: EntryKind::Proposal,
                    epoch: entry.epoch,
                    data: entry.data.clone(),
                    entry_hash: entry.entry_hash.clone(),
                    epoch_commitment: entry.epoch_commitment.clone(),
                    next_commit_key: entry.next_commit_key.clone(),
                    signature: entry.signature.clone(),
                    sender_device_key: own.clone(),
                    roster_add: vec![],
                    roster_remove: vec![keys.get(i).cloned().unwrap_or_else(|| own.clone())],
                    welcome: None,
                };
                if let Err(err) = e.api.submit_entry(&gid, &request) {
                    if err.code_is("E2EE_EPOCH_STALE") || err.code_is("E2EE_EPOCH_CONFLICT") {
                        return Ok(false);
                    }
                    return Err(err.into());
                }
            }
            let now = e.now();
            let notice = StoredNotice {
                kind: NoticeType::Left,
                actor_profile_id: Some(me.clone()),
                target_profile_ids: vec![me],
                detail: None,
            };
            let seq = rt.record.cursor + 1;
            e.add_notices(rt, vec![notice], seq, now);
            e.mark_gone(rt, GroupStatus::Left)?;
            Ok(true)
        })
    }

    /// Leaves a conversation (a sole admin hands admin over first).
    pub fn leave(&mut self, g: &str) -> Result<()> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        self.require_active_group(&g)?;
        self.hand_over_admin(&g)?;
        for _ in 0..5 {
            if self.propose_leave(&g)? {
                return Ok(());
            }
        }
        Err(E2eeError::with("E2EE_COMMIT_FAILED", "leave"))
    }
}
