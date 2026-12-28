//! Contract 8.1: processing one log item, strictly in seq order (the web's
//! `lib/e2ee/engine/process.ts`). Every commit is validated against the
//! group's policy before the device accepts it; a commit that breaks policy
//! marks the conversation `invalid` instead of being merged.

use crate::api::{EntryKind, LogItem, LogItemType};
use crate::directory::RevocationState;
use crate::engine::{Engine, GroupRuntime};
use crate::error::{E2eeError, Result};
use crate::groups::{is_active, member_refs, touch_activity};
use crate::messages::{
    PayloadMeta, apply_own, apply_payload, at_log, placeholder_message, undecryptable_id,
};
use crate::mls::{ProcessResult, ProposalSummary, StagedSummary};
use crate::notices::{CommitChange, credential_wallets, derive_commit_notices};
use crate::payload::{Payload, decode_payload};
use crate::records::{GroupStatus, NoticeType, StoredNotice};
use crate::required::{DeviceStatus, MemberRef, is_strict_removal, may_be_idle};
use crate::validate::{AddedLeafRef, CommitValidationInput, Validation, validate_commit};
use client_mls::codec;
use std::collections::{BTreeMap, BTreeSet};

/// What the directory says about a staged commit's leaves.
struct CommitFacts {
    committer: MemberRef,
    added: Vec<AddedLeafRef>,
    removed: Vec<MemberRef>,
    /// Removed leaves whose removal 8.2 required at the entry's time.
    required: BTreeSet<String>,
    sender_ok: bool,
}

fn same_keys(a: &[String], b: &[String]) -> bool {
    let x: BTreeSet<String> = a.iter().map(|k| k.to_ascii_lowercase()).collect();
    let y: BTreeSet<String> = b.iter().map(|k| k.to_ascii_lowercase()).collect();
    x == y
}

/// Validation lookups that fail on the network become "try later".
fn retryable(e: E2eeError) -> E2eeError {
    if e.is_networkish() {
        e
    } else {
        E2eeError::Retryable("validation".into())
    }
}

impl Engine {
    /// 8.2 required-removal status of `device_key` when the entry was made.
    fn required_removal_at(
        &mut self,
        rt: &GroupRuntime,
        device_key: &str,
        at_ms: i64,
    ) -> Result<bool> {
        let leaving: BTreeSet<String> = rt.record.leaving.iter().cloned().collect();
        let bad: BTreeSet<String> = rt.record.bad_grants.iter().cloned().collect();
        let device = self.get_device(device_key)?;
        let revoked = match &device {
            Some(d) if d.revoked_at.is_some() => {
                let pinned = self.pinned_view();
                let now = self.now();
                self.directory
                    .revocation_state(&*self.api, d, now, &pinned)?
                    == RevocationState::Verified
            }
            _ => false,
        };
        let status: BTreeMap<String, DeviceStatus> = [(
            device_key.to_string(),
            DeviceStatus {
                revoked,
                expires_at: device.as_ref().map(|d| d.grant.expires_at * 1000),
                bad_grant: device.is_none(),
            },
        )]
        .into();
        if is_strict_removal(device_key, at_ms, &leaving, &bad, &status) {
            return Ok(true);
        }
        Ok(may_be_idle(rt.record.activity.get(device_key), at_ms))
    }

    /// The committer's leaf after an update path (8.8 renewal) keeps its
    /// signature key and must carry a valid credential.
    fn sender_leaf_ok(&mut self, staged: &StagedSummary, at_ms: i64) -> Result<bool> {
        let Some(after) = &staged.sender_leaf_after else {
            return Ok(true);
        };
        if !after
            .device_key
            .eq_ignore_ascii_case(&staged.sender.device_key)
        {
            return Ok(false);
        }
        if after.identity == staged.sender.identity {
            return Ok(true);
        }
        let pinned = self.pinned_view();
        let now = self.now();
        Ok(self
            .directory
            .check_leaf(&*self.api, after, at_ms, now, &pinned)?
            .ok)
    }

    fn validation_inputs(
        &mut self,
        rt: &GroupRuntime,
        item: &LogItem,
        staged: &StagedSummary,
    ) -> Result<CommitFacts> {
        let committer = MemberRef {
            device_key: staged.sender.device_key.to_ascii_lowercase(),
            profile_id: self.profile_of_leaf(&staged.sender.device_key),
        };
        let pinned = self.pinned_view();
        let now = self.now();
        let suite = if staged.added.is_empty() {
            0
        } else {
            self.mls()?.group_summary(&rt.record.g)?.ciphersuite
        };
        let mut added = Vec::new();
        for leaf in &staged.added {
            let check =
                self.directory
                    .check_leaf(&*self.api, leaf, item.created_at, now, &pinned)?;
            // The device's grant must admit the group's suite (the backend's
            // strict map): a valid grant on another suite is a bad leaf here.
            let joins = check
                .record
                .as_ref()
                .is_some_and(|r| crate::grant::grant_admits_suite(&r.grant, suite));
            added.push(AddedLeafRef {
                device_key: leaf.device_key.to_ascii_lowercase(),
                profile_id: check.profile_id,
                ok: check.ok && joins,
            });
        }
        let removed = self.leaf_refs(&staged.removed);
        let mut required = BTreeSet::new();
        for leaf in &removed {
            let own = leaf.profile_id.is_some() && leaf.profile_id == committer.profile_id;
            if !own && self.required_removal_at(rt, &leaf.device_key, item.created_at)? {
                required.insert(leaf.device_key.clone());
            }
        }
        let sender_ok = self.sender_leaf_ok(staged, item.created_at)?;
        Ok(CommitFacts {
            committer,
            added,
            removed,
            required,
            sender_ok,
        })
    }

    fn handle_staged_commit(
        &mut self,
        rt: &mut GroupRuntime,
        item: &LogItem,
        staged: &StagedSummary,
    ) -> Result<()> {
        let g = rt.record.g.clone();
        let CommitFacts {
            committer,
            added,
            removed,
            required,
            sender_ok,
        } = match self.validation_inputs(rt, item, staged) {
            Ok(x) => x,
            Err(e) => {
                self.mls()?.reject_staged(&g)?;
                return Err(retryable(e));
            }
        };
        let members_before = member_refs(&rt.record);
        if !sender_ok {
            self.mls()?.reject_staged(&g)?;
            self.mark_invalid(rt, "bad-sender-leaf", false)?;
            return Ok(());
        }
        let is_required = |k: &str| required.contains(k);
        let validation = validate_commit(&CommitValidationInput {
            entry_epoch: item.epoch,
            committer: &committer,
            members_before: &members_before,
            added: &added,
            removed: &removed,
            metadata_before: &staged.metadata_before,
            metadata_after: &staged.metadata_after,
            declared_ok: staged.self_removed || staged.declared_ok == Some(true),
            is_required_removal: &is_required,
        });
        if let Validation::Invalid { reason, split_view } = validation {
            self.mls()?.reject_staged(&g)?;
            self.mark_invalid(rt, reason, split_view)?;
            return Ok(());
        }
        let summary = self.mls()?.accept_staged(&g)?;
        if staged.self_removed {
            let notice = StoredNotice {
                kind: NoticeType::Removed,
                actor_profile_id: committer.profile_id.clone(),
                target_profile_ids: vec![self.opts.profile_id.clone()],
                detail: None,
            };
            self.add_notices(rt, vec![notice], item.seq, item.created_at);
            return self.mark_gone(rt, GroupStatus::Removed);
        }
        let leaving: BTreeSet<String> = rt.record.leaving.iter().cloned().collect();
        let added_refs: Vec<MemberRef> = added
            .iter()
            .map(|a| MemberRef {
                device_key: a.device_key.clone(),
                profile_id: a.profile_id.clone(),
            })
            .collect();
        let wallets = credential_wallets(&staged.added);
        let notices = derive_commit_notices(&CommitChange {
            committer_profile_id: committer.profile_id.as_deref(),
            members_before: &members_before,
            added: &added_refs,
            removed: &removed,
            metadata_before: &staged.metadata_before,
            metadata_after: &staged.metadata_after,
            leaving: &leaving,
            creation: item.epoch == 0
                && committer.profile_id.as_deref()
                    == Some(staged.metadata_before.created_by.as_str()),
            added_wallets: &wallets,
        });
        let mut touched = vec![committer.device_key.clone()];
        touched.extend(added.iter().map(|a| a.device_key.clone()));
        touch_activity(&mut rt.record, &touched, item.created_at);
        // A sibling of this device was removed: rotate this leaf's keys.
        let own = self.own_key()?;
        if removed.iter().any(|r| {
            r.profile_id.as_deref() == Some(self.opts.profile_id.as_str()) && r.device_key != own
        }) {
            rt.record.self_update_requested = true;
        }
        let added_keys: Vec<String> = added.iter().map(|a| a.device_key.clone()).collect();
        let removed_keys: Vec<String> = removed.iter().map(|r| r.device_key.clone()).collect();
        if !(same_keys(&item.roster_add, &added_keys)
            && same_keys(&item.roster_remove, &removed_keys))
        {
            rt.record.roster_check_needed = true;
        }
        self.apply_summary(rt, &summary);
        self.add_notices(rt, notices, item.seq, item.created_at);
        Ok(())
    }

    /// 8.1.2: only a Remove of a leaf of the proposer's own principal (a
    /// leave) is kept.
    fn handle_proposal(&mut self, rt: &mut GroupRuntime, p: &ProposalSummary) -> Result<()> {
        let Some(remove) = &p.remove else {
            return Ok(());
        };
        let proposer = self.profile_of_leaf(&p.sender.device_key);
        let target = self.profile_of_leaf(&remove.device_key);
        let key = remove.device_key.to_ascii_lowercase();
        if proposer.is_none() || proposer != target {
            let g = rt.record.g.clone();
            self.mls()?.drop_proposals(&g, &key)?;
            return Ok(());
        }
        if !rt.record.leaving.contains(&key) {
            rt.record.leaving.push(key);
        }
        Ok(())
    }

    /// The log shows a commit at the pending epoch: ours (merge) or another
    /// member's that won (discard ours; first commit wins).
    fn resolve_pending_from_log(&mut self, rt: &mut GroupRuntime, item: &LogItem) -> Result<bool> {
        let Some(pending) = rt.record.pending_commit.clone() else {
            return Ok(false);
        };
        let g = rt.record.g.clone();
        if item
            .entry_hash
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(&pending.entry_hash))
        {
            let summary = self.mls()?.merge_pending(&g)?;
            self.finalize_own_commit(rt, &pending, &summary, item.seq, item.created_at)?;
            return Ok(true);
        }
        self.mls()?.discard_pending(&g)?;
        rt.record.pending_commit = None;
        Ok(false)
    }

    fn process_entry_item(&mut self, rt: &mut GroupRuntime, item: &LogItem) -> Result<()> {
        if item.epoch < rt.record.epoch {
            return Ok(()); // Already applied (our own commit, or a replay).
        }
        if item.epoch > rt.record.epoch {
            self.mark_invalid(rt, "epoch-gap", false)?;
            return Ok(());
        }
        if item.kind == Some(EntryKind::Commit) && self.resolve_pending_from_log(rt, item)? {
            return Ok(());
        }
        for key in &item.roster_add {
            self.get_device(key)?;
        }
        let g = rt.record.g.clone();
        let result = match self.mls()?.process_entry(&g, &item.device_json()) {
            Ok(r) => r,
            Err(_) => {
                if item.kind == Some(EntryKind::Commit) {
                    self.mark_invalid(rt, "mls-process", false)?;
                }
                return Ok(());
            }
        };
        match result {
            ProcessResult::Own => {
                let summary = self.mls()?.group_summary(&g)?;
                self.apply_summary(rt, &summary);
                Ok(())
            }
            ProcessResult::Proposal(p) => self.handle_proposal(rt, &p),
            ProcessResult::Commit(staged) => self.handle_staged_commit(rt, item, &staged),
        }
    }

    /// The log reached this device's own edit, delete or reaction: it applies
    /// here, over earlier entries, as on every other device.
    fn apply_own_at_seq(&mut self, rt: &mut GroupRuntime, payload: &Payload) -> Result<()> {
        let own = self.own_key()?;
        self.load_message(rt, payload.target())?;
        let profile = &self.opts.profile_id;
        at_log(rt, payload.target(), profile, &own, |rt| {
            apply_own(rt, payload, profile, &own);
        });
        Ok(())
    }

    /// Applies this device's own changes below `seq` that the log no longer
    /// has (pruned before they were read back), at their place in the order.
    pub(crate) fn apply_skipped(&mut self, rt: &mut GroupRuntime, seq: u64) -> Result<bool> {
        let later = rt.record.sent_changes.split_off(&seq);
        let skipped = std::mem::replace(&mut rt.record.sent_changes, later);
        let before = rt.record.sent_seqs.len();
        rt.record.sent_seqs.retain(|s| *s >= seq);
        for payload in skipped.values() {
            self.apply_own_at_seq(rt, payload)?;
        }
        Ok(!skipped.is_empty() || rt.record.sent_seqs.len() != before)
    }

    /// A message this device sent itself, recognized by its ciphertext.
    fn mark_outbox_sent(&mut self, rt: &mut GroupRuntime, item: &LogItem) -> Result<bool> {
        let Some(id) = rt
            .outbox
            .values()
            .find(|o| o.sealed.as_ref().is_some_and(|s| s.data == item.data))
            .map(|o| o.id.clone())
        else {
            return Ok(false);
        };
        let entry = rt.outbox.remove(&id);
        rt.outbox_done.insert(id.clone());
        if let Some(e) = entry.as_ref().filter(|e| e.payload.t() != "msg") {
            self.apply_own_at_seq(rt, &e.payload)?;
        } else if entry.is_some() && self.load_message(rt, &id)? {
            let own = self.own_key()?;
            at_log(rt, &id, &self.opts.profile_id, &own, |rt| {
                if let Some(m) = rt.messages.get_mut(&id) {
                    m.pending = false;
                    m.seq = item.seq;
                    m.server_ts = item.created_at;
                }
            });
            rt.dirty.insert(id);
        }
        Ok(true)
    }

    fn process_message_item(&mut self, rt: &mut GroupRuntime, item: &LogItem) -> Result<()> {
        if let Some(i) = rt.record.sent_seqs.iter().position(|s| *s == item.seq) {
            rt.record.sent_seqs.remove(i);
            if let Some(payload) = rt.record.sent_changes.remove(&item.seq) {
                self.apply_own_at_seq(rt, &payload)?;
            }
            return Ok(());
        }
        if self.mark_outbox_sent(rt, item)? || self.load_message(rt, &undecryptable_id(item.seq))? {
            return Ok(());
        }
        let g = rt.record.g.clone();
        let placeholder = |rt: &mut GroupRuntime| {
            rt.put_message(placeholder_message(
                &g,
                item.seq,
                item.created_at,
                item.epoch,
            ));
        };
        let decrypted = match self.mls()?.decrypt_message(&g, &item.device_json()) {
            Ok(d) => d,
            Err(_) => {
                placeholder(rt);
                return Ok(());
            }
        };
        // 8.1.3: a message whose epoch_fp differs from ours: split view.
        let ours = decrypted.epoch_fp.clone().or_else(|| {
            rt.record
                .epoch_fps
                .get(&decrypted.epoch.to_string())
                .cloned()
        });
        if let (Some(o), Some(d)) = (ours, item.epoch_fp.as_deref())
            && !o.eq_ignore_ascii_case(d)
        {
            rt.record.split_view = true;
        }
        let Some(payload) = codec::unb64(&decrypted.body, "body")
            .ok()
            .and_then(|b| decode_payload(&b))
        else {
            placeholder(rt);
            return Ok(());
        };
        self.load_message(rt, payload.target())?;
        let sender_key = decrypted.sender.device_key.to_ascii_lowercase();
        let meta = PayloadMeta {
            g: g.clone(),
            seq: item.seq,
            server_ts: item.created_at,
            sender_profile_id: self.profile_of_leaf(&sender_key),
            sender_device_key: Some(sender_key),
            sig_ok: decrypted.sig_ok,
            epoch: Some(decrypted.epoch),
            body: Some(decrypted.body.clone()),
            sig: decrypted.sig.clone(),
            pending: false,
        };
        let own = self.own_key()?;
        at_log(rt, payload.target(), &self.opts.profile_id, &own, |rt| {
            apply_payload(rt, &payload, &meta);
        });
        rt.record.updated_at = rt.record.updated_at.max(item.created_at);
        Ok(())
    }

    pub(crate) fn process_log_item(&mut self, rt: &mut GroupRuntime, item: &LogItem) -> Result<()> {
        if !is_active(rt) {
            return Ok(());
        }
        match item.kind_of {
            LogItemType::Entry => self.process_entry_item(rt, item),
            LogItemType::Message => self.process_message_item(rt, item),
        }
    }
}
