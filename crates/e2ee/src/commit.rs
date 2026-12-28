//! This device's commits (contract 8.7, the web's
//! `lib/e2ee/engine/commit.ts`): persisted before submission, merged on 200,
//! discarded on a refusal, and left pending when the outcome is unknown (the
//! log resolves it). The server orders commits: the first commit for an
//! epoch wins and every later one gets `E2EE_EPOCH_CONFLICT`.

use crate::api::{ApiDevice, EntryKind, SubmitEntryRequest, WelcomeUpload};
use crate::engine::{Engine, Extra, GroupRuntime};
use crate::error::{E2eeError, Result};
use crate::grant::credential_identity;
use crate::groups::{member_refs, touch_activity};
use crate::mls::{CommitOps, CommitResult, GroupSummary};
use crate::notices::{CommitChange, credential_wallets, derive_commit_notices};
use crate::records::PendingCommitRecord;
use std::collections::{BTreeMap, BTreeSet};

/// What to commit, and the device records of every KeyPackage it adds.
#[derive(Clone, Debug, Default)]
pub struct CommitIntent {
    pub ops: CommitOps,
    pub claimed: BTreeMap<String, ApiDevice>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// Sequenced at this log seq.
    Ok(u64),
    /// Another member's commit won this epoch.
    Conflict,
    /// The outcome is unknown or the request failed: retry later.
    Failed,
    /// Refused by the delivery service with this code.
    Rejected(Option<String>),
}

/// Every added leaf must carry the credential of the device record it was
/// claimed for.
fn verify_added_leaves(result: &CommitResult, claimed: &BTreeMap<String, ApiDevice>) -> bool {
    result.added.iter().all(|leaf| {
        claimed
            .get(&leaf.device_key.to_ascii_lowercase())
            .is_some_and(|r| leaf.identity == credential_identity(&r.grant.wallet, &r.grant_id))
    })
}

impl Engine {
    fn entry_request(&self, result: &CommitResult) -> Result<SubmitEntryRequest> {
        let added: Vec<String> = result
            .added
            .iter()
            .map(|l| l.device_key.to_ascii_lowercase())
            .collect();
        let removed: Vec<String> = result
            .removed
            .iter()
            .map(|l| l.device_key.to_ascii_lowercase())
            .collect();
        let welcome = match &result.welcome {
            Some(w) if !added.is_empty() => Some(WelcomeUpload {
                data: w.clone(),
                ratchet_tree: result.ratchet_tree.clone(),
                targets: added.clone(),
            }),
            _ => None,
        };
        Ok(SubmitEntryRequest {
            kind: EntryKind::Commit,
            epoch: result.entry.epoch,
            data: result.entry.data.clone(),
            entry_hash: result.entry.entry_hash.clone(),
            epoch_commitment: result.entry.epoch_commitment.clone(),
            next_commit_key: result.entry.next_commit_key.clone(),
            signature: result.entry.signature.clone(),
            sender_device_key: self.own_key()?,
            roster_add: added,
            roster_remove: removed,
            welcome,
        })
    }

    /// Applies a merged own commit to the record: notices, activity and the
    /// self-update bookkeeping. After a 200, and when the log shows the
    /// pending entry.
    pub(crate) fn finalize_own_commit(
        &mut self,
        rt: &mut GroupRuntime,
        pending: &PendingCommitRecord,
        summary: &GroupSummary,
        seq: u64,
        server_ts: i64,
    ) -> Result<()> {
        let own = self.own_key()?;
        let metadata_before = rt.record.metadata.clone();
        let members_before = member_refs(&rt.record);
        let added = self.leaf_refs(&pending.added);
        let removed = self.leaf_refs(&pending.removed);
        let leaving: BTreeSet<String> = rt.record.leaving.iter().cloned().collect();
        let wallets = credential_wallets(&pending.added);
        let profile = self.opts.profile_id.clone();
        let notices = derive_commit_notices(&CommitChange {
            committer_profile_id: Some(&profile),
            members_before: &members_before,
            added: &added,
            removed: &removed,
            metadata_before: &metadata_before,
            metadata_after: &summary.metadata,
            leaving: &leaving,
            creation: pending.epoch == 0 && metadata_before.created_by == profile,
            added_wallets: &wallets,
        });
        rt.record.pending_commit = None;
        let mut touched = vec![own];
        touched.extend(added.iter().map(|m| m.device_key.clone()));
        touch_activity(&mut rt.record, &touched, server_ts);
        if pending.self_update {
            rt.record.last_self_update_at = self.now();
            rt.record.self_update_requested = false;
        }
        rt.record.roster_check_needed = true;
        self.apply_summary(rt, summary);
        self.add_notices(rt, notices, seq, server_ts);
        Ok(())
    }

    /// Creates, persists and submits one commit for the group's current
    /// epoch. Runs with the log caught up.
    pub(crate) fn submit_commit(
        &mut self,
        rt: &mut GroupRuntime,
        intent: &CommitIntent,
    ) -> Result<CommitOutcome> {
        if rt.record.pending_commit.is_some() {
            return Ok(CommitOutcome::Failed);
        }
        let g = rt.record.g.clone();
        let result = self.mls()?.create_commit(&g, &intent.ops)?;
        if !verify_added_leaves(&result, &intent.claimed) {
            self.mls()?.discard_pending(&g)?;
            return Err(E2eeError::code("E2EE_DEVICE_MISMATCH"));
        }
        let pending = PendingCommitRecord {
            epoch: result.entry.epoch,
            entry_hash: result.entry.entry_hash.to_ascii_lowercase(),
            added: result.added.clone(),
            removed: result.removed.clone(),
            metadata_after: intent.ops.metadata.clone(),
            self_update: intent.ops.self_update == Some(true) || !result.removed.is_empty(),
            new_epoch_fp: result.new_epoch_fp.clone(),
            created_at: self.now(),
        };
        rt.record.pending_commit = Some(pending.clone());
        // Persist BEFORE submitting what the device produced (8.7).
        self.checkpoint(&mut [&mut *rt], Extra::default())?;
        let request = self.entry_request(&result)?;
        match self.api.submit_entry(&g, &request) {
            Ok(item) => {
                let summary = self.mls()?.merge_pending(&g)?;
                self.finalize_own_commit(rt, &pending, &summary, item.seq, item.created_at)?;
                self.checkpoint(&mut [&mut *rt], Extra::default())?;
                Ok(CommitOutcome::Ok(item.seq))
            }
            // Outcome unknown: keep the pending commit; the log resolves it.
            Err(e) if e.is_networkish() => Ok(CommitOutcome::Failed),
            Err(e) => {
                self.mls()?.discard_pending(&g)?;
                rt.record.pending_commit = None;
                self.checkpoint(&mut [&mut *rt], Extra::default())?;
                if e.code_is("E2EE_EPOCH_CONFLICT") || e.code_is("E2EE_EPOCH_STALE") {
                    Ok(CommitOutcome::Conflict)
                } else {
                    Ok(CommitOutcome::Rejected(e.code))
                }
            }
        }
    }

    /// Drops an unresolved pending commit once the server is known not to
    /// hold it.
    pub(crate) fn discard_pending_commit(&mut self, rt: &mut GroupRuntime) -> Result<()> {
        if rt.record.pending_commit.is_none() {
            return Ok(());
        }
        let g = rt.record.g.clone();
        self.mls()?.discard_pending(&g)?;
        rt.record.pending_commit = None;
        self.checkpoint(&mut [&mut *rt], Extra::default())
    }
}
