//! Group record helpers shared by sync, commits and membership changes (the
//! web's `lib/e2ee/engine/groups.ts`).

use crate::engine::{Engine, Extra, GroupRuntime};
use crate::error::Result;
use crate::messages::settle_all;
use crate::mls::GroupSummary;
use crate::notices::notice_message;
use crate::records::{
    GroupStatus, Leaf, LeafActivity, NoticeType, StoredGroup, StoredMember, StoredMessage,
    StoredNotice, history_key,
};
use crate::required::MemberRef;
use std::collections::BTreeMap;

const MAX_EPOCH_FPS: usize = 8;

pub fn new_group_record(
    summary: &GroupSummary,
    now: i64,
    joined_at: i64,
    created_at: i64,
) -> StoredGroup {
    StoredGroup {
        g: summary.g.to_ascii_lowercase(),
        status: GroupStatus::Active,
        metadata: summary.metadata.clone(),
        cursor: 0,
        epoch: summary.epoch,
        epoch_fp: summary.epoch_fp.clone(),
        epoch_fps: [(summary.epoch.to_string(), summary.epoch_fp.clone())].into(),
        commit_key: summary.commit_key.clone(),
        members: summary
            .members
            .iter()
            .map(|l| StoredMember {
                device_key: l.device_key.to_ascii_lowercase(),
                profile_id: None,
                leaf: l.leaf,
                identity: l.identity.clone(),
            })
            .collect(),
        split_view: false,
        invalid_reason: None,
        delayed: false,
        leaving: vec![],
        bad_grants: vec![],
        activity: BTreeMap::new(),
        last_self_update_at: joined_at,
        self_update_requested: false,
        roster_check_needed: false,
        sent_seqs: vec![],
        sent_changes: BTreeMap::new(),
        settled: BTreeMap::new(),
        read_seq: 0,
        created_at,
        joined_at,
        updated_at: now,
        pending_commit: None,
        ciphersuite: summary.ciphersuite,
        successor: None,
        predecessor: None,
    }
}

pub fn member_refs(record: &StoredGroup) -> Vec<MemberRef> {
    record
        .members
        .iter()
        .map(|m| MemberRef {
            device_key: m.device_key.clone(),
            profile_id: m.profile_id.clone(),
        })
        .collect()
}

pub fn touch_activity(record: &mut StoredGroup, device_keys: &[String], at: i64) {
    for k in device_keys {
        record
            .activity
            .insert(k.to_ascii_lowercase(), LeafActivity { at, known: true });
    }
}

pub fn is_active(rt: &GroupRuntime) -> bool {
    rt.record.status == GroupStatus::Active
}

impl Engine {
    pub(crate) fn leaf_refs(&mut self, leaves: &[Leaf]) -> Vec<MemberRef> {
        leaves
            .iter()
            .map(|l| {
                let device_key = l.device_key.to_ascii_lowercase();
                let profile_id = self.profile_of_leaf(&device_key);
                MemberRef {
                    device_key,
                    profile_id,
                }
            })
            .collect()
    }

    /// Mirrors a group summary into the record (members, epoch, fp,
    /// metadata), keeping the last eight epoch fingerprints.
    pub(crate) fn apply_summary(&mut self, rt: &mut GroupRuntime, summary: &GroupSummary) {
        let members: Vec<StoredMember> = summary
            .members
            .iter()
            .map(|l| {
                let device_key = l.device_key.to_ascii_lowercase();
                StoredMember {
                    profile_id: self.profile_of_leaf(&device_key),
                    device_key,
                    leaf: l.leaf,
                    identity: l.identity.clone(),
                }
            })
            .collect();
        let r = &mut rt.record;
        r.members = members;
        r.epoch = summary.epoch;
        r.epoch_fp = summary.epoch_fp.clone();
        r.commit_key = summary.commit_key.clone();
        r.metadata = summary.metadata.clone();
        r.epoch_fps
            .insert(summary.epoch.to_string(), summary.epoch_fp.clone());
        let mut epochs: Vec<u64> = r.epoch_fps.keys().filter_map(|k| k.parse().ok()).collect();
        epochs.sort_unstable_by(|a, b| b.cmp(a));
        let keep: Vec<String> = epochs
            .iter()
            .take(MAX_EPOCH_FPS)
            .map(u64::to_string)
            .collect();
        r.epoch_fps.retain(|k, _| keep.contains(k));
        let leaves: Vec<String> = r.members.iter().map(|m| m.device_key.clone()).collect();
        r.leaving.retain(|k| leaves.contains(k));
        r.bad_grants.retain(|k| leaves.contains(k));
        r.activity.retain(|k, _| leaves.contains(k));
    }

    /// The last sequenced entry of the timeline (loaded or stored).
    fn last_sequenced(&self, rt: &GroupRuntime) -> Option<StoredMessage> {
        let stored = self.store.last_sequenced(&rt.record.g).ok().flatten();
        rt.messages
            .values()
            .filter(|m| !m.pending)
            .chain(stored.iter())
            .filter(|m| !rt.deleted.contains(&m.id))
            .max_by_key(|m| history_key(m))
            .cloned()
    }

    /// Appends notices for the entry at `seq`; consecutive key-only commits
    /// collapse into one "safety code changed" notice.
    pub(crate) fn add_notices(
        &mut self,
        rt: &mut GroupRuntime,
        notices: Vec<StoredNotice>,
        seq: u64,
        server_ts: i64,
    ) {
        let only_safety = notices.len() == 1 && notices[0].kind == NoticeType::SafetyCodeChanged;
        if only_safety
            && let Some(last) = self.last_sequenced(rt)
            && last.notice.as_ref().map(|n| n.kind) == Some(NoticeType::SafetyCodeChanged)
        {
            rt.messages.remove(&last.id);
            rt.dirty.remove(&last.id);
            rt.deleted.insert(last.id);
        }
        let g = rt.record.g.clone();
        for (i, n) in notices.into_iter().enumerate() {
            rt.put_message(notice_message(&g, seq, i, server_ts, n));
        }
        rt.record.updated_at = rt.record.updated_at.max(server_ts);
    }

    pub(crate) fn mark_invalid(
        &mut self,
        rt: &mut GroupRuntime,
        reason: &str,
        split_view: bool,
    ) -> Result<()> {
        rt.record.status = GroupStatus::Invalid;
        rt.record.invalid_reason = Some(reason.to_string());
        rt.record.split_view = rt.record.split_view || split_view;
        settle_all(rt, &self.opts.profile_id, &self.own_key()?);
        Ok(())
    }

    /// Ends local participation: the MLS group is deleted, the timeline kept.
    pub(crate) fn mark_gone(&mut self, rt: &mut GroupRuntime, status: GroupStatus) -> Result<()> {
        let g = rt.record.g.clone();
        if let Some(m) = self.mls.as_mut()
            && m.has_group(&g)
        {
            m.delete_group(&g)?;
        }
        rt.record.status = status;
        rt.record.pending_commit = None;
        rt.record.delayed = false;
        settle_all(rt, &self.opts.profile_id, &self.own_key()?);
        self.checkpoint(&mut [&mut *rt], Extra::default())
    }

    /// Loads a stored message into the group's working set (if not there).
    pub(crate) fn load_message(&self, rt: &mut GroupRuntime, id: &str) -> Result<bool> {
        if rt.messages.contains_key(id) {
            return Ok(true);
        }
        if rt.deleted.contains(id) {
            return Ok(false);
        }
        match self.store.message(&rt.record.g, id)? {
            Some(m) => {
                rt.messages.insert(m.id.clone(), m);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}
