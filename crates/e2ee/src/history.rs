//! The engine side of encrypted history backups (the web's
//! `lib/e2ee/engine/backup.ts`): the backup reads copies of the decrypted
//! history, never MLS state, and hands restored history back.

use crate::backup::format::{BackupGroup, BackupHistory};
use crate::engine::{Engine, Extra, GroupRuntime};
use crate::error::Result;
use crate::messages::accepted;
use crate::records::{GroupStatus, StoredGroup, StoredMessage};
use std::collections::BTreeMap;

/// A conversation known only from a backup: read-only (`restored`) until
/// this device joins it through a normal MLS device add. Cursor 0, so the
/// join processes the log from this device's first epoch.
fn restored_group(g: &BackupGroup, read_seq: u64) -> StoredGroup {
    StoredGroup {
        g: g.g.to_ascii_lowercase(),
        status: GroupStatus::Restored,
        metadata: g.metadata.clone(),
        cursor: 0,
        epoch: g.epoch,
        epoch_fp: g.epoch_fp.clone(),
        epoch_fps: BTreeMap::new(),
        commit_key: String::new(),
        members: g
            .members
            .iter()
            .map(|m| crate::records::StoredMember {
                device_key: m.device_key.to_ascii_lowercase(),
                ..m.clone()
            })
            .collect(),
        split_view: false,
        invalid_reason: None,
        delayed: false,
        leaving: vec![],
        bad_grants: vec![],
        activity: BTreeMap::new(),
        last_self_update_at: 0,
        self_update_requested: false,
        roster_check_needed: false,
        sent_seqs: vec![],
        sent_changes: BTreeMap::new(),
        settled: BTreeMap::new(),
        read_seq,
        created_at: g.created_at,
        joined_at: g.joined_at,
        updated_at: g.updated_at,
        pending_commit: None,
        // Backups do not record the suite; restoring joins the group anew,
        // and the joined record carries the real one.
        ciphersuite: crate::records::E2EE_CIPHERSUITE_AES128,
        successor: None,
        predecessor: None,
    }
}

impl Engine {
    /// Copies of the decrypted history for the backup (no MLS state, no
    /// pending sends, no changes the service has not accepted).
    pub fn backup_history(&self) -> Result<BackupHistory> {
        let mut out = BackupHistory::default();
        for (g, rt) in &self.groups {
            let r = &rt.record;
            out.groups.push(BackupGroup {
                g: r.g.clone(),
                metadata: r.metadata.clone(),
                members: r.members.clone(),
                epoch: r.epoch,
                epoch_fp: r.epoch_fp.clone(),
                created_at: r.created_at,
                joined_at: r.joined_at,
                updated_at: r.updated_at,
            });
            let mut settled = match self.own_key() {
                Ok(own) => accepted(r, &self.opts.profile_id, &own),
                Err(_) => BTreeMap::new(),
            };
            out.messages.extend(
                self.messages(g)
                    .into_iter()
                    .map(|m| settled.remove(&m.id).unwrap_or(m))
                    .filter(|m| !m.pending),
            );
        }
        Ok(out)
    }

    /// Merges restored history: local copies win (they are this device's
    /// own view), missing messages are added, unknown conversations are
    /// added read-only. Returns (conversations added, messages imported).
    pub fn import_backup_history(&mut self, history: &BackupHistory) -> Result<(usize, usize)> {
        self.require_ready()?;
        let mut by_group: BTreeMap<String, Vec<&StoredMessage>> = BTreeMap::new();
        for m in &history.messages {
            by_group
                .entry(m.g.to_ascii_lowercase())
                .or_default()
                .push(m);
        }
        let (mut conversations, mut imported) = (0, 0);
        for record in &history.groups {
            let g = record.g.to_ascii_lowercase();
            let restored = by_group.remove(&g).unwrap_or_default();
            let mut rt = match self.groups.remove(&g) {
                Some(rt) => rt,
                None => {
                    conversations += 1;
                    let max_seq = restored.iter().map(|m| m.seq).max().unwrap_or(0);
                    GroupRuntime::new(restored_group(record, max_seq))
                }
            };
            let result = (|| -> Result<()> {
                for m in restored {
                    if self.load_message(&mut rt, &m.id)? {
                        continue;
                    }
                    rt.put_message(StoredMessage {
                        g: g.clone(),
                        pending: false,
                        ..m.clone()
                    });
                    imported += 1;
                    if rt.dirty.len() >= 100 {
                        self.checkpoint(&mut [&mut rt], Extra::skip_wasm())?;
                    }
                }
                self.checkpoint(&mut [&mut rt], Extra::skip_wasm())
            })();
            self.groups.insert(g, rt);
            result?;
        }
        Ok((conversations, imported))
    }
}
