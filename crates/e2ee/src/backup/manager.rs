//! Encrypted message-history backup (history backup v2, P35 8; the web's
//! `lib/e2ee/backup/manager.ts`).
//!
//! - Turning backup on creates a random backup key K_b and a recovery code,
//!   uploads K_b wrapped by the code (the envelope), then the whole local
//!   history as encrypted, padded chunks. Later runs append only what
//!   changed. MLS state is never part of it.
//! - Chunks form a hash chain. Before appending, a device follows whatever
//!   the server has after its last seen chunk; every append names the seq it
//!   must get, so two devices appending at once cannot fork the chain
//!   silently. A fork starts a new chain with a full snapshot and compacts
//!   everything before it, as a regular compaction does.
//! - Restoring unwraps K_b with the code, downloads and verifies the whole
//!   chain, merges the segments (later chunks win) and imports the result.
//!   Any gap, reorder, replay or broken link fails with
//!   `E2EE_BACKUP_CORRUPT` and imports nothing. The device still joins
//!   groups through normal MLS device adds; a restored chat is read-only
//!   (`restored`) until then.

use super::BackupError;
use super::api::{ApiBackup, E2eeBackupApi};
use super::chain::{ChainState, ChainTip, LinkMode, Linked, link_chunk};
use super::crypto::{
    MAX_SEGMENT_BYTES, chunk_hash, derive_chunk_key, new_backup_key, open_envelope, seal_chunk,
    seal_envelope,
};
use super::format::{
    BackupHistory, EncodedSegment, Segment, decode_segment, merge_segments, message_key,
    pack_segments,
};
use super::merge::{Prints, ServerCopy, group_key, group_print, message_print};
use super::recovery::{RecoveryCode, generate_recovery_code, parse_recovery_code};
use crate::engine::Engine;
use crate::types::EngineStatus;
use client_mls::codec::{b64, unb64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const COMPACT_AT_CHUNKS: u64 = 1000;
const LIST_PAGE: u32 = 500;
const APPEND_CONFLICT_RETRIES: u32 = 3;
const AUX_NAME: &str = "backup";

/// The backup's state words, as the web's `E2eeBackupPhase`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupPhase {
    Loading,
    /// No backup on the server.
    Off,
    /// The server has a backup this device is not connected to.
    Available,
    /// This device backs up into the active (or pending) generation.
    On,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSnapshot {
    pub phase: BackupPhase,
    pub backup_created_at: Option<i64>,
    pub backup_updated_at: Option<i64>,
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub last_backup_at: Option<i64>,
    /// The first full upload (or a replacement) has not finished yet.
    pub uploading: bool,
    pub last_error: Option<&'static str>,
}

/// What a restore imported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreResult {
    pub conversations: usize,
    pub messages: usize,
}

/// This device's backup state, sealed in the engine's store (the web keeps
/// it in its own IndexedDB database with a non-extractable chunk key).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalState {
    profile_id: String,
    device_key: String,
    backup_id: String,
    /// Base64 of the generation's 32-byte chunk key.
    chunk_key: String,
    activated: bool,
    created_at: i64,
    last_backup_at: Option<i64>,
    compact_through_seq: Option<u64>,
    chain: ChainState,
    group_prints: BTreeMap<String, String>,
    message_prints: BTreeMap<String, String>,
    /// While a new chain is written: the prints of the last uploads before
    /// it, to tell this device's changes from copies others have updated.
    #[serde(default, skip_serializing_if = "Prints::is_empty")]
    known: Prints,
    /// Exact chunks this device submitted at a conflicting position. Only
    /// these local duplicates can be omitted when rebuilding a fork.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    own_forks: BTreeMap<u64, String>,
}

impl LocalState {
    fn key(&self) -> Result<Zeroizing<[u8; 32]>, BackupError> {
        let raw = Zeroizing::new(unb64(&self.chunk_key, "key").map_err(|_| BackupError::Corrupt)?);
        let k: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| BackupError::Corrupt)?;
        Ok(Zeroizing::new(k))
    }

    fn start_new_chain(&mut self) {
        self.chain.restart = true;
        self.known.groups.append(&mut self.group_prints);
        self.known.messages.append(&mut self.message_prints);
    }

    /// A new chain because the server's is broken: earlier uploads may be
    /// lost, so they say nothing about what the server holds.
    fn replace_broken_chain(&mut self) {
        self.start_new_chain();
        self.known = Prints::default();
    }

    fn replacing(&self) -> bool {
        self.chain.restart || self.compact_through_seq.is_some()
    }

    /// Notes that the chain accounts for this device's copies (`own`) of
    /// the segment's records.
    fn mark_uploaded(&mut self, segment: &EncodedSegment, own: &Prints) {
        for key in segment.groups.iter().map(group_key) {
            if let Some(p) = own.groups.get(&key) {
                self.group_prints.insert(key, p.clone());
            }
        }
        for key in segment.messages.iter().map(|m| message_key(&m.g, &m.id)) {
            if let Some(p) = own.messages.get(&key) {
                self.message_prints.insert(key, p.clone());
            }
        }
    }

    /// Moves past one chunk found on the server.
    fn follow(&mut self, seq: u64, linked: Option<ChainTip>) {
        let Some(tip) = linked else {
            self.chain.seq = seq;
            return;
        };
        let started = self.chain.index >= 0 && tip.epoch > self.chain.epoch;
        if started && self.chain.restart {
            self.compact_through_seq = Some(self.compact_through_seq.unwrap_or(0).max(seq - 1));
        }
        self.chain = ChainState::at(tip, seq, self.chain.restart && !started);
    }

    fn changed(&self, h: &BackupHistory) -> BackupHistory {
        BackupHistory {
            groups: h
                .groups
                .iter()
                .filter(|g| self.group_prints.get(&group_key(g)) != Some(&group_print(g)))
                .cloned()
                .collect(),
            messages: h
                .messages
                .iter()
                .filter(|m| {
                    self.message_prints.get(&message_key(&m.g, &m.id)) != Some(&message_print(m))
                })
                .cloned()
                .collect(),
        }
    }
}

enum Append {
    Appended,
    Forked,
    Conflict,
}

/// The backup manager of one profile.
pub struct BackupManager {
    api: Box<dyn E2eeBackupApi>,
    snapshot: BackupSnapshot,
    local: Option<LocalState>,
    /// The server's chain while this device replaces it.
    server: Option<ServerCopy>,
}

impl std::fmt::Debug for BackupManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupManager")
            .field("snapshot", &self.snapshot)
            .finish_non_exhaustive()
    }
}

fn phase_of(connected: bool, server_has: bool) -> BackupPhase {
    if connected {
        BackupPhase::On
    } else if server_has {
        BackupPhase::Available
    } else {
        BackupPhase::Off
    }
}

impl BackupManager {
    pub fn new(api: Box<dyn E2eeBackupApi>) -> BackupManager {
        BackupManager {
            api,
            snapshot: BackupSnapshot {
                phase: BackupPhase::Loading,
                backup_created_at: None,
                backup_updated_at: None,
                used_bytes: 0,
                quota_bytes: 0,
                last_backup_at: None,
                uploading: false,
                last_error: None,
            },
            local: None,
            server: None,
        }
    }

    pub fn snapshot(&self) -> &BackupSnapshot {
        &self.snapshot
    }

    fn device_key(engine: &Engine) -> Result<String, BackupError> {
        if engine.status() != EngineStatus::Ready {
            return Err(BackupError::NotReady);
        }
        engine
            .device_key()
            .map(str::to_string)
            .ok_or(BackupError::NotReady)
    }

    fn save(&self, engine: &mut Engine) -> Result<(), BackupError> {
        engine
            .store
            .put_aux(AUX_NAME, self.local.as_ref())
            .map_err(|_| BackupError::Failed)
    }

    fn forget(&mut self, engine: &mut Engine) -> Result<(), BackupError> {
        self.local = None;
        self.server = None;
        self.save(engine)
    }

    /// A 404 on our generation means it was deleted or replaced elsewhere.
    fn with_backup<T>(
        &mut self,
        engine: &mut Engine,
        r: Result<T, crate::api::ApiError>,
    ) -> Result<T, BackupError> {
        match r {
            Ok(v) => Ok(v),
            Err(e) if e.status == 404 => {
                self.forget(engine)?;
                let _ = self.load_state(engine);
                Err(BackupError::Replaced)
            }
            Err(e) => Err(BackupError::from_api(&e)),
        }
    }

    /// Reads the server status and this device's state.
    fn load_state(&mut self, engine: &mut Engine) -> Result<Option<ApiBackup>, BackupError> {
        let mut local: Option<LocalState> = engine
            .store
            .get_aux(AUX_NAME)
            .map_err(|_| BackupError::Failed)?;
        if local
            .as_ref()
            .is_some_and(|l| Some(l.device_key.as_str()) != engine.device_key())
        {
            // Re-enrolled (or revoked and wiped): the old state is stale.
            local = None;
            engine
                .store
                .put_aux::<LocalState>(AUX_NAME, None)
                .map_err(|_| BackupError::Failed)?;
        }
        let status = self
            .api
            .get_status()
            .map_err(|e| BackupError::from_api(&e))?;
        let active = status.backup.clone();
        if let Some(l) = &local
            && l.activated
            && active.as_ref().map(|a| a.backup_id.as_str()) != Some(l.backup_id.as_str())
        {
            // Replaced or turned off on another device.
            local = None;
            engine
                .store
                .put_aux::<LocalState>(AUX_NAME, None)
                .map_err(|_| BackupError::Failed)?;
            self.snapshot.last_error = Some(BackupError::Replaced.code());
        }
        self.snapshot.phase = phase_of(local.is_some(), active.is_some());
        self.snapshot.backup_created_at = active.as_ref().map(|a| a.created_at);
        self.snapshot.backup_updated_at = active.as_ref().map(|a| a.updated_at);
        self.snapshot.used_bytes = status.used_bytes;
        self.snapshot.quota_bytes = status.quota_bytes;
        self.snapshot.last_backup_at = local.as_ref().and_then(|l| l.last_backup_at);
        self.snapshot.uploading = local.as_ref().is_some_and(|l| !l.activated);
        self.local = local;
        Ok(active)
    }

    /// Re-reads the server status and this device's local state.
    pub fn refresh(&mut self, engine: &mut Engine) -> Result<(), BackupError> {
        match self.load_state(engine) {
            Ok(_) => Ok(()),
            Err(e) => {
                self.snapshot.phase = BackupPhase::Error;
                self.snapshot.last_error = Some(e.code());
                Err(e)
            }
        }
    }

    /// A new recovery code (nothing is sent until `confirm_backup`). Show
    /// its display form once; never store it.
    pub fn prepare_backup(&self, engine: &Engine) -> Result<RecoveryCode, BackupError> {
        Self::device_key(engine)?;
        Ok(generate_recovery_code())
    }

    /// Starts a new generation wrapped by the prepared code and uploads the
    /// whole history; it replaces any existing backup once complete.
    pub fn confirm_backup(
        &mut self,
        engine: &mut Engine,
        prepared: &RecoveryCode,
    ) -> Result<(), BackupError> {
        let device_key = Self::device_key(engine)?;
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| BackupError::Failed)?;
        let backup_id = client_codec::hex::encode_0x(&id);
        let backup_key = new_backup_key();
        let envelope = seal_envelope(
            &prepared.secret,
            &backup_key,
            &backup_id,
            engine.profile_id(),
        )?;
        let chunk_key = derive_chunk_key(&backup_key, &backup_id);
        self.api
            .create_backup(&backup_id, &envelope, &device_key)
            .map_err(|e| BackupError::from_api(&e))?;
        self.local = Some(LocalState {
            profile_id: engine.profile_id().to_string(),
            device_key,
            backup_id,
            chunk_key: b64(chunk_key.as_ref()),
            activated: false,
            created_at: engine.now(),
            last_backup_at: None,
            compact_through_seq: None,
            chain: ChainState::default(),
            group_prints: BTreeMap::new(),
            message_prints: BTreeMap::new(),
            known: Prints::default(),
            own_forks: BTreeMap::new(),
        });
        self.save(engine)?;
        self.snapshot.phase = BackupPhase::On;
        self.snapshot.uploading = true;
        self.snapshot.last_error = None;
        self.run_until_settled(engine)
    }

    /// Uploads what changed since the last run (a no-op when backup is off).
    pub fn backup_now(&mut self, engine: &mut Engine) -> Result<(), BackupError> {
        if self.local.is_none() {
            self.load_state(engine)?;
        }
        if self.local.is_none() {
            return Ok(());
        }
        let r = self.run_until_settled(engine);
        if let Err(e) = &r {
            self.snapshot.last_error = Some(e.code());
        }
        r
    }

    fn run_until_settled(&mut self, engine: &mut Engine) -> Result<(), BackupError> {
        // A fork or a compaction asks for one more run right away.
        for _ in 0..4 {
            if !self.run_incremental(engine)? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// One incremental run; true when another run should follow at once.
    fn run_incremental(&mut self, engine: &mut Engine) -> Result<bool, BackupError> {
        if self.local.is_none() || engine.status() != EngineStatus::Ready {
            return Ok(false);
        }
        let device_key = Self::device_key(engine)?;
        let (segments, own) = self.pending_segments(engine)?;
        for segment in &segments {
            if self.append_segment(engine, &device_key, segment, &own)? {
                return Ok(true);
            }
        }
        let mut local = self.local.clone().ok_or(BackupError::Replaced)?;
        let mut backup = None;
        if !local.activated {
            let r = self.api.activate(&local.backup_id, &device_key);
            backup = Some(self.with_backup(engine, r)?);
            local.activated = true;
        }
        if let Some(through) = local.compact_through_seq {
            if !segments.is_empty() {
                // Another device may have appended during the upload: the
                // next run looks again before the old chunks go.
                self.local = Some(local);
                self.save(engine)?;
                return Ok(true);
            }
            let r = self.api.compact(&local.backup_id, &device_key, through);
            backup = Some(self.with_backup(engine, r)?);
            local.compact_through_seq = None;
            local.known = Prints::default();
            local.own_forks.retain(|seq, _| *seq > through);
            self.server = None;
        }
        local.last_backup_at = Some(engine.now());
        self.local = Some(local.clone());
        self.save(engine)?;
        if backup.is_none() && !segments.is_empty() {
            let r = self.api.get_backup(&local.backup_id);
            backup = Some(self.with_backup(engine, r)?);
        }
        let mut again = false;
        if backup.is_some_and(|b| b.chunk_count >= COMPACT_AT_CHUNKS) && !local.chain.restart {
            // Re-upload everything as a new chain, then drop what came
            // before. The chain is read first: when that fails (a download
            // limit), backups go on in the old one, and the next try reads
            // on from there.
            let read = self.read_server(engine);
            let current = self
                .server
                .as_ref()
                .is_some_and(|s| s.read_to >= local.chain.seq);
            match read {
                Ok(()) if current => {
                    local.start_new_chain();
                    self.local = Some(local.clone());
                    self.save(engine)?;
                    again = true;
                }
                Err(BackupError::Replaced) => return Err(BackupError::Replaced),
                Ok(()) | Err(_) => {}
            }
        }
        let status = self
            .api
            .get_status()
            .map_err(|e| BackupError::from_api(&e))?;
        let Some(active) = status.backup.filter(|a| a.backup_id == local.backup_id) else {
            self.forget(engine)?;
            let _ = self.load_state(engine);
            return Err(BackupError::Replaced);
        };
        self.snapshot = BackupSnapshot {
            phase: BackupPhase::On,
            backup_created_at: Some(active.created_at),
            backup_updated_at: Some(active.updated_at),
            used_bytes: status.used_bytes,
            quota_bytes: status.quota_bytes,
            last_backup_at: local.last_backup_at,
            uploading: false,
            last_error: None,
        };
        Ok(again)
    }

    /// What to upload this run, after catching up with the server's chain,
    /// and the prints of this device's own copies.
    fn pending_segments(
        &mut self,
        engine: &mut Engine,
    ) -> Result<(Vec<EncodedSegment>, Prints), BackupError> {
        let history = engine.backup_history().map_err(|_| BackupError::Failed)?;
        let own = Prints::of(&history);
        let now = engine.now();
        let local = self.local.clone().ok_or(BackupError::Replaced)?;
        if !local.replacing() {
            let segments = pack_segments(&local.changed(&history), MAX_SEGMENT_BYTES, now)?;
            if segments.is_empty() || !self.catch_up(engine)? {
                return Ok((segments, own));
            }
            self.replace_broken_chain(engine)?;
        } else if self.catch_up(engine)? {
            self.replace_broken_chain(engine)?;
        }
        // Read after catching up: nothing goes into the new chain behind a
        // chunk that was not read.
        self.read_server(engine)?;
        let mut local = self.local.clone().ok_or(BackupError::Replaced)?;
        let server = self.server.as_ref().ok_or(BackupError::Failed)?;
        if server.read_to < local.chain.seq {
            // The list can temporarily omit the last verified append.
            // Post ordinary changes at the verified position. A later run
            // can resume compaction after it has seen the whole chain.
            if !local.chain.restart || local.compact_through_seq.is_some() || local.known.is_empty()
            {
                // Keep both chains until the listing catches up. The
                // server counter distinguishes lag from an actual rollback.
                let r = self.api.get_backup(&local.backup_id);
                let backup = self.with_backup(engine, r)?;
                return Err(if backup.next_seq <= local.chain.seq {
                    BackupError::Corrupt
                } else {
                    BackupError::Failed
                });
            }
            local.chain.restart = false;
            local.group_prints = std::mem::take(&mut local.known.groups);
            local.message_prints = std::mem::take(&mut local.known.messages);
            let segments = pack_segments(&local.changed(&history), MAX_SEGMENT_BYTES, now)?;
            self.local = Some(local);
            self.save(engine)?;
            return Ok((segments, own));
        }
        let through = if local.chain.restart {
            u64::MAX
        } else {
            local.compact_through_seq.unwrap_or(0)
        };
        let mut prints = Prints {
            groups: std::mem::take(&mut local.group_prints),
            messages: std::mem::take(&mut local.message_prints),
        };
        let missing = server.missing(&history, through, &local.known, &mut prints);
        local.group_prints = prints.groups;
        local.message_prints = prints.messages;
        self.local = Some(local);
        self.save(engine)?;
        Ok((pack_segments(&missing, MAX_SEGMENT_BYTES, now)?, own))
    }

    fn replace_broken_chain(&mut self, engine: &mut Engine) -> Result<(), BackupError> {
        let local = self.local.as_mut().ok_or(BackupError::Replaced)?;
        local.replace_broken_chain();
        self.save(engine)
    }

    /// Reads the server's chunks this device has not read yet. A new chain
    /// replaces them, and they may carry history from other devices that
    /// this one never had. A regular rewrite stops on a failed read. A
    /// repair can skip only a known duplicate from this device.
    fn read_server(&mut self, engine: &mut Engine) -> Result<(), BackupError> {
        let local = self.local.clone().ok_or(BackupError::Replaced)?;
        let mut copy = self
            .server
            .take()
            .filter(|c| c.backup_id == local.backup_id)
            .unwrap_or_else(|| ServerCopy::new(&local.backup_id));
        let read = self.read_chunks(engine, &local, &mut copy);
        if read != Err(BackupError::Replaced) {
            // Also after a failure: the next try reads on from here.
            self.server = Some(copy);
        }
        read
    }

    fn read_chunks(
        &mut self,
        engine: &mut Engine,
        local: &LocalState,
        copy: &mut ServerCopy,
    ) -> Result<(), BackupError> {
        let key = local.key()?;
        loop {
            let r = self
                .api
                .list_chunks(&local.backup_id, copy.read_to, LIST_PAGE);
            let page = self.with_backup(engine, r)?;
            for item in &page.items {
                if item.seq <= copy.read_to {
                    return Err(BackupError::Corrupt);
                }
                if let Some((tip, json)) =
                    self.read_link(engine, local, &key, copy.tip, item.seq)?
                {
                    copy.add(item.seq, decode_segment(&json)?);
                    copy.tip = Some(tip);
                }
                copy.read_to = item.seq;
            }
            if page.next_after_seq.is_none() {
                if copy.read_to == local.chain.seq && copy.tip != local.chain.tip() {
                    return Err(BackupError::Corrupt);
                }
                return Ok(());
            }
            if page.items.is_empty() {
                return Err(BackupError::Corrupt);
            }
        }
    }

    /// A missing chunk could contain another device's deletion. Never
    /// rewrite past it. Only this device's exact, unlinked duplicate can
    /// be skipped, since its local changes are included in the rewrite.
    fn read_link(
        &mut self,
        engine: &mut Engine,
        local: &LocalState,
        key: &[u8; 32],
        tip: Option<ChainTip>,
        seq: u64,
    ) -> Result<Option<Linked>, BackupError> {
        let chunk = match self.api.get_chunk(&local.backup_id, seq) {
            Err(e) if e.status == 404 => {
                let r = self.api.get_backup(&local.backup_id);
                self.with_backup(engine, r)?;
                // A concurrent rewrite can remove the old prefix between
                // listing and download. Retry against the replacement.
                let r = self.api.list_chunks(&local.backup_id, 0, 1);
                let page = self.with_backup(engine, r)?;
                if page.items.first().is_some_and(|item| item.seq > seq) {
                    return Err(BackupError::Failed);
                }
                return Err(BackupError::Corrupt);
            }
            Err(e) => return Err(BackupError::from_api(&e)),
            Ok(c) if c.seq != seq => return Err(BackupError::Corrupt),
            Ok(c) => c,
        };
        let data = unb64(&chunk.data, "chunk").map_err(|_| BackupError::Corrupt)?;
        let linked = link_chunk(key, &local.backup_id, tip, &data, LinkMode::Adopt)?;
        if linked.is_none() && local.own_forks.get(&seq) != Some(&b64(&chunk_hash(&data))) {
            return Err(BackupError::Corrupt);
        }
        Ok(linked)
    }

    /// Follows the chunks after this device's last seen seq: its own
    /// appends whose answer was lost, and other devices'. True when the
    /// server's chain ends on a chunk that does not continue this device's
    /// chain (a fork).
    fn catch_up(&mut self, engine: &mut Engine) -> Result<bool, BackupError> {
        let mut local = self.local.clone().ok_or(BackupError::Replaced)?;
        let key = local.key()?;
        let mut forked = false;
        let mut after = local.chain.seq;
        loop {
            let r = self.api.list_chunks(&local.backup_id, after, LIST_PAGE);
            let page = self.with_backup(engine, r)?;
            let items: Vec<u64> = page
                .items
                .iter()
                .map(|i| i.seq)
                .filter(|s| *s > after)
                .collect();
            for seq in &items {
                let linked = self
                    .read_link(engine, &local, &key, local.chain.tip(), *seq)?
                    .map(|(t, _)| t);
                forked = linked.is_none();
                local.follow(*seq, linked);
                after = *seq;
            }
            if page.next_after_seq.is_none() || items.is_empty() {
                break;
            }
        }
        self.local = Some(local);
        self.save(engine)?;
        Ok(forked)
    }

    /// Seals and uploads one segment; true when the chain forked (the next
    /// run starts a new chain).
    fn append_segment(
        &mut self,
        engine: &mut Engine,
        device_key: &str,
        segment: &EncodedSegment,
        own: &Prints,
    ) -> Result<bool, BackupError> {
        let mut retries = 0;
        loop {
            match self.try_append(engine, device_key, segment, own)? {
                Append::Appended => return Ok(false),
                Append::Forked => return Ok(true),
                Append::Conflict => {}
            }
            let followed = if retries >= APPEND_CONFLICT_RETRIES {
                false
            } else {
                self.follow_after_conflict(engine)?
            };
            if !followed {
                let mut local = self.local.clone().ok_or(BackupError::Replaced)?;
                local.replace_broken_chain();
                self.local = Some(local);
                self.save(engine)?;
                return Ok(true);
            }
            if self.local.as_ref().is_some_and(LocalState::replacing) {
                // The next run reads what arrived before it goes on.
                return Ok(true);
            }
            retries += 1;
        }
    }

    /// After a 409: follows what other devices appended. False when the
    /// append cannot simply be retried.
    fn follow_after_conflict(&mut self, engine: &mut Engine) -> Result<bool, BackupError> {
        let seen = self.local.as_ref().map_or(0, |l| l.chain.seq);
        if self.catch_up(engine)? {
            return Ok(false);
        }
        if self.local.as_ref().is_some_and(|l| l.chain.seq > seen) {
            return Ok(true);
        }
        // A delayed list can catch up. A missing position or a server
        // rollback cannot be repaired safely from one device's history.
        let local = self.local.clone().ok_or(BackupError::Replaced)?;
        let r = self.api.get_backup(&local.backup_id);
        let backup = self.with_backup(engine, r)?;
        let seq = seen + 1;
        if backup.next_seq < seq {
            return Err(BackupError::Corrupt);
        }
        if backup.next_seq > seq {
            match self.api.get_chunk(&local.backup_id, seq) {
                Err(e) if e.status == 404 => return Err(BackupError::Corrupt),
                Err(e) => return Err(BackupError::from_api(&e)),
                Ok(_) => {}
            }
        }
        Err(BackupError::Failed)
    }

    fn try_append(
        &mut self,
        engine: &mut Engine,
        device_key: &str,
        segment: &EncodedSegment,
        own: &Prints,
    ) -> Result<Append, BackupError> {
        let mut local = self.local.clone().ok_or(BackupError::Replaced)?;
        let key = local.key()?;
        let link = local.chain.next_link();
        let data = seal_chunk(&key, &local.backup_id, &link, &segment.json)?;
        let expected = local.chain.seq + 1;
        let r = self
            .api
            .append_chunk(&local.backup_id, device_key, &b64(&data), expected);
        let appended = match r {
            Err(e) if e.status == 409 && e.code_is("E2EE_BACKUP_SEQ_CONFLICT") => {
                return Ok(Append::Conflict);
            }
            other => self.with_backup(engine, other)?,
        };
        if appended.seq < expected {
            return Err(BackupError::Corrupt);
        }
        if appended.seq > expected {
            local
                .own_forks
                .insert(appended.seq, b64(&chunk_hash(&data)));
            // The server accepted two writes against the same parent. Keep
            // the old position so catch_up follows both before repair. The
            // accepted position alone says nothing about the skipped history.
            local.replace_broken_chain();
            self.local = Some(local);
            self.save(engine)?;
            return Ok(Append::Forked);
        }
        let tip = ChainTip {
            epoch: link.epoch,
            index: link.index,
            hash: chunk_hash(&data),
        };
        local.chain = ChainState::at(tip, appended.seq, false);
        local.mark_uploaded(segment, own);
        // A new chain: what came before goes once the snapshot is in.
        if link.index == 0 && appended.seq > 1 {
            local.compact_through_seq =
                Some(local.compact_through_seq.unwrap_or(0).max(appended.seq - 1));
        }
        self.local = Some(local);
        self.save(engine)?;
        Ok(Append::Appended)
    }

    /// Restores history from the active backup with a recovery code. A
    /// malformed code fails before any request (`E2EE_BACKUP_CODE_FORMAT`);
    /// a wrong one fails with `E2EE_BACKUP_WRONG_CODE` and imports nothing.
    /// Afterwards this device backs up into the same generation.
    pub fn restore(
        &mut self,
        engine: &mut Engine,
        code: &str,
    ) -> Result<RestoreResult, BackupError> {
        let device_key = Self::device_key(engine)?;
        let secret = parse_recovery_code(code).ok_or(BackupError::CodeFormat)?;
        let active = self
            .load_state(engine)?
            .filter(|a| a.active)
            .ok_or(BackupError::None)?;
        let backup_key = open_envelope(
            &active.envelope,
            &secret,
            &active.backup_id,
            engine.profile_id(),
        )?;
        let chunk_key = derive_chunk_key(&backup_key, &active.backup_id);
        let (segments, chain) = self.download(&active.backup_id, &chunk_key)?;
        let history = merge_segments(&segments);
        let (conversations, messages) = engine
            .import_backup_history(&history)
            .map_err(|_| BackupError::Failed)?;
        let prints = Prints::of(&history);
        self.local = Some(LocalState {
            profile_id: engine.profile_id().to_string(),
            device_key,
            backup_id: active.backup_id.clone(),
            chunk_key: b64(chunk_key.as_ref()),
            activated: true,
            created_at: engine.now(),
            last_backup_at: Some(engine.now()),
            compact_through_seq: None,
            chain,
            group_prints: prints.groups,
            message_prints: prints.messages,
            known: Prints::default(),
            own_forks: BTreeMap::new(),
        });
        self.save(engine)?;
        self.snapshot.phase = BackupPhase::On;
        self.snapshot.last_backup_at = engine.now().into();
        self.snapshot.last_error = None;
        Ok(RestoreResult {
            conversations,
            messages,
        })
    }

    /// Downloads and verifies the whole chain before anything is imported.
    fn download(
        &self,
        backup_id: &str,
        key: &[u8; 32],
    ) -> Result<(Vec<Segment>, ChainState), BackupError> {
        let mut segments = Vec::new();
        let mut tip: Option<ChainTip> = None;
        let mut after = 0u64;
        loop {
            let page = self
                .api
                .list_chunks(backup_id, after, LIST_PAGE)
                .map_err(|e| BackupError::from_api(&e))?;
            for item in &page.items {
                if item.seq <= after {
                    return Err(BackupError::Corrupt);
                }
                let chunk = self
                    .api
                    .get_chunk(backup_id, item.seq)
                    .map_err(|e| BackupError::from_api(&e))?;
                if chunk.seq != item.seq {
                    return Err(BackupError::Corrupt);
                }
                let data = unb64(&chunk.data, "chunk").map_err(|_| BackupError::Corrupt)?;
                let (t, json) = link_chunk(key, backup_id, tip, &data, LinkMode::Restore)?
                    .ok_or(BackupError::Corrupt)?;
                tip = Some(t);
                after = item.seq;
                segments.push(decode_segment(&json)?);
            }
            if page.next_after_seq.is_none() {
                break;
            }
            if page.items.is_empty() {
                return Err(BackupError::Corrupt);
            }
        }
        let chain = match tip {
            Some(t) => ChainState::at(t, after, false),
            None => ChainState {
                seq: after,
                ..ChainState::default()
            },
        };
        Ok((segments, chain))
    }

    /// Deletes every backup on the server; every recovery code stops
    /// working.
    pub fn turn_off(&mut self, engine: &mut Engine) -> Result<(), BackupError> {
        self.api
            .delete_all()
            .map_err(|e| BackupError::from_api(&e))?;
        self.forget(engine)?;
        self.load_state(engine)?;
        self.snapshot.last_error = None;
        self.snapshot.uploading = false;
        Ok(())
    }
}
