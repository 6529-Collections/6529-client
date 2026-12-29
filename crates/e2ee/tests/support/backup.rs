//! An in-memory backup service, a port of the web's
//! `__tests__/lib/e2ee/support/fakeBackupServer.ts`: generations per
//! profile, bucket sizes, the `expected_seq` append precondition, quota,
//! compaction, and hooks to tamper with what it serves.

use super::{Clock, err};
use client_e2ee::api::{ApiError, ApiResult};
use client_e2ee::backup::api::*;
use client_mls::codec::unb64;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const BUCKETS: [usize; 5] = [4096, 16_384, 65_536, 262_144, 1_048_576];

struct Generation {
    backup: ApiBackup,
    profile: String,
    chunks: BTreeMap<u64, (String, ApiBackupChunk)>,
}

#[derive(Default)]
pub struct BackupState {
    generations: BTreeMap<String, Generation>,
    pub quota_bytes: u64,
    pub appends: u32,
    /// Accept one append even if another device got there first.
    pub ignore_expected_once: bool,
    /// Hide a competing append for one list request after a conflict.
    pub delay_after_conflict: bool,
    delay_list: bool,
    /// Return a stale listing from just before another device compacted.
    pub stale_seq: Option<u64>,
    /// Omit the last entry from one listing that starts at the beginning.
    pub lag_once: bool,
    /// Serve chunks in this seq order instead (a server reordering them).
    pub swap: Option<(u64, u64)>,
    /// The next compaction fails as if the network were down.
    pub fail_compact_once: bool,
    /// Appends that still work before one fails as if the network were down.
    pub fail_append_after: Option<u32>,
    /// Chunk downloads left before the server refuses them (a rate limit).
    pub download_budget: Option<u32>,
    /// A chunk taken off the server, stored just before the next append.
    held: Option<(String, u64, (String, ApiBackupChunk))>,
}

#[derive(Clone)]
pub struct BackupServer {
    pub state: Arc<Mutex<BackupState>>,
    pub clock: Clock,
}

impl BackupServer {
    pub fn new(clock: Clock) -> BackupServer {
        BackupServer {
            state: Arc::new(Mutex::new(BackupState {
                quota_bytes: 256 * 1024 * 1024,
                ..BackupState::default()
            })),
            clock,
        }
    }

    pub fn client(&self, profile: &str) -> FakeBackupApi {
        FakeBackupApi {
            server: self.clone(),
            profile: profile.into(),
        }
    }

    pub fn chunk_count(&self, profile: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .generations
            .values()
            .filter(|g| g.profile == profile && g.backup.active)
            .map(|g| g.chunks.len())
            .sum()
    }

    /// Reports `n` chunks, to reach the compaction limit without them.
    pub fn report_chunk_count(&self, profile: &str, n: u64) {
        let mut s = self.state.lock().unwrap();
        for g in s.generations.values_mut() {
            if g.profile == profile && g.backup.active {
                g.backup.chunk_count = n;
            }
        }
    }

    /// Lose a tail chunk after assigning its sequence to another writer.
    pub fn consume_position(&self, profile: &str) {
        let mut s = self.state.lock().unwrap();
        for g in s.generations.values_mut() {
            if g.profile == profile && g.backup.active {
                g.backup.next_seq += 1;
            }
        }
    }

    /// Lose the last chunk and report its old position as available again.
    pub fn roll_back_tail(&self, profile: &str) {
        self.hold_newest(profile);
        self.state.lock().unwrap().held = None;
    }

    /// Makes the newest chunk arrive only while another device appends.
    pub fn hold_newest(&self, profile: &str) {
        let mut s = self.state.lock().unwrap();
        let mut held = None;
        for (id, g) in s.generations.iter_mut() {
            if g.profile == profile && g.backup.active {
                let (seq, chunk) = g.chunks.pop_last().expect("a chunk");
                g.backup.next_seq = seq;
                held = Some((id.clone(), seq, chunk));
            }
        }
        s.held = held;
    }

    /// Every stored chunk's bytes, to check nothing is plaintext.
    pub fn all_chunks(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .generations
            .values()
            .flat_map(|g| g.chunks.values().map(|(d, _)| unb64(d, "chunk").unwrap()))
            .collect()
    }
}

pub struct FakeBackupApi {
    server: BackupServer,
    profile: String,
}

fn not_found() -> ApiError {
    err(404, "E2EE_NOT_FOUND")
}

impl FakeBackupApi {
    fn now(&self) -> i64 {
        self.server.clock.now()
    }
}

fn usage(s: &BackupState, profile: &str) -> u64 {
    s.generations
        .values()
        .filter(|g| g.profile == profile)
        .map(|g| g.backup.size)
        .sum()
}

impl E2eeBackupApi for FakeBackupApi {
    fn get_status(&self) -> ApiResult<ApiBackupStatus> {
        let s = self.server.state.lock().unwrap();
        Ok(ApiBackupStatus {
            backup: s
                .generations
                .values()
                .find(|g| g.profile == self.profile && g.backup.active)
                .map(|g| g.backup.clone()),
            used_bytes: usage(&s, &self.profile),
            quota_bytes: s.quota_bytes,
        })
    }

    fn get_backup(&self, id: &str) -> ApiResult<ApiBackup> {
        let s = self.server.state.lock().unwrap();
        match s.generations.get(id) {
            Some(g) if g.profile == self.profile => Ok(g.backup.clone()),
            _ => Err(not_found()),
        }
    }

    fn create_backup(&self, id: &str, envelope: &str, _device_key: &str) -> ApiResult<ApiBackup> {
        let now = self.now();
        let mut s = self.server.state.lock().unwrap();
        let profile = self.profile.clone();
        s.generations
            .retain(|_, g| g.profile != profile || g.backup.active);
        let backup = ApiBackup {
            backup_id: id.into(),
            envelope: envelope.into(),
            active: false,
            chunk_count: 0,
            size: 0,
            next_seq: 1,
            created_at: now,
            updated_at: now,
            activated_at: None,
        };
        s.generations.insert(
            id.into(),
            Generation {
                backup: backup.clone(),
                profile,
                chunks: BTreeMap::new(),
            },
        );
        Ok(backup)
    }

    fn activate(&self, id: &str, _device_key: &str) -> ApiResult<ApiBackup> {
        let now = self.now();
        let mut s = self.server.state.lock().unwrap();
        if s.generations
            .get(id)
            .is_none_or(|g| g.profile != self.profile)
        {
            return Err(not_found());
        }
        let profile = self.profile.clone();
        s.generations.retain(|k, g| g.profile != profile || k == id);
        let g = s.generations.get_mut(id).unwrap();
        g.backup.active = true;
        g.backup.activated_at = Some(g.backup.activated_at.unwrap_or(now));
        Ok(g.backup.clone())
    }

    fn append_chunk(
        &self,
        id: &str,
        _device_key: &str,
        data: &str,
        expected_seq: u64,
    ) -> ApiResult<ApiBackupChunk> {
        let now = self.now();
        let mut s = self.server.state.lock().unwrap();
        match s.fail_append_after {
            Some(0) => {
                s.fail_append_after = None;
                return Err(ApiError::new(0, None, "offline"));
            }
            Some(n) => s.fail_append_after = Some(n - 1),
            None => {}
        }
        if let Some((held_id, seq, chunk)) = s.held.take() {
            let g = s.generations.get_mut(&held_id).expect("its generation");
            g.chunks.insert(seq, chunk);
            g.backup.next_seq = seq + 1;
        }
        let size = unb64(data, "data")
            .map_err(|_| err(400, "E2EE_BAD_REQUEST"))?
            .len();
        if !BUCKETS.contains(&size) {
            return Err(err(400, "E2EE_BAD_REQUEST"));
        }
        let used = usage(&s, &self.profile);
        let quota = s.quota_bytes;
        let ignore_expected = std::mem::take(&mut s.ignore_expected_once);
        let g = match s.generations.get_mut(id) {
            Some(g) if g.profile == self.profile => g,
            _ => return Err(not_found()),
        };
        if expected_seq != g.backup.next_seq && !ignore_expected {
            s.delay_list = std::mem::take(&mut s.delay_after_conflict);
            return Err(err(409, "E2EE_BACKUP_SEQ_CONFLICT"));
        }
        if used + size as u64 > quota {
            return Err(err(413, "E2EE_BACKUP_QUOTA"));
        }
        let meta = ApiBackupChunk {
            seq: g.backup.next_seq,
            size: size as u64,
            created_at: now,
        };
        g.chunks.insert(meta.seq, (data.into(), meta.clone()));
        g.backup.next_seq += 1;
        g.backup.chunk_count += 1;
        g.backup.size += size as u64;
        g.backup.updated_at = now;
        s.appends += 1;
        Ok(meta)
    }

    fn list_chunks(&self, id: &str, after: u64, limit: u32) -> ApiResult<ApiBackupChunkPage> {
        let mut s = self.server.state.lock().unwrap();
        if let Some(seq) = s.stale_seq.take() {
            return Ok(ApiBackupChunkPage {
                items: vec![ApiBackupChunk {
                    seq,
                    size: 4096,
                    created_at: 0,
                }],
                next_after_seq: None,
            });
        }
        if std::mem::take(&mut s.delay_list) {
            return Ok(ApiBackupChunkPage {
                items: vec![],
                next_after_seq: None,
            });
        }
        let g = match s.generations.get(id) {
            Some(g) if g.profile == self.profile => g,
            _ => return Err(not_found()),
        };
        let mut all: Vec<ApiBackupChunk> = g
            .chunks
            .values()
            .map(|(_, m)| m.clone())
            .filter(|m| m.seq > after)
            .collect();
        if after == 0 && std::mem::take(&mut s.lag_once) {
            all.pop();
        }
        let items: Vec<ApiBackupChunk> = all.iter().take(limit as usize).cloned().collect();
        Ok(ApiBackupChunkPage {
            next_after_seq: if all.len() > limit as usize {
                items.last().map(|m| m.seq)
            } else {
                None
            },
            items,
        })
    }

    fn get_chunk(&self, id: &str, seq: u64) -> ApiResult<ApiBackupChunkData> {
        let mut s = self.server.state.lock().unwrap();
        match s.download_budget {
            Some(0) => return Err(err(429, "E2EE_RATE_LIMITED")),
            Some(n) => s.download_budget = Some(n - 1),
            None => {}
        }
        let g = match s.generations.get(id) {
            Some(g) if g.profile == self.profile => g,
            _ => return Err(not_found()),
        };
        // A misbehaving server: serve another chunk's bytes at this seq.
        let served = match s.swap {
            Some((a, b)) if seq == a => b,
            Some((a, b)) if seq == b => a,
            _ => seq,
        };
        let (data, _) = g.chunks.get(&served).ok_or_else(not_found)?;
        Ok(ApiBackupChunkData {
            seq,
            data: data.clone(),
        })
    }

    fn compact(&self, id: &str, _device_key: &str, through: u64) -> ApiResult<ApiBackup> {
        let mut s = self.server.state.lock().unwrap();
        if std::mem::take(&mut s.fail_compact_once) {
            return Err(ApiError::new(0, None, "offline"));
        }
        let g = match s.generations.get_mut(id) {
            Some(g) if g.profile == self.profile => g,
            _ => return Err(not_found()),
        };
        g.chunks.retain(|seq, _| *seq > through);
        g.backup.chunk_count = g.chunks.len() as u64;
        g.backup.size = g.chunks.values().map(|(_, m)| m.size).sum();
        Ok(g.backup.clone())
    }

    fn delete_all(&self) -> ApiResult<()> {
        let mut s = self.server.state.lock().unwrap();
        let profile = self.profile.clone();
        s.generations.retain(|_, g| g.profile != profile);
        Ok(())
    }
}
