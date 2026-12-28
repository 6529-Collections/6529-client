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
    /// Serve chunks in this seq order instead (a server reordering them).
    pub swap: Option<(u64, u64)>,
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
        let size = unb64(data, "data")
            .map_err(|_| err(400, "E2EE_BAD_REQUEST"))?
            .len();
        if !BUCKETS.contains(&size) {
            return Err(err(400, "E2EE_BAD_REQUEST"));
        }
        let used = usage(&s, &self.profile);
        let quota = s.quota_bytes;
        let g = match s.generations.get_mut(id) {
            Some(g) if g.profile == self.profile => g,
            _ => return Err(not_found()),
        };
        if expected_seq != g.backup.next_seq {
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
        let s = self.server.state.lock().unwrap();
        let g = match s.generations.get(id) {
            Some(g) if g.profile == self.profile => g,
            _ => return Err(not_found()),
        };
        let all: Vec<ApiBackupChunk> = g
            .chunks
            .values()
            .map(|(_, m)| m.clone())
            .filter(|m| m.seq > after)
            .collect();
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
        let s = self.server.state.lock().unwrap();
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
