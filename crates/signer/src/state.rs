//! The signer's persistent, non-secret state: the last event sequence and
//! claimed time (P33 section 3.3: persist `seq` before signing, never reuse
//! it), the grants this signer created, and the newest verified sanctions
//! release. One JSON file, replaced atomically, and locked for as long as
//! one signer has it open.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

/// A device grant this signer's wallet signed for its own device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    /// The grant id, `0x` hex.
    pub id: String,
    pub scopes: Vec<String>,
    pub expires_at_seconds: i64,
    /// The wallet that signed the grant and the device key it authorizes,
    /// `0x` hex, lower case. A record without them (state version 1) is
    /// kept, but nothing is signed under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
}

impl GrantRecord {
    /// Whether this grant was made by `wallet` for `device_key`.
    pub fn binds(&self, wallet: &client_codec::Address, device_key: &client_codec::B32) -> bool {
        self.wallet.as_deref() == Some(client_codec::hex::encode_0x(wallet).as_str())
            && self.device_key.as_deref() == Some(client_codec::hex::encode_0x(device_key).as_str())
    }
}

/// The state file's format version. Version 1 had no wallet and device key
/// on grants; it is read and written back as version 2.
pub const STATE_VERSION: u32 = 2;

/// The newest verified sanctions release, kept so the signer never falls
/// back to "no list" (ruling R3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanctionsRecord {
    pub sequence: u64,
    pub release: String,
    pub payload: String,
}

/// The state file (format [`STATE_VERSION`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub v: u32,
    pub last_seq: u64,
    pub last_claimed_time: u64,
    pub grants: Vec<GrantRecord>,
    pub sanctions: Option<SanctionsRecord>,
}

/// Where the state lives; `None` keeps it in memory (tests).
#[derive(Debug)]
pub struct StateFile {
    path: Option<PathBuf>,
    pub state: State,
    /// An exclusive lock on `signer-state.lock`, held while this is open:
    /// two signers on one state would reuse sequence numbers.
    _lock: Option<std::fs::File>,
}

impl StateFile {
    pub fn in_memory() -> StateFile {
        StateFile {
            path: None,
            state: State {
                v: STATE_VERSION,
                ..State::default()
            },
            _lock: None,
        }
    }

    /// Opens `dir/signer-state.json`, or starts empty if it does not exist.
    pub fn open(dir: &Path) -> std::io::Result<StateFile> {
        std::fs::create_dir_all(dir)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("signer-state.lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "another signer has this state open",
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
        let path = dir.join("signer-state.json");
        let state = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State {
                v: STATE_VERSION,
                ..State::default()
            },
            Err(e) => return Err(e),
        };
        let mut state: State = state;
        if state.v != 1 && state.v != STATE_VERSION {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown signer state version",
            ));
        }
        // Version 1 grants stay unbound, so they are never signed under.
        state.v = STATE_VERSION;
        Ok(StateFile {
            path: Some(path),
            state,
            _lock: Some(lock),
        })
    }

    /// Writes the state durably: a synced temporary file renamed over the old one.
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&serde_json::to_vec(&self.state).map_err(std::io::Error::other)?)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }

    /// Reserves the next sequence number and persists it before returning,
    /// so a crash after signing can never lead to its reuse. Sequences are
    /// at least the clock in milliseconds and strictly increasing.
    pub fn reserve_seq(&mut self, now_ms: u64, claimed_time: u64) -> std::io::Result<u64> {
        let seq = (self.state.last_seq + 1).max(now_ms);
        self.state.last_seq = seq;
        self.state.last_claimed_time = self.state.last_claimed_time.max(claimed_time);
        self.save()?;
        Ok(seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences_increase_and_survive_reopen() {
        let _turn = crate::one_at_a_time();
        let dir = std::env::temp_dir().join(format!("client-signer-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = StateFile::open(&dir).unwrap();
        let a = s.reserve_seq(1_000, 1_000).unwrap();
        let b = s.reserve_seq(500, 500).unwrap();
        assert!(b > a, "clock going back never repeats a sequence");
        drop(s);
        let mut reopened = StateFile::open(&dir).unwrap();
        assert!(reopened.reserve_seq(0, 0).unwrap() > b);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_signer_at_a_time_per_state() {
        let _turn = crate::one_at_a_time();
        let dir = std::env::temp_dir().join(format!("client-signer-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = StateFile::open(&dir).unwrap();
        let second = StateFile::open(&dir).unwrap_err();
        assert_eq!(second.kind(), std::io::ErrorKind::WouldBlock);
        drop(first);
        assert!(StateFile::open(&dir).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_version_1_state_opens_with_its_grants_unbound() {
        let _turn = crate::one_at_a_time();
        let dir = std::env::temp_dir().join(format!("client-signer-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("signer-state.json"),
            r#"{"v":1,"last_seq":7,"last_claimed_time":5,"grants":[{"id":"0x01","scopes":["post"],"expires_at_seconds":9}],"sanctions":null}"#,
        )
        .unwrap();
        let s = StateFile::open(&dir).unwrap();
        assert_eq!((s.state.v, s.state.last_seq), (STATE_VERSION, 7));
        assert_eq!(s.state.grants[0].wallet, None);
        assert!(!s.state.grants[0].binds(&[0u8; 20], &[0u8; 32]));
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
