//! The hash chain over a generation's chunks (history backup v2, the web's
//! `lib/e2ee/backup/chain.ts`). Restore walks the chunks in server seq order
//! and requires each to continue the chain (index + 1, prev = hash of the
//! previous chunk, same epoch) or start a new one (index 0, zero prev, a
//! higher epoch and a base equal to the tip it supersedes). Anything else
//! fails the whole restore before anything is imported.

use super::BackupError;
use super::crypto::{ChunkLink, ZERO_HASH, chunk_hash, open_chunk};
use client_mls::codec::{b64, unb64};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The last chunk a chain walk accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTip {
    pub epoch: u32,
    pub index: u32,
    pub hash: [u8; 32],
}

/// A writer's persisted chain position (the web's `BackupChainState`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainState {
    pub epoch: u32,
    /// The current chain's last index; -1 before the first chunk.
    pub index: i64,
    /// Base64 SHA-256 of that chunk; "" before the first.
    pub hash: String,
    /// The highest server seq this device uploaded or examined.
    pub seq: u64,
    /// The next chunk starts a new chain (compaction or fork repair).
    pub restart: bool,
}

impl Default for ChainState {
    fn default() -> Self {
        ChainState {
            epoch: 0,
            index: -1,
            hash: String::new(),
            seq: 0,
            restart: false,
        }
    }
}

impl ChainState {
    pub fn tip(&self) -> Option<ChainTip> {
        let index = u32::try_from(self.index).ok()?;
        let raw = unb64(&self.hash, "hash").ok()?;
        Some(ChainTip {
            epoch: self.epoch,
            index,
            hash: raw.try_into().ok()?,
        })
    }

    pub fn at(tip: ChainTip, seq: u64, restart: bool) -> ChainState {
        ChainState {
            epoch: tip.epoch,
            index: i64::from(tip.index),
            hash: b64(&tip.hash),
            seq,
            restart,
        }
    }

    /// Where the next chunk a writer seals goes.
    pub fn next_link(&self) -> ChunkLink {
        match self.tip() {
            None => ChunkLink {
                epoch: self.epoch,
                index: 0,
                prev: ZERO_HASH,
                base: None,
            },
            Some(tip) if self.restart => ChunkLink {
                epoch: tip.epoch + 1,
                index: 0,
                prev: ZERO_HASH,
                base: Some((tip.index, tip.hash)),
            },
            Some(tip) => ChunkLink {
                epoch: tip.epoch,
                index: tip.index + 1,
                prev: tip.hash,
                base: None,
            },
        }
    }
}

/// How a chain start after the first chunk is checked: on restore its base
/// must be the current tip; a writer adopting other devices' chunks follows
/// any higher epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkMode {
    Restore,
    Adopt,
}

/// A chunk that linked: the new tip and its segment JSON.
pub type Linked = (ChainTip, Zeroizing<Vec<u8>>);

/// Accepts `data` as the chunk after `tip` (`None`: the first chunk) and
/// returns the new tip and the segment JSON, or `None` when it does not link.
pub fn link_chunk(
    key: &[u8; 32],
    backup_id: &str,
    tip: Option<ChainTip>,
    data: &[u8],
    mode: LinkMode,
) -> Result<Option<Linked>, BackupError> {
    let mut opened = None;
    if let Some(t) = tip
        && let Ok((link, json)) = open_chunk(key, backup_id, t.index + 1, &t.hash, data)
    {
        if link.epoch != t.epoch {
            return Ok(None);
        }
        opened = Some((link, json));
    }
    if opened.is_none() {
        let Ok((link, json)) = open_chunk(key, backup_id, 0, &ZERO_HASH, data) else {
            return Ok(None);
        };
        if let Some(t) = tip {
            let starts_after = link.epoch > t.epoch
                && (mode == LinkMode::Adopt || link.base == Some((t.index, t.hash)));
            if !starts_after {
                return Ok(None);
            }
        }
        opened = Some((link, json));
    }
    let (link, json) = opened.expect("set above");
    Ok(Some((
        ChainTip {
            epoch: link.epoch,
            index: link.index,
            hash: chunk_hash(data),
        },
        json,
    )))
}

#[cfg(test)]
mod tests {
    //! The chain rules of the web's `backup/chain.test.ts`.
    use super::*;
    use crate::backup::crypto::seal_chunk;

    /// A random chunk key, one per test run.
    fn k() -> &'static [u8; 32] {
        static K: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        K.get_or_init(|| *crate::backup::crypto::new_backup_key())
    }
    const ID: &str = "0x00112233445566778899aabbccddeeff";

    fn chain(n: usize) -> Vec<Vec<u8>> {
        let mut state = ChainState::default();
        let mut out = Vec::new();
        for i in 0..n {
            let link = state.next_link();
            let data = seal_chunk(k(), ID, &link, format!("{{\"i\":{i}}}").as_bytes()).unwrap();
            state = ChainState::at(
                ChainTip {
                    epoch: link.epoch,
                    index: link.index,
                    hash: chunk_hash(&data),
                },
                i as u64 + 1,
                false,
            );
            out.push(data);
        }
        out
    }

    fn walk(chunks: &[Vec<u8>], mode: LinkMode) -> Option<usize> {
        let mut tip = None;
        for c in chunks {
            let (t, _) = link_chunk(k(), ID, tip, c, mode).unwrap()?;
            tip = Some(t);
        }
        Some(chunks.len())
    }

    #[test]
    fn a_chain_restores_in_order_and_refuses_tampering() {
        let c = chain(4);
        assert_eq!(walk(&c, LinkMode::Restore), Some(4));
        // Reordered, replayed, a gap: each breaks the chain.
        assert_eq!(
            walk(
                &[c[0].clone(), c[2].clone(), c[1].clone()],
                LinkMode::Restore
            ),
            None
        );
        assert_eq!(
            walk(
                &[c[0].clone(), c[1].clone(), c[1].clone()],
                LinkMode::Restore
            ),
            None
        );
        assert_eq!(walk(&[c[0].clone(), c[2].clone()], LinkMode::Restore), None);
        // Cutting off the newest chunks is the one thing it cannot see.
        assert_eq!(walk(&c[..2], LinkMode::Restore), Some(2));
    }

    #[test]
    fn a_new_chain_must_name_the_tip_it_supersedes() {
        let c = chain(2);
        let tip = ChainTip {
            epoch: 0,
            index: 1,
            hash: chunk_hash(&c[1]),
        };
        let restart = ChainState {
            restart: true,
            ..ChainState::at(tip, 2, true)
        };
        let start = seal_chunk(k(), ID, &restart.next_link(), b"{}").unwrap();
        assert_eq!(
            walk(
                &[c[0].clone(), c[1].clone(), start.clone()],
                LinkMode::Restore
            ),
            Some(3)
        );
        // A start that names another tip only links when adopting.
        let wrong = ChainState::at(
            ChainTip {
                hash: [1; 32],
                ..tip
            },
            2,
            true,
        );
        let fork = seal_chunk(k(), ID, &wrong.next_link(), b"{}").unwrap();
        assert_eq!(
            walk(
                &[c[0].clone(), c[1].clone(), fork.clone()],
                LinkMode::Restore
            ),
            None
        );
        assert_eq!(
            walk(&[c[0].clone(), c[1].clone(), fork], LinkMode::Adopt),
            Some(3)
        );
    }
}
