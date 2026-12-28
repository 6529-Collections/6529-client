//! Backup cryptography (history backup v2), byte for byte the web's
//! `lib/e2ee/backup/crypto.ts`:
//!
//! ```text
//! K_b       random 32 bytes per backup generation (never stored raw)
//! wrapKey   HKDF-SHA256(ikm = recovery secret, salt = backup_id,
//!                       info = "6529 e2ee backup wrap v1") -> AES-256-GCM
//! chunkKey  HKDF-SHA256(ikm = K_b, salt = backup_id,
//!                       info = "6529 e2ee backup chunk v2") -> AES-256-GCM
//! envelope  base64 of UTF-8 JSON {v, kdf, aead, methods: [{type:
//!           "recovery_code", nonce, ct}]}, ct = AES-GCM(wrapKey, nonce, K_b,
//!           aad = "6529-e2ee-backup-envelope-v1|{backup_id}|{profile_id}")
//! chunk     nonce(12) || AES-GCM(chunkKey, nonce, header || json || zeros,
//!           aad = "6529-e2ee-backup-chunk-v2|{backup_id}|{index}|{prev}")
//!           padded to exactly one of CHUNK_BUCKETS bytes; the header is
//!           u8 version (2) || u32be epoch || u32be index || prev(32)
//!           || u8 flags (bit 0: base) || u32be base index || base hash(32)
//!           || u32be len(json)
//! ```
//!
//! Chunks form a hash chain (`chain.rs`): `prev` is SHA-256 of the previous
//! chunk's whole ciphertext, so the server cannot reorder, replay, duplicate
//! or drop chunks; it can only cut off the newest ones.

use super::BackupError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use client_mls::codec::{b64, unb64};
use hkdf::Hkdf;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const CHUNK_BUCKETS: [usize; 5] = [4096, 16_384, 65_536, 262_144, 1_048_576];
const NONCE: usize = 12;
const TAG: usize = 16;
const HASH: usize = 32;
const CHUNK_VERSION: u8 = 2;
const FLAG_BASE: u8 = 1;
const HEADER: usize = 1 + 4 + 4 + HASH + 1 + 4 + HASH + 4;
const OVERHEAD: usize = NONCE + TAG + HEADER;
/// The largest segment JSON that fits the largest bucket.
pub const MAX_SEGMENT_BYTES: usize = 1_048_576 - OVERHEAD;
pub const ZERO_HASH: [u8; 32] = [0u8; 32];

const WRAP_INFO: &str = "6529 e2ee backup wrap v1";
const CHUNK_INFO: &str = "6529 e2ee backup chunk v2";
const ENVELOPE_AAD: &str = "6529-e2ee-backup-envelope-v1";
const CHUNK_AAD: &str = "6529-e2ee-backup-chunk-v2";

/// A 32-byte AES-256-GCM key, wiped on drop.
pub type Key32 = Zeroizing<[u8; 32]>;

fn derive(ikm: &[u8], backup_id: &str, info: &str) -> Key32 {
    let hk = Hkdf::<Sha256>::new(Some(backup_id.to_ascii_lowercase().as_bytes()), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    // 32 bytes is far below HKDF-SHA256's limit.
    hk.expand(info.as_bytes(), okm.as_mut())
        .expect("32-byte HKDF output");
    okm
}

/// The chunk key of a generation.
pub fn derive_chunk_key(backup_key: &[u8; 32], backup_id: &str) -> Key32 {
    derive(backup_key, backup_id, CHUNK_INFO)
}

pub fn new_backup_key() -> Key32 {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(k.as_mut()).expect("OS randomness");
    k
}

fn random_nonce() -> [u8; NONCE] {
    let mut n = [0u8; NONCE];
    getrandom::fill(&mut n).expect("OS randomness");
    n
}

fn gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE],
    pt: &[u8],
    aad: &str,
) -> Result<Vec<u8>, BackupError> {
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| BackupError::Corrupt)?
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: pt,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| BackupError::Corrupt)
}

fn gcm_open(key: &[u8; 32], nonce: &[u8], ct: &[u8], aad: &str) -> Option<Zeroizing<Vec<u8>>> {
    let n: [u8; NONCE] = nonce.try_into().ok()?;
    Aes256Gcm::new_from_slice(key)
        .ok()?
        .decrypt(
            &Nonce::from(n),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .ok()
        .map(Zeroizing::new)
}

fn envelope_aad(backup_id: &str, profile_id: &str) -> String {
    format!(
        "{ENVELOPE_AAD}|{}|{profile_id}",
        backup_id.to_ascii_lowercase()
    )
}

/// Wraps K_b under the recovery secret; the envelope as base64.
pub fn seal_envelope(
    secret: &[u8; 32],
    backup_key: &[u8; 32],
    backup_id: &str,
    profile_id: &str,
) -> Result<String, BackupError> {
    let wrap = derive(secret, backup_id, WRAP_INFO);
    let nonce = random_nonce();
    let ct = gcm_seal(
        &wrap,
        &nonce,
        backup_key,
        &envelope_aad(backup_id, profile_id),
    )?;
    let envelope = json!({
        "v": 1, "kdf": "hkdf-sha256", "aead": "aes-256-gcm",
        "methods": [{ "type": "recovery_code", "nonce": b64(&nonce), "ct": b64(&ct) }],
    });
    Ok(b64(envelope.to_string().as_bytes()))
}

/// Unwraps K_b. A wrong but well-formed code fails authentication:
/// `WrongCode`; anything malformed is `Corrupt`.
pub fn open_envelope(
    envelope: &str,
    secret: &[u8; 32],
    backup_id: &str,
    profile_id: &str,
) -> Result<Key32, BackupError> {
    let raw = unb64(envelope, "envelope").map_err(|_| BackupError::Corrupt)?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| BackupError::Corrupt)?;
    let method = v
        .get("methods")
        .and_then(Value::as_array)
        .and_then(|m| {
            m.iter()
                .find(|x| x.get("type").and_then(Value::as_str) == Some("recovery_code"))
        })
        .ok_or(BackupError::Corrupt)?;
    let s = |k: &str| method.get(k).and_then(Value::as_str);
    if v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(BackupError::Corrupt);
    }
    let nonce = unb64(s("nonce").ok_or(BackupError::Corrupt)?, "nonce")
        .map_err(|_| BackupError::Corrupt)?;
    let ct = unb64(s("ct").ok_or(BackupError::Corrupt)?, "ct").map_err(|_| BackupError::Corrupt)?;
    let wrap = derive(secret, backup_id, WRAP_INFO);
    let key = gcm_open(&wrap, &nonce, &ct, &envelope_aad(backup_id, profile_id))
        .ok_or(BackupError::WrongCode)?;
    let out: [u8; 32] = key
        .as_slice()
        .try_into()
        .map_err(|_| BackupError::Corrupt)?;
    Ok(Zeroizing::new(out))
}

/// A chunk's place in its generation's hash chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkLink {
    /// Chain number: 0 first, higher after each compaction or fork repair.
    pub epoch: u32,
    /// 0 for a chain's first chunk, then +1 per chunk.
    pub index: u32,
    /// SHA-256 of the previous chunk's ciphertext; zero at index 0.
    pub prev: [u8; 32],
    /// Index 0 only: the tip (index, hash) of the chain it supersedes.
    pub base: Option<(u32, [u8; 32])>,
}

impl ChunkLink {
    fn valid(&self) -> bool {
        if self.index != 0 {
            return self.base.is_none();
        }
        self.prev == ZERO_HASH
    }
}

/// SHA-256 of a whole chunk (nonce and ciphertext): the next chunk's prev.
pub fn chunk_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn chunk_aad(backup_id: &str, index: u32, prev: &[u8; 32]) -> String {
    format!(
        "{CHUNK_AAD}|{}|{index}|{}",
        backup_id.to_ascii_lowercase(),
        b64(prev)
    )
}

fn write_header(link: &ChunkLink, json_len: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER);
    h.push(CHUNK_VERSION);
    h.extend_from_slice(&link.epoch.to_be_bytes());
    h.extend_from_slice(&link.index.to_be_bytes());
    h.extend_from_slice(&link.prev);
    h.push(if link.base.is_some() { FLAG_BASE } else { 0 });
    let (bi, bh) = link.base.unwrap_or((0, ZERO_HASH));
    h.extend_from_slice(&bi.to_be_bytes());
    h.extend_from_slice(&bh);
    h.extend_from_slice(&json_len.to_be_bytes());
    h
}

fn read_header(pt: &[u8]) -> Option<(ChunkLink, usize)> {
    if pt.len() < HEADER {
        return None;
    }
    let u32_at = |at: usize| u32::from_be_bytes(pt[at..at + 4].try_into().expect("4 bytes"));
    let hash_at = |at: usize| -> [u8; 32] { pt[at..at + HASH].try_into().expect("32 bytes") };
    let version = pt[0];
    let epoch = u32_at(1);
    let index = u32_at(5);
    let prev = hash_at(9);
    let flags = pt[41];
    let base_index = u32_at(42);
    let base_hash = hash_at(46);
    let len = u32_at(78) as usize;
    if version != CHUNK_VERSION || flags & !FLAG_BASE != 0 || len > pt.len() - HEADER {
        return None;
    }
    let link = ChunkLink {
        epoch,
        index,
        prev,
        base: (flags & FLAG_BASE != 0).then_some((base_index, base_hash)),
    };
    link.valid().then_some((link, len))
}

/// Encrypts one segment at `link`; the result is exactly one bucket long.
pub fn seal_chunk(
    key: &[u8; 32],
    backup_id: &str,
    link: &ChunkLink,
    json: &[u8],
) -> Result<Vec<u8>, BackupError> {
    if !link.valid() {
        return Err(BackupError::Corrupt);
    }
    let bucket = CHUNK_BUCKETS
        .iter()
        .copied()
        .find(|b| *b >= json.len() + OVERHEAD)
        .ok_or(BackupError::SegmentTooLarge)?;
    let mut pt = Zeroizing::new(write_header(link, json.len() as u32));
    pt.extend_from_slice(json);
    pt.resize(bucket - NONCE - TAG, 0);
    let nonce = random_nonce();
    let ct = gcm_seal(
        key,
        &nonce,
        &pt,
        &chunk_aad(backup_id, link.index, &link.prev),
    )?;
    let mut out = Vec::with_capacity(bucket);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts one chunk that must sit at chain position (`index`, `prev`);
/// anything else is `Corrupt`. Returns the full link and the segment JSON.
pub fn open_chunk(
    key: &[u8; 32],
    backup_id: &str,
    index: u32,
    prev: &[u8; 32],
    data: &[u8],
) -> Result<(ChunkLink, Zeroizing<Vec<u8>>), BackupError> {
    if data.len() < OVERHEAD {
        return Err(BackupError::Corrupt);
    }
    let pt = gcm_open(
        key,
        &data[..NONCE],
        &data[NONCE..],
        &chunk_aad(backup_id, index, prev),
    )
    .ok_or(BackupError::Corrupt)?;
    let (link, len) = read_header(&pt).ok_or(BackupError::Corrupt)?;
    if link.index != index || link.prev != *prev {
        return Err(BackupError::Corrupt);
    }
    Ok((link, Zeroizing::new(pt[HEADER..HEADER + len].to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_open_only_with_their_code_backup_and_profile() {
        let secret = new_backup_key();
        let other = new_backup_key();
        let k = new_backup_key();
        let env = seal_envelope(&secret, &k, "0xAB", "p1").unwrap();
        assert_eq!(*open_envelope(&env, &secret, "0xab", "p1").unwrap(), *k);
        assert_eq!(
            open_envelope(&env, &other, "0xab", "p1").unwrap_err(),
            BackupError::WrongCode
        );
        assert_eq!(
            open_envelope(&env, &secret, "0xac", "p1").unwrap_err(),
            BackupError::WrongCode
        );
        assert_eq!(
            open_envelope(&env, &secret, "0xab", "p2").unwrap_err(),
            BackupError::WrongCode
        );
        assert_eq!(
            open_envelope("not base64!", &secret, "0xab", "p1").unwrap_err(),
            BackupError::Corrupt
        );
    }

    #[test]
    fn chunks_fill_one_bucket_and_bind_their_position() {
        let key = new_backup_key();
        let link = ChunkLink {
            epoch: 0,
            index: 0,
            prev: ZERO_HASH,
            base: None,
        };
        let data = seal_chunk(&key, "0x01", &link, b"{\"v\":2}").unwrap();
        assert_eq!(data.len(), 4096);
        let (l, json) = open_chunk(&key, "0x01", 0, &ZERO_HASH, &data).unwrap();
        assert_eq!((l, json.as_slice()), (link, &b"{\"v\":2}"[..]));
        // Another position, another backup, a flipped bit: all refused.
        assert!(open_chunk(&key, "0x01", 1, &ZERO_HASH, &data).is_err());
        assert!(open_chunk(&key, "0x02", 0, &ZERO_HASH, &data).is_err());
        let mut bad = data.clone();
        bad[100] ^= 1;
        assert!(open_chunk(&key, "0x01", 0, &ZERO_HASH, &bad).is_err());
        let next = ChunkLink {
            epoch: 0,
            index: 1,
            prev: chunk_hash(&data),
            base: None,
        };
        let d2 = seal_chunk(&key, "0x01", &next, &vec![b'x'; 5000]).unwrap();
        assert_eq!(d2.len(), 16_384);
        assert!(open_chunk(&key, "0x01", 1, &chunk_hash(&data), &d2).is_ok());
        assert!(seal_chunk(&key, "0x01", &next, &vec![b'x'; MAX_SEGMENT_BYTES + 1]).is_err());
        // Only a chain start may name a base, and it carries a zero prev.
        let bad_link = ChunkLink {
            base: Some((3, [1; 32])),
            ..next
        };
        assert!(seal_chunk(&key, "0x01", &bad_link, b"{}").is_err());
    }
}
