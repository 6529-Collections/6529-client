//! Content addressing for the 6529 client (R17, milestone C1).
//!
//! **Every byte is verified before anything decodes it.** Bytes from any
//! source (a gateway, a CDN, a cache, a peer) are untrusted until one of the
//! checks in [`verify`] has passed, and only those checks construct the
//! [`VerifiedBytes`] that the decoder will accept.
//!
//! - [`cid`]: CIDs (v0 and v1, sha2-256 only).
//! - [`build`]: the CID builder, byte-identical with Kubo's `ipfs add`; the
//!   R17 shape is CIDv1, raw leaves, 1 MiB chunks.
//! - [`car`]: the CARv1 reader; each block is hashed as it arrives.
//! - [`dagpb`]: the strict dag-pb and UnixFS decoder (verified blocks only).
//! - [`verify`]: raw blocks, whole files (rebuilt), DAG walks and sha256.
//! - [`blob`], [`refs`]: the web's encrypted media format
//!   (`6529-e2ee-blob-v1`) and its attachment reference, with R17's
//!   ciphertext and plaintext hashes.
//! - [`arweave`]: Arweave L1 (format 2): id, RSA-PSS over the deep hash,
//!   and `data_root`.
//! - [`fetch`]: hash-verified fetch from path gateways, trustless (CAR)
//!   gateways and Arweave gateways, every source untrusted.
//! - [`pin`], [`publish`]: publishing content-addressed: the CID computed
//!   here, each pinner's answer checked against it (Kubo RPC, the IPFS
//!   Pinning Service API).
//! - [`cache`]: the per-profile cache of verified objects: classes, LRU,
//!   purges.
//!
//! Integrity is not safety: a correctly hashed file can still attack a
//! decoder, so decoding belongs in the sandboxed decoder process (R17 §3,
//! S7), which takes only [`VerifiedBytes`].

pub mod arweave;
pub mod arweave_publish;
mod base;
pub mod blob;
pub mod build;
pub mod cache;
pub mod car;
pub mod cid;
pub mod dagpb;
pub mod fetch;
pub mod http;
pub mod pin;
pub mod publish;
pub mod refs;
pub mod verify;

pub use build::{DagParams, build, build_reader, build_with_blocks};
pub use cache::{CacheCaps, CacheClass, ContentCache, PurgeReason, PutMeta};
pub use car::{BlockSet, Car, read_car, write_car};
pub use cid::Cid;
pub use refs::{EncryptedMediaRef, MediaRef};
pub use verify::{
    BlockGet, ContentId, Limits, VerifiedBlock, VerifiedBy, VerifiedBytes, resolve_path,
    verify_raw, verify_sha256, verify_whole, walk_file,
};

/// Why content was not accepted. Nothing that fails here is cached or shown.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentError {
    /// Not a well-formed CID.
    BadCid(&'static str),
    /// A well-formed CID this verifier refuses (a hash other than sha2-256).
    UnsupportedCid(&'static str),
    /// The bytes do not hash to the reference.
    HashMismatch {
        expected: String,
        got: String,
    },
    /// A DAG node's sizes disagree with its children.
    SizeMismatch {
        expected: u64,
        got: u64,
    },
    /// Whole bytes did not rebuild to the CID with any known parameters.
    NotReproduced(String),
    /// A verified block that does not decode, or bad CAR framing.
    Malformed(&'static str),
    /// A block the walk needs is not in the set.
    MissingBlock(String),
    TooLarge(u64),
    /// A walk bound was hit (DAG bombs).
    Limit(&'static str),
    Unsupported(&'static str),
    Io(String),
    /// Purged for a label or a denylist hit: never fetched or served again.
    Blocked(String),
    /// An encrypted object failed to open (the web's error code).
    Blob(&'static str),
    /// A signature did not verify, or was not by the expected signer.
    BadSignature(&'static str),
    /// A signed Arweave transaction was sent, and it is not known whether the
    /// node took it. Publishing again could make a second permanent copy.
    PostUnsettled {
        id: String,
        reason: String,
    },
}

impl std::fmt::Display for ContentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContentError::BadCid(why) => write!(f, "bad CID: {why}"),
            ContentError::UnsupportedCid(why) => write!(f, "unsupported CID: {why}"),
            ContentError::HashMismatch { expected, got } => {
                write!(f, "hash mismatch: expected {expected}, got {got}")
            }
            ContentError::SizeMismatch { expected, got } => {
                write!(f, "size mismatch: expected {expected}, got {got}")
            }
            ContentError::NotReproduced(cid) => {
                write!(f, "bytes do not rebuild to {cid} with known parameters")
            }
            ContentError::Malformed(what) => write!(f, "malformed: {what}"),
            ContentError::MissingBlock(cid) => write!(f, "missing block {cid}"),
            ContentError::TooLarge(n) => write!(f, "too large: {n} bytes"),
            ContentError::Limit(what) => write!(f, "limit reached: {what}"),
            ContentError::Unsupported(what) => write!(f, "unsupported: {what}"),
            ContentError::Io(e) => write!(f, "io: {e}"),
            ContentError::Blocked(id) => write!(f, "blocked: {id}"),
            ContentError::Blob(code) => write!(f, "encrypted media: {code}"),
            ContentError::BadSignature(what) => write!(f, "bad signature: {what}"),
            ContentError::PostUnsettled { id, reason } => write!(
                f,
                "arweave transaction {id} may have been posted, check it before publishing again: {reason}"
            ),
        }
    }
}

impl std::error::Error for ContentError {}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}
