//! Verification: the only way to make a [`VerifiedBlock`] or a
//! [`VerifiedBytes`].
//!
//! Every constructor here hashes first. A [`VerifiedBlock`] is a block whose
//! sha2-256 matched its CID; the dag-pb decoder takes nothing else. A
//! [`VerifiedBytes`] is a whole object proven against its reference (a raw
//! CID, a DAG walked from its root, a DAG rebuilt from the bytes, or a
//! sha256 from a signed record); the decoder process (R17 §3, S7) will take
//! nothing else. Neither type has a public constructor that skips the check:
//!
//! ```compile_fail,E0624
//! // Outside this crate a VerifiedBytes cannot be made from unchecked bytes.
//! let v = client_content::VerifiedBytes::new(
//!     client_content::ContentId::Sha256([0; 32]),
//!     b"unchecked".to_vec(),
//!     client_content::VerifiedBy::Sha256,
//! );
//! ```
//!
//! ```compile_fail,E0451
//! // Nor by naming its fields.
//! let v = client_content::VerifiedBytes {
//!     id: client_content::ContentId::Sha256([0; 32]),
//!     bytes: Vec::new(),
//!     by: client_content::VerifiedBy::Sha256,
//! };
//! ```
//!
//! ```compile_fail,E0451
//! let b = client_content::VerifiedBlock { cid: todo!(), data: Vec::new() };
//! ```

use crate::ContentError;
use crate::build::{DagParams, build};
use crate::cid::{Cid, DAG_PB, RAW, sha256};
use crate::dagpb::{UnixFsType, decode_node, decode_unixfs};

/// A block whose bytes hash to its CID.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedBlock {
    cid: Cid,
    data: Vec<u8>,
}

impl VerifiedBlock {
    /// Hashes `data` and keeps it only if it matches `cid`.
    pub fn check(cid: Cid, data: Vec<u8>) -> Result<VerifiedBlock, ContentError> {
        let got = sha256(&data);
        if &got != cid.digest() {
            return Err(ContentError::HashMismatch {
                expected: cid.to_string(),
                got: crate::hex(&got),
            });
        }
        Ok(VerifiedBlock { cid, data })
    }

    pub fn cid(&self) -> &Cid {
        &self.cid
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl std::fmt::Debug for VerifiedBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerifiedBlock({}, {} bytes)", self.cid, self.data.len())
    }
}

/// What a verified object was proven against.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ContentId {
    Cid(Cid),
    /// A sha256 from a signed record (a manifest, a release, a MediaRef).
    Sha256([u8; 32]),
    /// An Arweave L1 transaction.
    Arweave(crate::arweave::ArweaveTxId),
}

impl std::fmt::Display for ContentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContentId::Cid(c) => write!(f, "{c}"),
            ContentId::Sha256(d) => write!(f, "sha256:{}", crate::hex(d)),
            ContentId::Arweave(id) => write!(f, "ar://{id}"),
        }
    }
}

/// How the bytes were proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifiedBy {
    /// One raw block: sha256 of the bytes is the CID's digest.
    RawBlock,
    /// A UnixFS DAG walked from its root, every block hashed.
    DagWalk,
    /// The whole file re-chunked with known parameters; the rebuilt root
    /// equals the CID.
    Rebuilt(DagParams),
    /// sha256 of the bytes equals a hash from a signed record.
    Sha256,
    /// An Arweave L1 transaction: id, RSA-PSS signature and `data_root`.
    ArweaveL1,
    /// Read from the local cache: sha256 of the file equals the hash its
    /// index row recorded when the object was first verified.
    Cache,
}

/// A whole object whose bytes are proven against its reference.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedBytes {
    id: ContentId,
    bytes: Vec<u8>,
    by: VerifiedBy,
}

impl VerifiedBytes {
    /// Crate-private: every caller has just checked the bytes.
    pub(crate) fn new(id: ContentId, bytes: Vec<u8>, by: VerifiedBy) -> VerifiedBytes {
        VerifiedBytes { id, bytes, by }
    }

    pub fn content_id(&self) -> &ContentId {
        &self.id
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn verified_by(&self) -> VerifiedBy {
        self.by
    }

    /// The bytes, giving up the proof (for writing out, never for decoding).
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl std::fmt::Debug for VerifiedBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VerifiedBytes({}, {} bytes, {:?})",
            self.id,
            self.bytes.len(),
            self.by
        )
    }
}

/// Bounds on a DAG walk, against oversized files and DAG bombs (a small DAG
/// that links one block many times).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest file returned.
    pub max_bytes: u64,
    /// Most block visits in one walk, repeats included.
    pub max_visits: u64,
    /// Deepest path from the root.
    pub max_depth: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_bytes: 256 * 1024 * 1024,
            max_visits: 1_000_000,
            max_depth: 32,
        }
    }
}

/// A set of verified blocks to walk (a parsed CAR, the block cache).
pub trait BlockGet {
    fn get_block(&self, cid: &Cid) -> Option<&VerifiedBlock>;
}

/// Checks a whole object against a sha256 from a signed record.
pub fn verify_sha256(expected: [u8; 32], bytes: Vec<u8>) -> Result<VerifiedBytes, ContentError> {
    let got = sha256(&bytes);
    if got != expected {
        return Err(ContentError::HashMismatch {
            expected: crate::hex(&expected),
            got: crate::hex(&got),
        });
    }
    Ok(VerifiedBytes::new(
        ContentId::Sha256(expected),
        bytes,
        VerifiedBy::Sha256,
    ))
}

/// Checks a single raw block (a `bafkrei…` CID) against its bytes.
pub fn verify_raw(cid: &Cid, bytes: Vec<u8>) -> Result<VerifiedBytes, ContentError> {
    if cid.codec() != RAW {
        return Err(ContentError::Unsupported("not a raw CID"));
    }
    let block = VerifiedBlock::check(*cid, bytes)?;
    Ok(VerifiedBytes::new(
        ContentId::Cid(*cid),
        block.data,
        VerifiedBy::RawBlock,
    ))
}

/// Checks a whole file fetched by path (a CDN or path gateway that returns
/// the file, not blocks) by rebuilding its DAG with each parameter set in
/// `profiles` until one reproduces the CID. Raw CIDs need only the hash.
///
/// This proves the bytes exactly as a walk does (the rebuilt root commits to
/// every byte); it fails, without accepting anything, for files added with
/// other parameters, which then need a CAR or block walk.
pub fn verify_whole(
    cid: &Cid,
    bytes: Vec<u8>,
    profiles: &[DagParams],
) -> Result<VerifiedBytes, ContentError> {
    if cid.codec() == RAW {
        return verify_raw(cid, bytes);
    }
    if cid.codec() != DAG_PB {
        return Err(ContentError::Unsupported("codec other than raw or dag-pb"));
    }
    for p in profiles.iter().filter(|p| p.cid_version == cid.version()) {
        if build(&bytes, *p).root == *cid {
            return Ok(VerifiedBytes::new(
                ContentId::Cid(*cid),
                bytes,
                VerifiedBy::Rebuilt(*p),
            ));
        }
    }
    Err(ContentError::NotReproduced(cid.to_string()))
}

/// Walks a UnixFS file from `root` through verified blocks and returns its
/// bytes. Checks every node's sizes against its children (`blocksizes`,
/// `filesize`), so a DAG that lies about its shape is refused.
pub fn walk_file(
    root: &Cid,
    blocks: &dyn BlockGet,
    limits: Limits,
) -> Result<VerifiedBytes, ContentError> {
    let mut out = Vec::new();
    let mut visits = 0;
    walk(root, blocks, limits, 0, &mut visits, &mut out)?;
    Ok(VerifiedBytes::new(
        ContentId::Cid(*root),
        out,
        VerifiedBy::DagWalk,
    ))
}

fn append(out: &mut Vec<u8>, bytes: &[u8], limits: Limits) -> Result<(), ContentError> {
    let total = out.len() as u64 + bytes.len() as u64;
    if total > limits.max_bytes {
        return Err(ContentError::TooLarge(total));
    }
    out.extend_from_slice(bytes);
    Ok(())
}

fn walk(
    cid: &Cid,
    blocks: &dyn BlockGet,
    limits: Limits,
    depth: u32,
    visits: &mut u64,
    out: &mut Vec<u8>,
) -> Result<u64, ContentError> {
    *visits += 1;
    if *visits > limits.max_visits {
        return Err(ContentError::Limit("block visits"));
    }
    if depth > limits.max_depth {
        return Err(ContentError::Limit("DAG depth"));
    }
    let block = blocks
        .get_block(cid)
        .ok_or_else(|| ContentError::MissingBlock(cid.to_string()))?;
    if cid.codec() == RAW {
        append(out, block.data(), limits)?;
        return Ok(block.data().len() as u64);
    }
    let node = decode_node(block)?;
    let fs = decode_unixfs(
        node.data
            .as_deref()
            .ok_or(ContentError::Malformed("dag-pb node without UnixFS data"))?,
    )?;
    if !matches!(fs.kind, UnixFsType::File | UnixFsType::Raw) {
        return Err(ContentError::Unsupported("not a UnixFS file"));
    }
    if node.links.len() != fs.blocksizes.len() {
        return Err(ContentError::Malformed("links and blocksizes differ"));
    }
    let mut total = 0u64;
    if let Some(d) = &fs.data {
        append(out, d, limits)?;
        total = d.len() as u64;
    }
    for (link, want) in node.links.iter().zip(&fs.blocksizes) {
        let got = walk(&link.cid, blocks, limits, depth + 1, visits, out)?;
        if got != *want {
            return Err(ContentError::SizeMismatch {
                expected: *want,
                got,
            });
        }
        total = total.checked_add(got).ok_or(ContentError::Limit("size"))?;
    }
    if let Some(fsz) = fs.filesize
        && fsz != total
    {
        return Err(ContentError::SizeMismatch {
            expected: fsz,
            got: total,
        });
    }
    Ok(total)
}

/// Follows a path (`a/b.png`) through plain UnixFS directories from `root`.
/// Sharded (HAMT) directories are not supported yet.
pub fn resolve_path(root: &Cid, path: &str, blocks: &dyn BlockGet) -> Result<Cid, ContentError> {
    let mut cid = *root;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        let block = blocks
            .get_block(&cid)
            .ok_or_else(|| ContentError::MissingBlock(cid.to_string()))?;
        let node = decode_node(block)?;
        let fs = decode_unixfs(
            node.data
                .as_deref()
                .ok_or(ContentError::Malformed("dag-pb node without UnixFS data"))?,
        )?;
        match fs.kind {
            UnixFsType::Directory => {}
            UnixFsType::HamtShard => {
                return Err(ContentError::Unsupported("sharded (HAMT) directory"));
            }
            _ => return Err(ContentError::Unsupported("path through a non-directory")),
        }
        let mut found = node
            .links
            .iter()
            .filter(|l| l.name.as_deref() == Some(segment));
        cid = match (found.next(), found.next()) {
            (Some(l), None) => l.cid,
            (None, _) => return Err(ContentError::MissingBlock(format!("{cid}/{segment}"))),
            (Some(_), Some(_)) => return Err(ContentError::Malformed("duplicate directory entry")),
        };
    }
    Ok(cid)
}
