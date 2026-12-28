//! The content-store adapter: hash-verified media fetch into a local,
//! content-addressed cache. Today it reads 6529.io's CDN and IPFS gateways;
//! peers, pinning services and Arweave come later behind the same trait
//! (C63 (c)).
//!
//! What is verified, by what the reference carries:
//!
//! | Reference | Check |
//! | --- | --- |
//! | IPFS CIDv1 raw (`bafkrei...`) | sha2-256 of the bytes equals the CID's digest |
//! | IPFS CIDv0 / CIDv1 dag-pb, one block (files up to 256 KiB) | the UnixFS file node rebuilt from the bytes hashes to the CID |
//! | a known sha256 (a signed manifest, a list artifact) | sha256 of the bytes |
//! | anything else (today's CDN URLs, Arweave) | first fetch: the hash is recorded and every later read and refetch must match it |
//!
//! First-fetch pinning is a known weaker mode, kept for legacy content whose
//! references carry no hash (6529.io's CDN URLs today). It only detects a
//! later change; it cannot prove the first copy. New content must carry a
//! CID or sha256 in its reference (input to R17); this mode is never the
//! default for it.
//!
//! A cached file is hashed again on every read, so local corruption or
//! tampering is caught. Encrypted media (private waves) will add a decrypt
//! step after verification of the ciphertext; the hash always covers the
//! bytes as fetched.

use crate::store::{MediaRow, Store, StoreError};
use client_codec::hex;
use client_codec::sanctions::sha256;
use std::io::Read;
use std::path::{Path, PathBuf};

/// What a reference promises about its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expected {
    /// sha2-256 of the raw bytes (CIDv1 raw, or a manifest).
    Sha256([u8; 32]),
    /// A one-block UnixFS file whose dag-pb node hashes to this.
    DagPbFile([u8; 32]),
    /// Nothing: record on first fetch, then hold every read to it.
    FirstFetch,
}

/// Why media was not accepted.
#[derive(Debug)]
pub enum MediaError {
    Fetch(String),
    TooLarge(u64),
    /// The bytes do not match the reference: never cached, never shown.
    Mismatch {
        expected: String,
        got: String,
    },
    /// The reference cannot be checked by this version (multi-block DAGs).
    Unverifiable(&'static str),
    Store(StoreError),
    Io(std::io::Error),
}

impl std::fmt::Display for MediaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MediaError::Fetch(e) => write!(f, "fetch: {e}"),
            MediaError::TooLarge(n) => write!(f, "too large: {n} bytes"),
            MediaError::Mismatch { expected, got } => {
                write!(f, "hash mismatch: expected {expected}, got {got}")
            }
            MediaError::Unverifiable(why) => write!(f, "unverifiable: {why}"),
            MediaError::Store(e) => write!(f, "{e}"),
            MediaError::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for MediaError {}

impl From<StoreError> for MediaError {
    fn from(e: StoreError) -> Self {
        MediaError::Store(e)
    }
}

impl From<std::io::Error> for MediaError {
    fn from(e: std::io::Error) -> Self {
        MediaError::Io(e)
    }
}

/// A verified local copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    /// "cid", "sha256" or "first-fetch".
    pub verified_by: String,
    /// Whether the bytes came from the network this time.
    pub fetched: bool,
}

/// Where bytes come from.
pub trait Fetcher {
    fn get(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, MediaError>;
}

/// HTTPS fetcher.
#[derive(Debug, Clone)]
pub struct HttpFetcher {
    agent: ureq::Agent,
}

impl Default for HttpFetcher {
    fn default() -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(60)))
            .user_agent(concat!("6529-client/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        HttpFetcher { agent }
    }
}

impl Fetcher for HttpFetcher {
    fn get(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, MediaError> {
        if !url.starts_with("https://") {
            return Err(MediaError::Fetch("only https URLs are fetched".into()));
        }
        let mut resp = self
            .agent
            .get(url)
            .call()
            .map_err(|e| MediaError::Fetch(e.to_string()))?;
        let mut buf = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(max_bytes + 1)
            .read_to_end(&mut buf)
            .map_err(|e| MediaError::Fetch(e.to_string()))?;
        if buf.len() as u64 > max_bytes {
            return Err(MediaError::TooLarge(buf.len() as u64));
        }
        Ok(buf)
    }
}

/// The content store over a cache directory and the store's media index.
#[derive(Debug)]
pub struct MediaCache {
    dir: PathBuf,
    pub max_bytes: u64,
}

impl MediaCache {
    pub fn new(dir: &Path) -> MediaCache {
        MediaCache {
            dir: dir.to_path_buf(),
            max_bytes: 64 * 1024 * 1024,
        }
    }

    fn file(&self, sha: &str) -> PathBuf {
        self.dir.join(&sha[..2]).join(sha)
    }

    /// The verified local copy of `url`, fetching it if needed.
    pub fn get(
        &self,
        store: &mut Store,
        fetcher: &dyn Fetcher,
        url: &str,
        mime: &str,
    ) -> Result<Verified, MediaError> {
        let expected = expected_for(url)?;
        let known = store.media(url)?;
        // A cached copy is re-hashed on every read.
        if let Some(row) = &known {
            let path = self.file(&row.sha256);
            if let Ok(bytes) = std::fs::read(&path) {
                if hex::encode(&sha256(&bytes)) == row.sha256 {
                    return Ok(Verified {
                        path,
                        sha256: row.sha256.clone(),
                        bytes: bytes.len() as u64,
                        verified_by: row.verified_by.clone(),
                        fetched: false,
                    });
                }
                // Corrupt or tampered: drop it and fetch again.
                let _ = std::fs::remove_file(&path);
            }
        }
        let bytes = fetcher.get(url, self.max_bytes)?;
        let digest = sha256(&bytes);
        let got = hex::encode(&digest);
        let verified_by = match expected {
            Expected::Sha256(want) if want == digest => "sha256",
            Expected::DagPbFile(want) if dag_pb_file_digest(&bytes)? == want => "cid",
            Expected::Sha256(want) | Expected::DagPbFile(want) => {
                return Err(MediaError::Mismatch {
                    expected: hex::encode(&want),
                    got,
                });
            }
            Expected::FirstFetch => match &known {
                // The URL served other bytes before: refuse the change.
                Some(row) if row.sha256 != got => {
                    return Err(MediaError::Mismatch {
                        expected: row.sha256.clone(),
                        got,
                    });
                }
                _ => "first-fetch",
            },
        };
        let verified_by = if matches!(expected, Expected::Sha256(_)) && is_cid(url) {
            "cid"
        } else {
            verified_by
        };
        let path = self.file(&got);
        std::fs::create_dir_all(path.parent().unwrap_or(&self.dir))?;
        let tmp = path.with_extension("part");
        std::fs::write(&tmp, &bytes)?;
        std::fs::rename(&tmp, &path)?;
        store.put_media(&MediaRow {
            url: url.into(),
            sha256: got.clone(),
            bytes: bytes.len() as i64,
            mime: mime.into(),
            verified_by: verified_by.into(),
        })?;
        Ok(Verified {
            path,
            sha256: got,
            bytes: bytes.len() as u64,
            verified_by: verified_by.into(),
            fetched: true,
        })
    }
}

fn is_cid(url: &str) -> bool {
    cid_of(url).is_some()
}

/// The CID in an `ipfs://` URL or a gateway's `/ipfs/` path.
pub fn cid_of(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("ipfs://")
        .or_else(|| url.split_once("/ipfs/").map(|(_, r)| r))?;
    let cid = rest.split(['/', '?', '#']).next()?;
    (!cid.is_empty()).then_some(cid)
}

/// What `url` promises.
pub fn expected_for(url: &str) -> Result<Expected, MediaError> {
    let Some(cid) = cid_of(url) else {
        return Ok(Expected::FirstFetch);
    };
    if url.contains(&format!("{cid}/")) {
        return Err(MediaError::Unverifiable("a path inside an IPFS directory"));
    }
    parse_cid(cid)
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = vec![0];
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|a| *a == c)? as u32;
        for b in bytes.iter_mut().rev() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|c| *c == b'1').count();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let mut out = vec![0u8; zeros];
    out.extend_from_slice(&bytes[first..]);
    Some(out)
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Reads a CIDv0 (`Qm...`) or base32 CIDv1 with a sha2-256 multihash.
pub fn parse_cid(cid: &str) -> Result<Expected, MediaError> {
    let unsupported = MediaError::Unverifiable("an unsupported CID");
    if cid.len() == 46 && cid.starts_with("Qm") {
        let mh = base58_decode(cid).ok_or(MediaError::Unverifiable("bad base58"))?;
        if mh.len() != 34 || mh[0] != 0x12 || mh[1] != 0x20 {
            return Err(unsupported);
        }
        return Ok(Expected::DagPbFile(
            mh[2..]
                .try_into()
                .map_err(|_| MediaError::Unverifiable("digest"))?,
        ));
    }
    let body = cid
        .strip_prefix('b')
        .ok_or(MediaError::Unverifiable("only base32 CIDv1"))?;
    let raw = base32_decode(body).ok_or(MediaError::Unverifiable("bad base32"))?;
    let mut i = 0;
    let (version, codec) = (varint(&raw, &mut i), varint(&raw, &mut i));
    let (hash_fn, len) = (varint(&raw, &mut i), varint(&raw, &mut i));
    if version != Some(1) || hash_fn != Some(0x12) || len != Some(32) || raw.len() != i + 32 {
        return Err(unsupported);
    }
    let digest: [u8; 32] = raw[i..]
        .try_into()
        .map_err(|_| MediaError::Unverifiable("digest"))?;
    match codec {
        Some(0x55) => Ok(Expected::Sha256(digest)),
        Some(0x70) => Ok(Expected::DagPbFile(digest)),
        _ => Err(unsupported),
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// sha2-256 of the dag-pb node `ipfs add` (CIDv0 defaults) makes for a file
/// that fits one 256 KiB block: `PBNode { Data: UnixFS { Type: File, Data,
/// filesize } }`.
pub fn dag_pb_file_digest(bytes: &[u8]) -> Result<[u8; 32], MediaError> {
    if bytes.len() > 262_144 {
        return Err(MediaError::Unverifiable(
            "a multi-block IPFS file (DAG walk not implemented yet)",
        ));
    }
    let mut unixfs = vec![0x08, 0x02]; // Type = File
    if !bytes.is_empty() {
        unixfs.push(0x12); // Data
        put_varint(&mut unixfs, bytes.len() as u64);
        unixfs.extend_from_slice(bytes);
    }
    unixfs.push(0x18); // filesize
    put_varint(&mut unixfs, bytes.len() as u64);
    let mut node = vec![0x0a]; // PBNode.Data
    put_varint(&mut node, unixfs.len() as u64);
    node.extend_from_slice(&unixfs);
    Ok(sha256(&node))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct Fake(RefCell<HashMap<String, Vec<u8>>>);

    impl Fetcher for Fake {
        fn get(&self, url: &str, _: u64) -> Result<Vec<u8>, MediaError> {
            self.0
                .borrow()
                .get(url)
                .cloned()
                .ok_or(MediaError::Fetch("404".into()))
        }
    }

    #[test]
    fn known_cids() {
        // "hello world\n": CIDv0 from `ipfs add`, CIDv1 raw from `ipfs add --cid-version=1 --raw-leaves`.
        let data = b"hello world\n";
        let Expected::DagPbFile(d) =
            parse_cid("QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o").unwrap()
        else {
            panic!()
        };
        assert_eq!(dag_pb_file_digest(data).unwrap(), d);
        let Expected::Sha256(d) =
            parse_cid("bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei4").unwrap()
        else {
            panic!()
        };
        assert_eq!(sha256(data), d);
        assert_eq!(
            cid_of("https://ipfs.io/ipfs/bafkrei/x.png"),
            Some("bafkrei")
        );
        assert_eq!(
            cid_of("https://d3lqz0a4bldqgf.cloudfront.net/drops/a.png"),
            None
        );
    }

    fn setup(name: &str) -> (Store, MediaCache, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("client-core-media-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (Store::open_in_memory().unwrap(), MediaCache::new(&dir), dir)
    }

    #[test]
    fn verifies_caches_and_refuses_changes() {
        let (mut store, cache, dir) = setup("a");
        let cid_url =
            "https://ipfs.io/ipfs/bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei4";
        let cdn = "https://cdn.example/drops/a.png";
        let fake = Fake(RefCell::new(HashMap::from([
            (cid_url.to_string(), b"hello world\n".to_vec()),
            (cdn.to_string(), b"png bytes".to_vec()),
        ])));
        let v = cache.get(&mut store, &fake, cid_url, "text/plain").unwrap();
        assert_eq!((v.verified_by.as_str(), v.fetched), ("cid", true));
        let again = cache.get(&mut store, &fake, cid_url, "text/plain").unwrap();
        assert!(!again.fetched, "served from the verified cache");

        // A gateway serving other bytes for the CID is refused.
        let (mut store2, cache2, dir2) = setup("b");
        fake.0.borrow_mut().insert(cid_url.into(), b"evil".to_vec());
        assert!(matches!(
            cache2.get(&mut store2, &fake, cid_url, "x"),
            Err(MediaError::Mismatch { .. })
        ));

        // First fetch records; a later change is refused; local tampering is refetched.
        let v = cache.get(&mut store, &fake, cdn, "image/png").unwrap();
        assert_eq!(v.verified_by, "first-fetch");
        std::fs::write(&v.path, b"tampered").unwrap();
        let v2 = cache.get(&mut store, &fake, cdn, "image/png").unwrap();
        assert!(v2.fetched, "a tampered cache file is fetched again");
        std::fs::remove_file(&v2.path).unwrap();
        fake.0.borrow_mut().insert(cdn.into(), b"swapped".to_vec());
        assert!(matches!(
            cache.get(&mut store, &fake, cdn, "image/png"),
            Err(MediaError::Mismatch { .. })
        ));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }
}
