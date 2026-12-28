//! Content identifiers (CIDs) with a sha2-256 multihash.
//!
//! Only sha2-256 is accepted: every 6529 upload and every pin we know of uses
//! it, and refusing the rest keeps the verifier to one hash. In particular
//! the `identity` multihash (bytes inlined in the CID, nothing to verify) and
//! weak or unknown hashes are refused when a CID is parsed, before any fetch.
//!
//! Spellings accepted: CIDv0 (`Qm…`, base58btc multihash) and CIDv1 in
//! base32 (`b…`, the canonical form) or base58btc (`z…`, older tools).
//! Display is canonical: v0 as `Qm…`, v1 as `b…`.

use crate::ContentError;
use crate::base::{
    base32_decode, base32_encode, base58_decode, base58_encode, put_varint, read_varint,
};
use sha2::{Digest, Sha256};

/// Multicodec `raw`: the block is the bytes.
pub const RAW: u64 = 0x55;
/// Multicodec `dag-pb`: a protobuf node (UnixFS files and directories).
pub const DAG_PB: u64 = 0x70;
/// Multihash `sha2-256`.
const SHA2_256: u64 = 0x12;

/// A CID with a sha2-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cid {
    version: u8,
    codec: u64,
    digest: [u8; 32],
}

impl Cid {
    /// A CIDv0: always dag-pb.
    pub fn v0(digest: [u8; 32]) -> Cid {
        Cid {
            version: 0,
            codec: DAG_PB,
            digest,
        }
    }

    pub fn v1(codec: u64, digest: [u8; 32]) -> Cid {
        Cid {
            version: 1,
            codec,
            digest,
        }
    }

    /// The CIDv1 `raw` of `bytes`: for a file of one block (up to 1 MiB in
    /// the R17 shape) this is the file's CID, and its digest is the sha256.
    pub fn raw_of(bytes: &[u8]) -> Cid {
        Cid::v1(RAW, sha256(bytes))
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn codec(&self) -> u64 {
        self.codec
    }

    /// The sha2-256 digest the block must hash to.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Whether `block` hashes to this CID.
    pub fn matches(&self, block: &[u8]) -> bool {
        sha256(block) == self.digest
    }

    /// Parses a CID string (see the module docs for the spellings).
    pub fn parse(s: &str) -> Result<Cid, ContentError> {
        if s.len() == 46 && s.starts_with("Qm") {
            let mh = base58_decode(s).ok_or(ContentError::BadCid("bad base58"))?;
            let (cid, used) = Cid::read_v0(&mh)?;
            if used != mh.len() {
                return Err(ContentError::BadCid("trailing bytes"));
            }
            return Ok(cid);
        }
        let raw = match s.as_bytes().first() {
            Some(b'b') => base32_decode(&s[1..]).ok_or(ContentError::BadCid("bad base32"))?,
            Some(b'z') => base58_decode(&s[1..]).ok_or(ContentError::BadCid("bad base58"))?,
            _ => return Err(ContentError::BadCid("unknown multibase")),
        };
        let (cid, used) = Cid::from_bytes(&raw)?;
        if used != raw.len() || cid.version != 1 {
            return Err(ContentError::BadCid("not a CIDv1"));
        }
        Ok(cid)
    }

    fn read_v0(b: &[u8]) -> Result<(Cid, usize), ContentError> {
        match b {
            [0x12, 0x20, rest @ ..] if rest.len() >= 32 => {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&rest[..32]);
                Ok((Cid::v0(digest), 34))
            }
            _ => Err(ContentError::UnsupportedCid("CIDv0 without sha2-256")),
        }
    }

    /// Reads a binary CID from the front of `b`, as in CAR sections and
    /// dag-pb links. Returns the CID and the bytes it used.
    pub fn from_bytes(b: &[u8]) -> Result<(Cid, usize), ContentError> {
        if b.first() == Some(&0x12) {
            return Cid::read_v0(b);
        }
        let mut i = 0;
        let bad = ContentError::BadCid("truncated CID");
        let version = read_varint(b, &mut i).ok_or(bad)?;
        if version != 1 {
            return Err(ContentError::UnsupportedCid("CID version"));
        }
        let codec = read_varint(b, &mut i).ok_or(ContentError::BadCid("truncated CID"))?;
        let hash = read_varint(b, &mut i).ok_or(ContentError::BadCid("truncated CID"))?;
        let len = read_varint(b, &mut i).ok_or(ContentError::BadCid("truncated CID"))?;
        if hash != SHA2_256 {
            return Err(ContentError::UnsupportedCid(
                "multihash other than sha2-256",
            ));
        }
        if len != 32 {
            return Err(ContentError::BadCid("sha2-256 digest length"));
        }
        let digest: [u8; 32] = b
            .get(i..i + 32)
            .ok_or(ContentError::BadCid("truncated CID"))?
            .try_into()
            .map_err(|_| ContentError::BadCid("truncated CID"))?;
        Ok((Cid::v1(codec, digest), i + 32))
    }

    /// The binary CID.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        if self.version == 0 {
            out.extend_from_slice(&[0x12, 0x20]);
        } else {
            put_varint(&mut out, 1);
            put_varint(&mut out, self.codec);
            put_varint(&mut out, SHA2_256);
            put_varint(&mut out, 32);
        }
        out.extend_from_slice(&self.digest);
        out
    }

    /// The same content as a CIDv1 (a v0 CID becomes `bafybei…`).
    pub fn to_v1(&self) -> Cid {
        Cid::v1(self.codec, self.digest)
    }
}

impl std::fmt::Display for Cid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.version == 0 {
            f.write_str(&base58_encode(&self.to_bytes()))
        } else {
            write!(f, "b{}", base32_encode(&self.to_bytes()))
        }
    }
}

impl std::fmt::Debug for Cid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cid({self})")
    }
}

impl std::str::FromStr for Cid {
    type Err = ContentError;
    fn from_str(s: &str) -> Result<Cid, ContentError> {
        Cid::parse(s)
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_prints_canonically() {
        let v0 = Cid::parse("QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o").unwrap();
        assert_eq!((v0.version(), v0.codec()), (0, DAG_PB));
        assert_eq!(
            v0.to_string(),
            "QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o"
        );
        // `ipfs cid format -v 1 -b base32` of the same CID.
        assert_eq!(
            v0.to_v1().to_string(),
            "bafybeicg2rebjoofv4kbyovkw7af3rpiitvnl6i7ckcywaq6xjcxnc2mby"
        );
        let raw =
            Cid::parse("bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei4").unwrap();
        assert_eq!(raw, Cid::raw_of(b"hello world\n"));
        assert_eq!(
            raw.to_string(),
            "bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei4"
        );
        // The base58btc spelling of a v1 CID parses to the same CID.
        let z = format!("z{}", base58_encode(&raw.to_bytes()));
        assert_eq!(Cid::parse(&z).unwrap(), raw);
        let (back, used) = Cid::from_bytes(&raw.to_bytes()).unwrap();
        assert_eq!((back, used), (raw, 36));
    }

    #[test]
    fn refuses_what_cannot_be_verified() {
        // identity multihash ("hello", inlined): nothing to verify.
        let mut id = vec![0x01, 0x55, 0x00, 0x05];
        id.extend_from_slice(b"hello");
        let s = format!("b{}", base32_encode(&id));
        assert!(matches!(
            Cid::parse(&s),
            Err(ContentError::UnsupportedCid(_))
        ));
        // sha2-512 multihash.
        let mut s512 = vec![0x01, 0x55, 0x13, 0x40];
        s512.extend_from_slice(&[0u8; 64]);
        let s = format!("b{}", base32_encode(&s512));
        assert!(matches!(
            Cid::parse(&s),
            Err(ContentError::UnsupportedCid(_))
        ));
        // Uppercase base32, a CIDv0 spelled as a v1 string, junk, empty.
        for bad in [
            "BAFKREIFJJCIE6LYPI6NY7AMXNFFTAGCLBUXNDQONFIPMB64F2KM2DEVEI4",
            "bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei",
            "QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5",
            "",
            "Qm",
            "hello",
        ] {
            assert!(Cid::parse(bad).is_err(), "{bad}");
        }
        let v0 = Cid::parse("QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o").unwrap();
        let s = format!("b{}", base32_encode(&v0.to_bytes()));
        assert!(Cid::parse(&s).is_err(), "v0 bytes behind a v1 multibase");
    }
}
