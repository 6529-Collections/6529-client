//! Arweave L1 (format 2) verification (R17 §5).
//!
//! A gateway is untrusted. A transaction and its data are accepted only
//! after all three checks pass:
//! 1. `id == b64url(sha256(signature))`;
//! 2. the RSA-PSS signature (SHA-256, MGF1-SHA-256, e = 65537, a 4,096-bit
//!    owner modulus) over the deep hash of the signed fields;
//! 3. `data_root`, recomputed from the bytes over Arweave's 256 KiB chunks,
//!    and `data_size`.
//!
//! Without (2) a gateway could pair a real signature and id with a forged
//! `data_root`; without (3) it could serve other bytes under a real header.
//!
//! The PSS salt length is read from the signature, as OpenSSL's "auto" does:
//! the web signer uses 32 bytes and Node's default is the maximum (478 for a
//! 4,096-bit key, which today's TDH uploads use). Only public values are
//! involved, so the big-number arithmetic need not be constant time.
//!
//! Bundled items (ANS-104, such as Meme art) are not L1 transactions and are
//! not handled here (R17 §5, open item).

use crate::ContentError;
use crate::verify::{ContentId, VerifiedBy, VerifiedBytes};
use num_bigint::BigUint;
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_CHUNK: usize = 256 * 1024;
const MIN_CHUNK: usize = 32 * 1024;
/// Arweave RSA keys are 4,096 bits.
const MODULUS_BYTES: usize = 512;

/// An Arweave transaction id: 32 bytes, written as 43 base64url characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArweaveTxId([u8; 32]);

impl ArweaveTxId {
    pub fn parse(s: &str) -> Result<ArweaveTxId, ContentError> {
        let b = b64url_decode(s).ok_or(ContentError::Malformed("arweave id"))?;
        Ok(ArweaveTxId(b.try_into().map_err(|_| {
            ContentError::Malformed("arweave id length")
        })?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Display for ArweaveTxId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&b64url_encode(&self.0))
    }
}

impl std::fmt::Debug for ArweaveTxId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ArweaveTxId({self})")
    }
}

// One implementation of base64url and the deep hash, shared with the
// signer (client-codec).
pub use client_codec::arweave::{DataTx, DeepHash, deep_hash};
pub(crate) use client_codec::arweave::{b64url_decode, b64url_encode};

/// The fields of a format-2 transaction header (`GET /tx/{id}`).
#[derive(Clone, PartialEq, Eq)]
pub struct TxHeader {
    pub id: ArweaveTxId,
    pub last_tx: Vec<u8>,
    pub owner: Vec<u8>,
    pub tags: Vec<(Vec<u8>, Vec<u8>)>,
    pub target: Vec<u8>,
    /// Winston amounts and the data size, as the strings that were signed.
    pub quantity: String,
    pub reward: String,
    pub data_size: String,
    pub data_root: Vec<u8>,
    pub signature: Vec<u8>,
    /// Some gateways put small or even large data inline in the header.
    pub inline_data: Option<Vec<u8>>,
}

impl std::fmt::Debug for TxHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxHeader")
            .field("id", &self.id)
            .field("data_size", &self.data_size)
            .field("tags", &self.tags.len())
            .finish_non_exhaustive()
    }
}

fn field<'a>(
    o: &'a serde_json::Map<String, Value>,
    k: &'static str,
) -> Result<&'a str, ContentError> {
    o.get(k)
        .and_then(Value::as_str)
        .ok_or(ContentError::Malformed(k))
}

fn bytes_field(
    o: &serde_json::Map<String, Value>,
    k: &'static str,
) -> Result<Vec<u8>, ContentError> {
    b64url_decode(field(o, k)?).ok_or(ContentError::Malformed(k))
}

/// A decimal string as Arweave signs it: digits only, no leading zero.
fn decimal(s: &str, what: &'static str) -> Result<String, ContentError> {
    let ok = !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
        && s.len() <= 40;
    if ok {
        Ok(s.to_string())
    } else {
        Err(ContentError::Malformed(what))
    }
}

impl TxHeader {
    /// Parses a gateway's JSON header. Only format 2 is accepted.
    pub fn from_json(v: &Value) -> Result<TxHeader, ContentError> {
        let o = v
            .as_object()
            .ok_or(ContentError::Malformed("arweave header"))?;
        let format = match o.get("format") {
            Some(Value::Number(n)) => n.as_u64(),
            Some(Value::String(s)) => s.parse().ok(),
            _ => None,
        };
        if format != Some(2) {
            return Err(ContentError::Unsupported(
                "arweave transaction format other than 2",
            ));
        }
        let mut tags = Vec::new();
        for t in o
            .get("tags")
            .and_then(Value::as_array)
            .ok_or(ContentError::Malformed("tags"))?
        {
            let t = t.as_object().ok_or(ContentError::Malformed("tag"))?;
            tags.push((bytes_field(t, "name")?, bytes_field(t, "value")?));
        }
        let inline = match o.get("data").and_then(Value::as_str) {
            None | Some("") => None,
            Some(d) => Some(b64url_decode(d).ok_or(ContentError::Malformed("data"))?),
        };
        Ok(TxHeader {
            id: ArweaveTxId::parse(field(o, "id")?)?,
            last_tx: bytes_field(o, "last_tx")?,
            owner: bytes_field(o, "owner")?,
            tags,
            target: bytes_field(o, "target")?,
            quantity: decimal(field(o, "quantity")?, "quantity")?,
            reward: decimal(field(o, "reward")?, "reward")?,
            data_size: decimal(field(o, "data_size")?, "data_size")?,
            data_root: bytes_field(o, "data_root")?,
            signature: bytes_field(o, "signature")?,
            inline_data: inline,
        })
    }

    pub fn data_size(&self) -> u64 {
        self.data_size.parse().unwrap_or(u64::MAX)
    }

    /// The owner's Arweave address: `b64url(sha256(owner))`.
    pub fn owner_address(&self) -> String {
        b64url_encode(&Sha256::digest(&self.owner))
    }

    /// The signed fields, as the codec's [`DataTx`].
    pub fn data_tx(&self) -> DataTx {
        DataTx {
            owner: self.owner.clone(),
            target: self.target.clone(),
            quantity: self.quantity.clone(),
            reward: self.reward.clone(),
            last_tx: self.last_tx.clone(),
            tags: self.tags.clone(),
            data_size: self.data_size.clone(),
            data_root: self.data_root.clone(),
        }
    }

    /// The deep hash of the signed fields (arweave-js `getSignatureData`).
    pub fn signature_data(&self) -> [u8; 48] {
        self.data_tx().signature_data()
    }
}

/// A header whose id and signature are proven. Only [`verify_header`] makes
/// one.
#[derive(Clone, Debug)]
pub struct VerifiedHeader(TxHeader);

impl VerifiedHeader {
    pub fn header(&self) -> &TxHeader {
        &self.0
    }
}

/// RSASSA-PSS verification (RFC 8017 §8.1.2, EMSA-PSS-VERIFY §9.1.2) with
/// SHA-256 and MGF1-SHA-256, e = 65537, any salt length.
pub fn rsa_pss_verify(modulus: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if modulus.len() != MODULUS_BYTES || modulus[0] & 0x80 == 0 || signature.len() != MODULUS_BYTES
    {
        return false;
    }
    let n = BigUint::from_bytes_be(modulus);
    let s = BigUint::from_bytes_be(signature);
    if s >= n {
        return false;
    }
    let m = s.modpow(&BigUint::from(65_537u32), &n);
    // emBits = modBits - 1 = 4095, so emLen = 512.
    let em_len = MODULUS_BYTES;
    let m = m.to_bytes_be();
    if m.len() > em_len {
        return false;
    }
    let mut em = vec![0u8; em_len - m.len()];
    em.extend_from_slice(&m);
    const H: usize = 32;
    if em[em_len - 1] != 0xbc {
        return false;
    }
    let (masked_db, rest) = em.split_at(em_len - H - 1);
    let hash = &rest[..H];
    // The top 8·emLen − emBits = 1 bit must be zero.
    if masked_db[0] & 0x80 != 0 {
        return false;
    }
    let mut db = mgf1(hash, masked_db.len());
    for (d, m) in db.iter_mut().zip(masked_db) {
        *d ^= m;
    }
    db[0] &= 0x7f;
    let Some(sep) = db.iter().position(|b| *b != 0) else {
        return false;
    };
    if db[sep] != 0x01 {
        return false;
    }
    let salt = &db[sep + 1..];
    let m_hash = Sha256::digest(message);
    let mut d = Sha256::new();
    d.update([0u8; 8]);
    d.update(m_hash);
    d.update(salt);
    d.finalize().as_slice() == hash
}

fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 0u32;
    while out.len() < len {
        let mut d = Sha256::new();
        d.update(seed);
        d.update(counter.to_be_bytes());
        out.extend_from_slice(&d.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Checks a header's id and signature, and optionally its owner address.
pub fn verify_header(
    expected: &ArweaveTxId,
    h: TxHeader,
    expected_owner: Option<&str>,
) -> Result<VerifiedHeader, ContentError> {
    if &h.id != expected {
        return Err(ContentError::HashMismatch {
            expected: expected.to_string(),
            got: h.id.to_string(),
        });
    }
    let id_of_sig: [u8; 32] = Sha256::digest(&h.signature).into();
    if &id_of_sig != expected.as_bytes() {
        return Err(ContentError::HashMismatch {
            expected: expected.to_string(),
            got: b64url_encode(&id_of_sig),
        });
    }
    if !rsa_pss_verify(&h.owner, &h.signature_data(), &h.signature) {
        return Err(ContentError::BadSignature("arweave RSA-PSS"));
    }
    if let Some(owner) = expected_owner
        && h.owner_address() != owner
    {
        return Err(ContentError::BadSignature(
            "arweave owner is not the expected signer",
        ));
    }
    Ok(VerifiedHeader(h))
}

/// Arweave's `data_root` over `data` (arweave-js `computeRootHash`): 256 KiB
/// chunks, the last two rebalanced so none is under 32 KiB, then a binary
/// Merkle tree whose nodes commit to byte offsets.
pub fn data_root(data: &[u8]) -> [u8; 32] {
    let sha = |parts: &[&[u8]]| -> [u8; 32] {
        let mut d = Sha256::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().into()
    };
    let note = |n: usize| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&(n as u64).to_be_bytes());
        b
    };
    // (id, max byte offset)
    let mut layer: Vec<([u8; 32], usize)> = Vec::new();
    let (mut rest, mut cursor) = (data, 0usize);
    while rest.len() >= MAX_CHUNK {
        let mut size = MAX_CHUNK;
        let next = rest.len() - MAX_CHUNK;
        if next > 0 && next < MIN_CHUNK {
            size = rest.len().div_ceil(2);
        }
        cursor += size;
        let data_hash = sha(&[&rest[..size]]);
        layer.push((sha(&[&sha(&[&data_hash]), &sha(&[&note(cursor)])]), cursor));
        rest = &rest[size..];
    }
    cursor += rest.len();
    let data_hash = sha(&[rest]);
    layer.push((sha(&[&sha(&[&data_hash]), &sha(&[&note(cursor)])]), cursor));
    while layer.len() > 1 {
        layer = layer
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => (
                    sha(&[&sha(&[&l.0]), &sha(&[&r.0]), &sha(&[&note(l.1)])]),
                    r.1,
                ),
                [only] => *only,
                _ => unreachable!(),
            })
            .collect();
    }
    layer[0].0
}

/// Checks data against a verified header: its size and its `data_root`.
pub fn verify_data(h: &VerifiedHeader, data: Vec<u8>) -> Result<VerifiedBytes, ContentError> {
    let h = h.header();
    if data.len() as u64 != h.data_size() {
        return Err(ContentError::SizeMismatch {
            expected: h.data_size(),
            got: data.len() as u64,
        });
    }
    let ok = if data.is_empty() {
        h.data_root.is_empty()
    } else {
        data_root(&data)[..] == h.data_root[..]
    };
    if !ok {
        return Err(ContentError::HashMismatch {
            expected: b64url_encode(&h.data_root),
            got: b64url_encode(&data_root(&data)),
        });
    }
    Ok(VerifiedBytes::new(
        ContentId::Arweave(h.id),
        data,
        VerifiedBy::ArweaveL1,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_is_strict() {
        for len in 0..40 {
            let b: Vec<u8> = (0..len).map(|i| (i * 89 + 5) as u8).collect();
            assert_eq!(b64url_decode(&b64url_encode(&b)).as_deref(), Some(&b[..]));
        }
        assert_eq!(b64url_decode("AB=="), None, "padding");
        assert_eq!(b64url_decode("A+/A"), None, "standard alphabet");
        assert_eq!(b64url_decode("AB"), None, "non-zero trailing bits");
        assert_eq!(b64url_decode("A"), None);
    }

    #[test]
    fn decimals_are_canonical() {
        assert!(decimal("0", "x").is_ok());
        assert!(decimal("662427215217", "x").is_ok());
        for bad in ["", "01", "-1", "1.0", "1e3", " 1"] {
            assert!(decimal(bad, "x").is_err(), "{bad}");
        }
    }
}
