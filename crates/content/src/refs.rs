//! References carried inside messages: [`MediaRef`] (a content-addressed
//! object) and [`EncryptedMediaRef`] (an encrypted attachment, R17 §7).
//!
//! `EncryptedMediaRef` is the web's `PayloadAttachment` (frontend
//! `lib/e2ee/payload.ts`: `blob, k, n, chunks, mime, size, name, w?, h?`).
//! It is parsed by the web's rules exactly: the same fields, limits and
//! number checks, so Rust accepts precisely what the web accepts.
//!
//! R17 §7 adds three optional fields. The web ignores them today, so adding
//! them changes nothing for web readers:
//! - `ct`: the ciphertext's [`MediaRef`] (CID, sha256 and size), checked
//!   before decryption;
//! - `pt_sha256`: the plaintext's sha256, checked after decryption;
//! - `thumbhash`: shown before anything is fetched.
//!
//! When present, the new fields are checked strictly, and a malformed one
//! rejects the attachment. These fields are a proposal (R17 §7); the MLS
//! payload envelope that carries them belongs to the MLS lane.

use crate::ContentError;
use crate::blob::{BlobKey, Plaintext, decrypt, split_ciphertext};
use crate::build::DagParams;
use crate::cid::{Cid, RAW, sha256};
use crate::verify::{verify_sha256, verify_whole};
use serde_json::{Map, Value, json};

/// JavaScript's `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE: u64 = (1 << 53) - 1;
const MAX_NAME_CHARS: usize = 255;
const MAX_MIME_UNITS: usize = 255;
const MAX_THUMBHASH_CHARS: usize = 48;

const fn bad(why: &'static str) -> ContentError {
    ContentError::Malformed(why)
}

/// A content-addressed object: its CID, its sha256 (required above 1 MiB,
/// where the CID is not the sha256) and its size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRef {
    pub cid: Cid,
    pub sha256: Option<[u8; 32]>,
    pub size: u64,
}

impl MediaRef {
    /// The reference for `bytes` in the R17 shape.
    pub fn of(bytes: &[u8]) -> MediaRef {
        MediaRef {
            cid: crate::build::build(bytes, DagParams::R17).root,
            sha256: Some(sha256(bytes)),
            size: bytes.len() as u64,
        }
    }

    pub fn from_json(v: &Value) -> Result<MediaRef, ContentError> {
        let o = v.as_object().ok_or(bad("media ref: not an object"))?;
        let cid = Cid::parse(
            o.get("cid")
                .and_then(Value::as_str)
                .ok_or(bad("media ref: cid"))?,
        )?;
        let sha256 = match o.get("sha256") {
            None | Some(Value::Null) => None,
            Some(s) => Some(sha256_hex(s).ok_or(bad("media ref: sha256"))?),
        };
        let size = non_negative_int(o.get("size")).ok_or(bad("media ref: size"))?;
        if sha256.is_none() && cid.codec() != RAW {
            return Err(bad("media ref: sha256 is required for a multi-block CID"));
        }
        Ok(MediaRef { cid, sha256, size })
    }

    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("cid".into(), json!(self.cid.to_string()));
        if let Some(s) = &self.sha256 {
            o.insert("sha256".into(), json!(crate::hex(s)));
        }
        o.insert("size".into(), json!(self.size));
        Value::Object(o)
    }

    /// Checks fetched bytes against this reference.
    pub fn verify(&self, bytes: Vec<u8>) -> Result<crate::VerifiedBytes, ContentError> {
        if bytes.len() as u64 != self.size {
            return Err(ContentError::SizeMismatch {
                expected: self.size,
                got: bytes.len() as u64,
            });
        }
        if let Some(s) = self.sha256 {
            let digest_ok = self.cid.codec() != RAW || self.cid.digest() == &s;
            if !digest_ok {
                return Err(bad("media ref: sha256 differs from a raw CID"));
            }
            // A multi-block CID is also rebuilt when it uses the R17 shape;
            // the sha256 alone already proves the bytes.
            return verify_sha256(s, bytes);
        }
        verify_whole(&self.cid, bytes, &DagParams::KNOWN)
    }
}

/// An encrypted attachment: the web's `PayloadAttachment` plus R17's fields.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedMediaRef {
    /// The interim locator: the 6529.io blob id (`0x` and 32 hex digits).
    pub blob: String,
    /// `K_o` and the base nonce, standard base64 as the web writes them.
    pub k: String,
    pub n: String,
    pub chunks: u64,
    pub mime: String,
    pub size: u64,
    pub name: String,
    pub w: Option<u64>,
    pub h: Option<u64>,
    pub ct: Option<MediaRef>,
    pub pt_sha256: Option<[u8; 32]>,
    pub thumbhash: Option<String>,
}

impl std::fmt::Debug for EncryptedMediaRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key never prints.
        f.debug_struct("EncryptedMediaRef")
            .field("blob", &self.blob)
            .field("chunks", &self.chunks)
            .field("mime", &self.mime)
            .field("size", &self.size)
            .field("ct", &self.ct)
            .finish_non_exhaustive()
    }
}

/// `typeof v === "number" && Number.isSafeInteger(v) && v >= 0`.
fn non_negative_int(v: Option<&Value>) -> Option<u64> {
    let n = v?.as_number()?;
    if let Some(u) = n.as_u64() {
        return (u <= MAX_SAFE).then_some(u);
    }
    if n.as_i64().is_some() {
        return None; // negative
    }
    let f = n.as_f64()?;
    (f.fract() == 0.0 && (0.0..=MAX_SAFE as f64).contains(&f)).then_some(f as u64)
}

/// The web's `isHex(value, 16)`: `0x` and exactly 32 lowercase hex digits.
fn is_blob_id(s: &str) -> bool {
    s.len() == 34
        && s.starts_with("0x")
        && s[2..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The web's `BASE64_PATTERN`: `^[A-Za-z0-9+/]+={0,2}$`.
fn is_base64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    s.len() - body.len() <= 2
        && !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn sha256_hex(v: &Value) -> Option<[u8; 32]> {
    let s = v.as_str()?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    // The web's base64ToBytes: length a multiple of four, standard alphabet.
    if !s.len().is_multiple_of(4) || !is_base64(s) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for quad in s.as_bytes().chunks(4) {
        let pad = quad.iter().filter(|c| **c == b'=').count();
        let mut acc = 0u32;
        for &c in &quad[..4 - pad] {
            acc = (acc << 6) | val(c)?;
        }
        acc <<= 6 * pad as u32;
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

pub(crate) fn base64_encode(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, x)| a | (u32::from(*x) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

impl EncryptedMediaRef {
    /// Parses one attachment object by the web's `parseAttachment` rules,
    /// plus strict checks of R17's optional fields.
    pub fn from_json(v: &Value) -> Result<EncryptedMediaRef, ContentError> {
        let o = v.as_object().ok_or(bad("attachment: not an object"))?;
        let s = |k: &str| o.get(k).and_then(Value::as_str);
        let blob = s("blob")
            .filter(|b| is_blob_id(b))
            .ok_or(bad("attachment: blob"))?;
        let k = s("k")
            .filter(|x| is_base64(x))
            .ok_or(bad("attachment: k"))?;
        let n = s("n")
            .filter(|x| is_base64(x))
            .ok_or(bad("attachment: n"))?;
        let chunks = non_negative_int(o.get("chunks"))
            .filter(|c| *c > 0)
            .ok_or(bad("attachment: chunks"))?;
        let mime = s("mime")
            .filter(|m| m.encode_utf16().count() <= MAX_MIME_UNITS)
            .ok_or(bad("attachment: mime"))?;
        let size = non_negative_int(o.get("size")).ok_or(bad("attachment: size"))?;
        let name = s("name")
            .filter(|m| m.chars().count() <= MAX_NAME_CHARS)
            .ok_or(bad("attachment: name"))?;
        let dim = |key: &str| -> Result<Option<u64>, ContentError> {
            match o.get(key) {
                None | Some(Value::Null) => Ok(None),
                v => non_negative_int(v)
                    .map(Some)
                    .ok_or(bad("attachment: dimension")),
            }
        };
        let (w, h) = (dim("w")?, dim("h")?);
        let ct = match o.get("ct") {
            None | Some(Value::Null) => None,
            Some(v) => Some(MediaRef::from_json(v)?),
        };
        let pt_sha256 = match o.get("pt_sha256") {
            None | Some(Value::Null) => None,
            Some(v) => Some(sha256_hex(v).ok_or(bad("attachment: pt_sha256"))?),
        };
        let thumbhash = match o.get("thumbhash") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .filter(|t| t.chars().count() <= MAX_THUMBHASH_CHARS)
                    .ok_or(bad("attachment: thumbhash"))?
                    .to_string(),
            ),
        };
        Ok(EncryptedMediaRef {
            blob: blob.into(),
            k: k.into(),
            n: n.into(),
            chunks,
            mime: mime.into(),
            size,
            name: name.into(),
            w,
            h,
            ct,
            pt_sha256,
            thumbhash,
        })
    }

    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("blob".into(), json!(self.blob));
        o.insert("k".into(), json!(self.k));
        o.insert("n".into(), json!(self.n));
        o.insert("chunks".into(), json!(self.chunks));
        o.insert("mime".into(), json!(self.mime));
        o.insert("size".into(), json!(self.size));
        o.insert("name".into(), json!(self.name));
        if let Some(w) = self.w {
            o.insert("w".into(), json!(w));
        }
        if let Some(h) = self.h {
            o.insert("h".into(), json!(h));
        }
        if let Some(ct) = &self.ct {
            o.insert("ct".into(), ct.to_json());
        }
        if let Some(p) = &self.pt_sha256 {
            o.insert("pt_sha256".into(), json!(crate::hex(p)));
        }
        if let Some(t) = &self.thumbhash {
            o.insert("thumbhash".into(), json!(t));
        }
        Value::Object(o)
    }

    /// The reference for a sealed object stored at `blob`, with R17's
    /// ciphertext and plaintext hashes.
    pub fn for_sealed(
        sealed: &crate::blob::SealedBlob,
        plaintext: &[u8],
        blob: &str,
        mime: &str,
        name: &str,
    ) -> EncryptedMediaRef {
        EncryptedMediaRef {
            blob: blob.into(),
            k: base64_encode(sealed.key.as_bytes()),
            n: base64_encode(&sealed.nonce),
            chunks: sealed.chunks.len() as u64,
            mime: mime.into(),
            size: plaintext.len() as u64,
            name: name.into(),
            w: None,
            h: None,
            ct: Some(MediaRef::of(&sealed.ciphertext())),
            pt_sha256: Some(sha256(plaintext)),
            thumbhash: None,
        }
    }

    pub fn key(&self) -> Result<BlobKey, ContentError> {
        let k =
            zeroize::Zeroizing::new(base64_decode(&self.k).ok_or(crate::blob::BlobError::BadKey)?);
        Ok(BlobKey::from_bytes(&k)?)
    }

    pub fn nonce(&self) -> Result<[u8; 12], ContentError> {
        let n = base64_decode(&self.n).ok_or(crate::blob::BlobError::BadNonce)?;
        Ok(n.try_into().map_err(|_| crate::blob::BlobError::BadNonce)?)
    }

    /// Opens fetched ciphertext. With `ct`, the ciphertext is first checked
    /// against its CID and sha256 (so a wrong object is refused before any
    /// key is used). Then the chunk count, every GCM tag, the plaintext
    /// size and, with `pt_sha256`, the plaintext hash are checked.
    pub fn open(&self, ciphertext: Vec<u8>) -> Result<Plaintext, ContentError> {
        let ciphertext = match &self.ct {
            Some(ct) => ct.verify(ciphertext)?.into_bytes(),
            None => ciphertext,
        };
        let chunks = split_ciphertext(&ciphertext);
        if chunks.len() as u64 != self.chunks {
            return Err(ContentError::Blob("E2EE_MEDIA_DECRYPT"));
        }
        let pt = decrypt(&chunks, &self.key()?, &self.nonce()?)?;
        if pt.len() as u64 != self.size {
            return Err(crate::blob::BlobError::Size.into());
        }
        if let Some(want) = &self.pt_sha256
            && &sha256(pt.as_bytes()) != want
        {
            return Err(crate::blob::BlobError::Hash.into());
        }
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard() {
        for (raw, enc) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64_encode(raw), enc);
            if !raw.is_empty() {
                assert_eq!(base64_decode(enc).as_deref(), Some(raw));
            }
        }
        assert_eq!(base64_decode("Zm9"), None);
        assert_eq!(base64_decode("Zm9v=A=="), None);
    }

    #[test]
    fn numbers_follow_javascript() {
        let n = |s: &str| non_negative_int(Some(&serde_json::from_str(s).unwrap()));
        assert_eq!(n("0"), Some(0));
        assert_eq!(n("-0"), Some(0));
        assert_eq!(n("1.0"), Some(1));
        assert_eq!(n("1e3"), Some(1000));
        assert_eq!(n("9007199254740991"), Some(MAX_SAFE));
        assert_eq!(n("9007199254740992"), None);
        assert_eq!(n("1.5"), None);
        assert_eq!(n("-1"), None);
        assert_eq!(n("\"1\""), None);
    }
}
