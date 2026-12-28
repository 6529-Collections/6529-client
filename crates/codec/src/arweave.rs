//! Arweave format-2 transactions, as arweave-js builds and signs them.
//!
//! - [`b64url_encode`] and [`b64url_decode`]: unpadded base64url. The
//!   decoder is strict: one spelling per value.
//! - [`deep_hash`]: the SHA-384 deep hash (arweave-js `deepHash`).
//! - [`DataTx`]: the signed fields of a format-2 transaction, and its
//!   signature data (arweave-js `getSignatureData`).
//!
//! The core builds a [`DataTx`], the signer decodes it into plain words,
//! checks it against its allowlist and signs its signature data with
//! RSA-PSS. The transaction id is `sha256(signature)`.

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256, Sha384};

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, x)| a | (u32::from(*x) << (16 - 8 * i)));
        for i in 0..=c.len() {
            s.push(B64URL[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

/// Strict unpadded base64url: no padding, no other alphabet, and zero
/// trailing bits.
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = B64URL.iter().position(|a| *a == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    (acc == 0).then_some(out)
}

/// An item of Arweave's deep hash.
#[derive(Debug)]
pub enum DeepHash<'a> {
    Blob(&'a [u8]),
    List(Vec<DeepHash<'a>>),
}

/// SHA-384 deep hash (arweave-js `deepHash`).
pub fn deep_hash(item: &DeepHash<'_>) -> [u8; 48] {
    let h = |parts: &[&[u8]]| -> [u8; 48] {
        let mut d = Sha384::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().into()
    };
    match item {
        DeepHash::Blob(b) => {
            let tag = h(&[b"blob", b.len().to_string().as_bytes()]);
            h(&[&tag, &h(&[b])])
        }
        DeepHash::List(items) => {
            let mut acc = h(&[b"list", items.len().to_string().as_bytes()]);
            for i in items {
                acc = h(&[&acc, &deep_hash(i)]);
            }
            acc
        }
    }
}

/// An Arweave address: `b64url(sha256(owner))`.
pub fn address_of(owner: &[u8]) -> String {
    b64url_encode(&Sha256::digest(owner))
}

/// Winston as AR (10^12 winston), without trailing zeros: `"0.000123"`.
pub fn winston_to_ar(winston: &str) -> String {
    let w = winston.trim_start_matches('0');
    let padded = format!("{w:0>13}");
    let (int, frac) = padded.split_at(padded.len() - 12);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        int.to_string()
    } else {
        format!("{int}.{frac}")
    }
}

/// The signed fields of a format-2 transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataTx {
    /// The RSA modulus of the signing key (512 bytes for Arweave's keys).
    pub owner: Vec<u8>,
    /// Empty for a data transaction (no transfer).
    pub target: Vec<u8>,
    /// Winston, as signed. `"0"` for a data transaction.
    pub quantity: String,
    /// The fee in winston, as signed.
    pub reward: String,
    /// The anchor (`/tx_anchor`): a recent block hash or the owner's last
    /// transaction.
    pub last_tx: Vec<u8>,
    pub tags: Vec<(Vec<u8>, Vec<u8>)>,
    pub data_size: String,
    /// Empty when there is no data.
    pub data_root: Vec<u8>,
}

/// A decimal string as Arweave signs it: digits only, no leading zero.
pub fn is_decimal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
}

impl DataTx {
    /// The deep hash that is signed (arweave-js `getSignatureData`, format 2).
    pub fn signature_data(&self) -> [u8; 48] {
        let tags: Vec<DeepHash> = self
            .tags
            .iter()
            .map(|(n, v)| DeepHash::List(vec![DeepHash::Blob(n), DeepHash::Blob(v)]))
            .collect();
        deep_hash(&DeepHash::List(vec![
            DeepHash::Blob(b"2"),
            DeepHash::Blob(&self.owner),
            DeepHash::Blob(&self.target),
            DeepHash::Blob(self.quantity.as_bytes()),
            DeepHash::Blob(self.reward.as_bytes()),
            DeepHash::Blob(&self.last_tx),
            DeepHash::List(tags),
            DeepHash::Blob(self.data_size.as_bytes()),
            DeepHash::Blob(&self.data_root),
        ]))
    }

    /// The owner's Arweave address: `b64url(sha256(owner))`.
    pub fn owner_address(&self) -> String {
        address_of(&self.owner)
    }

    /// The unsigned transaction as JSON (the signer request's `tx`):
    /// format 2, every field base64url or a decimal string, as arweave-js
    /// writes them.
    pub fn to_json(&self) -> Value {
        let tags: Vec<Value> = self
            .tags
            .iter()
            .map(|(n, v)| json!({ "name": b64url_encode(n), "value": b64url_encode(v) }))
            .collect();
        json!({
            "format": 2,
            "owner": b64url_encode(&self.owner),
            "target": b64url_encode(&self.target),
            "quantity": self.quantity,
            "reward": self.reward,
            "last_tx": b64url_encode(&self.last_tx),
            "tags": tags,
            "data_size": self.data_size,
            "data_root": b64url_encode(&self.data_root),
        })
    }

    /// Parses the unsigned JSON. Only format 2; every field required;
    /// nothing unknown.
    pub fn from_json(v: &Value) -> Result<DataTx, &'static str> {
        let o = v.as_object().ok_or("not an object")?;
        const FIELDS: [&str; 9] = [
            "format",
            "owner",
            "target",
            "quantity",
            "reward",
            "last_tx",
            "tags",
            "data_size",
            "data_root",
        ];
        if o.keys().any(|k| !FIELDS.contains(&k.as_str())) {
            return Err("unknown field");
        }
        if o.get("format").and_then(Value::as_u64) != Some(2) {
            return Err("format is not 2");
        }
        let s = |k: &'static str| o.get(k).and_then(Value::as_str).ok_or(k);
        let b = |k: &'static str| s(k).and_then(|v| b64url_decode(v).ok_or(k));
        let dec = |k: &'static str| {
            s(k).and_then(|v| {
                if is_decimal(v) {
                    Ok(v.to_string())
                } else {
                    Err(k)
                }
            })
        };
        let mut tags = Vec::new();
        for t in o.get("tags").and_then(Value::as_array).ok_or("tags")? {
            let t: &Map<String, Value> = t.as_object().ok_or("tag")?;
            if t.len() != 2 {
                return Err("tag");
            }
            let f = |k: &str| {
                t.get(k)
                    .and_then(Value::as_str)
                    .and_then(b64url_decode)
                    .ok_or("tag")
            };
            tags.push((f("name")?, f("value")?));
        }
        Ok(DataTx {
            owner: b("owner")?,
            target: b("target")?,
            quantity: dec("quantity")?,
            reward: dec("reward")?,
            last_tx: b("last_tx")?,
            tags,
            data_size: dec("data_size")?,
            data_root: b("data_root")?,
        })
    }

    /// The signed transaction for `POST /tx`: the fields, `id` =
    /// `b64url(sha256(signature))`, the signature and, when given, the data
    /// inline.
    pub fn signed_json(&self, signature: &[u8], data: Option<&[u8]>) -> Value {
        let mut v = self.to_json();
        v["id"] = json!(b64url_encode(&Sha256::digest(signature)));
        v["signature"] = json!(b64url_encode(signature));
        v["data"] = json!(data.map(b64url_encode).unwrap_or_default());
        v
    }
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
        for bad in ["AB==", "A+/A", "AB", "A"] {
            assert_eq!(b64url_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn winston_reads_as_ar() {
        assert_eq!(winston_to_ar("0"), "0");
        assert_eq!(winston_to_ar("1"), "0.000000000001");
        assert_eq!(winston_to_ar("662427215217"), "0.662427215217");
        assert_eq!(winston_to_ar("1000000000000"), "1");
        assert_eq!(winston_to_ar("12500000000000"), "12.5");
    }

    #[test]
    fn json_round_trips_and_is_strict() {
        let tx = DataTx {
            owner: vec![7; 512],
            target: Vec::new(),
            quantity: "0".into(),
            reward: "123".into(),
            last_tx: vec![1; 48],
            tags: vec![(b"Content-Type".to_vec(), b"text/csv".to_vec())],
            data_size: "10".into(),
            data_root: vec![2; 32],
        };
        let v = tx.to_json();
        assert_eq!(DataTx::from_json(&v).unwrap(), tx);
        let mut extra = v.clone();
        extra["data"] = json!("");
        assert!(DataTx::from_json(&extra).is_err(), "unknown field");
        let mut bad = v.clone();
        bad["reward"] = json!("0123");
        assert!(DataTx::from_json(&bad).is_err(), "non-canonical decimal");
        let mut f1 = v;
        f1["format"] = json!(1);
        assert!(DataTx::from_json(&f1).is_err());
        let signed = tx.signed_json(&[9; 512], Some(b"0123456789"));
        assert_eq!(signed["data"], json!(b64url_encode(b"0123456789")));
        assert_eq!(
            signed["id"],
            json!(b64url_encode(&Sha256::digest([9u8; 512])))
        );
    }
}
