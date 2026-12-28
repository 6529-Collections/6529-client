//! `6529.sanctions-list.v1`: the checking functions and the release
//! envelope, implementing backend `specs/sanctions-list-v1.md` sections 2, 4
//! and 5 (draft, PR 2319) and R13. Conformance is the spec's vectors, run in
//! `tests/sanctions_vectors.rs`.
//!
//! The list is official public data only; no 6529 user data. Clients never
//! fail open (ruling R3): keep the last verified release; with none, writes
//! fail closed. That policy lives with the callers; this module only decides.

use crate::cjson::{self, Mode};
use crate::time::is_calendar_date;
use crate::{Address, B32, eth, hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// One listing of an address by one source entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub source: String,
    pub entry_id: String,
    pub entity: Option<String>,
    pub programs: Vec<String>,
    pub labels: Vec<String>,
    pub listed_on: Option<String>,
    pub valid_until: Option<String>,
}

/// One address and its listings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub address: String,
    pub listings: Vec<Listing>,
}

/// The payload's totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    pub addresses: u64,
    pub listings: u64,
    pub sources: u64,
}

/// The payload. `sources` is kept as published (provenance only).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct List {
    pub schema: String,
    pub builder: String,
    pub chain_family: String,
    pub sources: Vec<serde_json::Value>,
    pub addresses: Vec<Entry>,
    pub totals: Totals,
}

/// The payload's schema id.
pub const SCHEMA: &str = "6529.sanctions-list.v1";

/// ECMAScript `String.prototype.trim` whitespace.
fn is_es_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// `normalizeEvmAddress`: trim, require `^0x[0-9a-fA-F]{40}$`, lower-case.
pub fn normalize_evm_address(s: &str) -> Option<String> {
    let t = s.trim_matches(is_es_whitespace);
    let hexpart = t.strip_prefix("0x")?;
    (hexpart.len() == 40 && hexpart.bytes().all(|c| c.is_ascii_hexdigit()))
        .then(|| t.to_ascii_lowercase())
}

/// Every `0x` + 40 hex digits in free text that is neither preceded nor
/// followed by an ASCII letter or digit, lower-cased, in order.
pub fn extract_evm_addresses(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 42 <= b.len() {
        let boundary_before = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if boundary_before
            && b[i] == b'0'
            && b[i + 1] == b'x'
            && b[i + 2..i + 42].iter().all(u8::is_ascii_hexdigit)
            && b.get(i + 42).is_none_or(|c| !c.is_ascii_alphanumeric())
        {
            out.push(text[i..i + 42].to_ascii_lowercase());
            i += 42;
        } else {
            i += 1;
        }
    }
    out
}

/// Why a check could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckError {
    /// `asOf` is not a `YYYY-MM-DD` date.
    BadDate,
}

fn check_date(as_of: &str) -> Result<(), CheckError> {
    if is_calendar_date(as_of) {
        Ok(())
    } else {
        Err(CheckError::BadDate)
    }
}

/// `listingInForce`: no end date, or an end date on or after `as_of`.
pub fn listing_in_force(listing: &Listing, as_of: &str) -> bool {
    listing
        .valid_until
        .as_deref()
        .is_none_or(|until| until >= as_of)
}

impl List {
    fn entry(&self, normalized: &str) -> Option<&Entry> {
        self.addresses
            .binary_search_by(|e| e.address.as_str().cmp(normalized))
            .ok()
            .map(|i| &self.addresses[i])
            .or_else(|| self.addresses.iter().find(|e| e.address == normalized))
    }

    /// `sanctionListings`: every listing of the address, lapsed included.
    pub fn listings(&self, address: &str) -> Vec<&Listing> {
        normalize_evm_address(address)
            .and_then(|a| self.entry(&a).map(|e| e.listings.iter().collect()))
            .unwrap_or_default()
    }

    /// The sorted ids of the sources listing the address in force.
    fn in_force_sources(&self, normalized: &str, as_of: &str) -> Vec<String> {
        let set: BTreeSet<&str> = self
            .entry(normalized)
            .map(|e| {
                e.listings
                    .iter()
                    .filter(|l| listing_in_force(l, as_of))
                    .map(|l| l.source.as_str())
                    .collect()
            })
            .unwrap_or_default();
        set.into_iter().map(str::to_string).collect()
    }

    /// `isSanctioned`. Invalid input is not sanctioned.
    pub fn is_sanctioned(&self, address: &str, as_of: &str) -> Result<bool, CheckError> {
        check_date(as_of)?;
        Ok(normalize_evm_address(address)
            .is_some_and(|a| !self.in_force_sources(&a, as_of).is_empty()))
    }

    /// `profileSanctionStatus` (C50.1: one listed wallet blocks the profile).
    pub fn profile_status(
        &self,
        wallets: &[String],
        as_of: &str,
    ) -> Result<ProfileStatus, CheckError> {
        check_date(as_of)?;
        let unique: BTreeSet<String> = wallets
            .iter()
            .filter_map(|w| normalize_evm_address(w))
            .collect();
        let matched: Vec<Match> = unique
            .into_iter()
            .filter_map(|a| {
                let sources = self.in_force_sources(&a, as_of);
                (!sources.is_empty()).then_some(Match {
                    address: a,
                    sources,
                })
            })
            .collect();
        Ok(ProfileStatus {
            blocked: !matched.is_empty(),
            matched,
        })
    }

    /// `delegationCarriesRights` (C50.2, ruling R2): false when either
    /// side's profile is blocked; never blocks the counterparty itself.
    pub fn delegation_carries_rights(
        &self,
        from: &[String],
        to: &[String],
        as_of: &str,
    ) -> Result<bool, CheckError> {
        Ok(!self.profile_status(from, as_of)?.blocked && !self.profile_status(to, as_of)?.blocked)
    }

    /// `effectiveList`: removes the corrected listings, drops addresses left
    /// without any, recomputes the totals.
    pub fn effective(&self, corrections: &Corrections) -> List {
        let mut list = self.clone();
        for entry in &mut list.addresses {
            entry.listings.retain(|l| {
                !corrections.corrections.iter().any(|c| {
                    normalize_evm_address(&c.address).as_deref() == Some(entry.address.as_str())
                        && c.source == l.source
                        && c.entry_id == l.entry_id
                })
            });
        }
        list.addresses.retain(|e| !e.listings.is_empty());
        list.totals = Totals {
            addresses: list.addresses.len() as u64,
            listings: list.addresses.iter().map(|e| e.listings.len() as u64).sum(),
            sources: list.sources.len() as u64,
        };
        list
    }
}

/// One sanctioned wallet of a profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    pub address: String,
    pub sources: Vec<String>,
}

/// `profileSanctionStatus`'s result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileStatus {
    pub blocked: bool,
    pub matched: Vec<Match>,
}

/// One address-level correction (`6529.sanctions-corrections.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correction {
    pub address: String,
    pub source: String,
    pub entry_id: String,
    pub reason: String,
    pub case_ref: String,
    pub decided_on: String,
}

/// A corrections file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Corrections {
    pub schema: String,
    pub corrections: Vec<Correction>,
}

/// SHA-256.
pub fn sha256(data: &[u8]) -> B32 {
    Sha256::digest(data).into()
}

/// CIDv1, raw codec, sha2-256, base32 lower case: `b` + base32(01 55 12 20 || digest).
pub fn cid_v1_raw(digest: &B32) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut bytes = vec![0x01, 0x55, 0x12, 0x20];
    bytes.extend_from_slice(digest);
    let mut out = String::from("b");
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The pinned trust root's `sanctions` role (`6529.sanctions-keys.v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    pub threshold: usize,
    pub keys: Vec<Address>,
}

impl TrustRoot {
    /// Reads `keys.json`'s `sanctions` role (eip191-secp256k1 keys only).
    pub fn parse(keys_json: &str) -> Option<TrustRoot> {
        let v: serde_json::Value = serde_json::from_str(keys_json).ok()?;
        if v.get("schema")?.as_str()? != "6529.sanctions-keys.v1" {
            return None;
        }
        let role = v.get("roles")?.get("sanctions")?;
        let threshold = usize::try_from(role.get("threshold")?.as_u64()?)
            .ok()
            .filter(|t| *t >= 1)?;
        let keys = role
            .get("keys")?
            .as_array()?
            .iter()
            .map(|k| {
                (k.get("method")?.as_str()? == "eip191-secp256k1")
                    .then(|| eth::parse_address(k.get("keyid")?.as_str()?))
                    .flatten()
            })
            .collect::<Option<Vec<_>>>()?;
        (keys.len() >= threshold).then_some(TrustRoot { threshold, keys })
    }
}

/// Why a release was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    Malformed(&'static str),
    /// Fewer than `threshold` distinct pinned keys signed.
    Threshold {
        valid: usize,
        needed: usize,
    },
    PayloadMismatch(&'static str),
    /// Not newer than the release already held (rollback).
    Rollback {
        sequence: u64,
        held: u64,
    },
}

/// A verified release.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedRelease {
    pub sequence: u64,
    pub published_at: String,
    pub expires_at: String,
    /// `expires_at` has passed at `now_ms`: still used, reported as expired.
    pub expired: bool,
    pub payload_sha256: B32,
    pub cid: String,
    pub list: List,
}

/// The exact bytes each signature covers: the canonical form of `signed`.
pub fn signing_bytes(release_json: &str) -> Result<String, ReleaseError> {
    let v: serde_json::Value =
        serde_json::from_str(release_json).map_err(|_| ReleaseError::Malformed("json"))?;
    let signed = v.get("signed").ok_or(ReleaseError::Malformed("signed"))?;
    cjson::canonical_serde(signed, Mode::Strict)
        .map_err(|_| ReleaseError::Malformed("signed not canonicalizable"))
}

/// Verifies a release envelope and its payload, in the spec's order:
/// signatures against the pinned root, then the payload's size, sha256 and
/// CID, then the sequence against the one already held.
pub fn verify_release(
    release_json: &str,
    payload: &[u8],
    root: &TrustRoot,
    held_sequence: Option<u64>,
    now_ms: i64,
) -> Result<VerifiedRelease, ReleaseError> {
    use ReleaseError::{Malformed, PayloadMismatch};
    let v: serde_json::Value = serde_json::from_str(release_json).map_err(|_| Malformed("json"))?;
    let signed = v.get("signed").ok_or(Malformed("signed"))?;
    let message = signing_bytes(release_json)?;
    let str_field = |k: &str| signed.get(k).and_then(|x| x.as_str());
    if str_field("_type") != Some("6529.sanctions-list.release")
        || str_field("spec_version") != Some("1")
    {
        return Err(Malformed("type or spec version"));
    }
    // 1. Signatures.
    let mut signers = BTreeSet::new();
    for s in v
        .get("signatures")
        .and_then(|s| s.as_array())
        .ok_or(Malformed("signatures"))?
    {
        let (Some(keyid), Some("eip191-secp256k1"), Some(sig)) = (
            s.get("keyid")
                .and_then(|x| x.as_str())
                .and_then(eth::parse_address),
            s.get("method").and_then(|x| x.as_str()),
            s.get("sig").and_then(|x| x.as_str()).and_then(hex::decode),
        ) else {
            continue;
        };
        if root.keys.contains(&keyid)
            && eth::recover_personal(message.as_bytes(), &sig) == Some(keyid)
        {
            signers.insert(keyid);
        }
    }
    if signers.len() < root.threshold {
        return Err(ReleaseError::Threshold {
            valid: signers.len(),
            needed: root.threshold,
        });
    }
    // 2. Payload.
    let p = signed.get("payload").ok_or(Malformed("payload"))?;
    let digest = sha256(payload);
    let cid = cid_v1_raw(&digest);
    if p.get("bytes").and_then(|x| x.as_u64()) != Some(payload.len() as u64) {
        return Err(PayloadMismatch("bytes"));
    }
    if p.get("sha256").and_then(|x| x.as_str()) != Some(hex::encode(&digest).as_str()) {
        return Err(PayloadMismatch("sha256"));
    }
    if p.get("cid").and_then(|x| x.as_str()) != Some(cid.as_str()) {
        return Err(PayloadMismatch("cid"));
    }
    // 3. Sequence.
    let sequence = signed
        .get("sequence")
        .and_then(|x| x.as_u64())
        .ok_or(Malformed("sequence"))?;
    if let Some(held) = held_sequence.filter(|h| sequence <= *h) {
        return Err(ReleaseError::Rollback { sequence, held });
    }
    let expires_at = str_field("expires_at")
        .ok_or(Malformed("expires_at"))?
        .to_string();
    let expires_ms = crate::time::parse_iso_utc_ms(&expires_at).ok_or(Malformed("expires_at"))?;
    let list: List =
        serde_json::from_slice(payload).map_err(|_| Malformed("payload is not a list"))?;
    if list.schema != SCHEMA {
        return Err(Malformed("payload schema"));
    }
    Ok(VerifiedRelease {
        sequence,
        published_at: str_field("published_at").unwrap_or_default().to_string(),
        expires_at,
        expired: now_ms > expires_ms,
        payload_sha256: digest,
        cid,
        list,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cid_of_empty_file() {
        assert_eq!(
            cid_v1_raw(&sha256(b"")),
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
        );
    }

    #[test]
    fn es_trim() {
        assert_eq!(
            normalize_evm_address("\u{FEFF}0x0123456789abcdef0123456789abcdef01234567\u{3000}")
                .as_deref(),
            Some("0x0123456789abcdef0123456789abcdef01234567")
        );
        // U+0085 is Unicode white space but not ECMAScript white space.
        assert_eq!(
            normalize_evm_address("\u{85}0x0123456789abcdef0123456789abcdef01234567"),
            None
        );
    }
}
