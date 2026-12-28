//! The signer protocol, version 1 (D160: the core talks to a separate signer
//! process over stdio; no TCP).
//!
//! Framing: a 4-byte big-endian length, then that many bytes of JSON. The
//! first frame from the parent is a [`Hello`] carrying a fresh 32-byte
//! session key. Every later frame is a [`Sealed`] envelope: the message as
//! JSON text, a strictly increasing sequence number per direction, and an
//! HMAC-SHA256 over a direction tag, the sequence and the text. A frame with
//! a bad MAC, a repeated or skipped sequence, or the wrong direction ends
//! the session.
//!
//! The pipes belong to the parent and child alone, so they are the primary
//! boundary; the MAC binds every frame to this session and its order, so
//! frames cannot be injected, replayed or reordered if the transport later
//! becomes a named pipe.

use crate::hex;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// The protocol version.
pub const VERSION: u32 = 1;
/// The largest frame either side accepts.
pub const MAX_FRAME: usize = 1 << 20;

const MAC_TAG: &[u8] = b"6529-signer-ipc-v1";

/// Which way a frame travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Parent to signer.
    Request,
    /// Signer to parent.
    Response,
}

impl Direction {
    fn tag(self) -> u8 {
        match self {
            Direction::Request => b'q',
            Direction::Response => b'r',
        }
    }
}

/// The parent's first frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub v: u32,
    /// 32 bytes, `0x` hex.
    pub session_key: String,
}

/// Every frame after the hello.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub v: u32,
    pub seq: u64,
    /// The message as JSON text, exactly the bytes the MAC covers.
    pub body: String,
    /// HMAC-SHA256, `0x` hex.
    pub mac: String,
}

fn mac_bytes(key: &[u8; 32], dir: Direction, seq: u64, body: &str) -> [u8; 32] {
    // A 32-byte key is always a valid HMAC key.
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(MAC_TAG);
    m.update(&[dir.tag()]);
    m.update(&seq.to_be_bytes());
    m.update(body.as_bytes());
    m.finalize().into_bytes().into()
}

impl Sealed {
    /// Seals `body` as frame `seq` in direction `dir`.
    pub fn seal(key: &[u8; 32], dir: Direction, seq: u64, body: String) -> Sealed {
        let mac = hex::encode_0x(&mac_bytes(key, dir, seq, &body));
        Sealed {
            v: VERSION,
            seq,
            body,
            mac,
        }
    }

    /// The body, if the version, sequence and MAC are right.
    pub fn open(&self, key: &[u8; 32], dir: Direction, expected_seq: u64) -> Option<&str> {
        if self.v != VERSION || self.seq != expected_seq {
            return None;
        }
        let given = hex::decode_fixed::<32>(&self.mac)?;
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).ok()?;
        m.update(MAC_TAG);
        m.update(&[dir.tag()]);
        m.update(&self.seq.to_be_bytes());
        m.update(self.body.as_bytes());
        // Constant-time comparison.
        m.verify_slice(&given).ok()?;
        Some(&self.body)
    }
}

/// What the parent asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// The public identity: wallet address and device keys.
    Identity,
    /// Creates the wallet and device keys in the keystore if absent.
    InitKeys,
    /// EIP-191 `personal_sign` of a sign-in message the signer can decode.
    SignMessage { message: String },
    /// An EIP-712 app device grant for this signer's own device key, built
    /// and rendered by the signer itself. `mls_device_key` (`0x` hex, 32
    /// bytes) also grants that end-to-end encryption key, on suite 0x004F:
    /// the combined grant that enrolls the core's MLS device with the same
    /// one signature.
    SignAppGrant {
        scopes: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mls_device_key: Option<String>,
        /// The suites the encryption key is granted for. Absent: a version-1
        /// grant on 0x004F. Present: a version-2 grant on this canonical set
        /// (D172).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mls_ciphersuites: Option<Vec<u16>>,
    },
    /// The wallet's revocation of a device grant this signer issued (R16
    /// M3): events of the grant past `seq_cutoff` or `revoked_at_ms` stop
    /// counting at relays and clients.
    SignGrantRevocation {
        /// The grant id, `0x` hex.
        grant_id: String,
        seq_cutoff: u64,
        revoked_at_ms: u64,
    },
    /// An interim event (D111) signed by the device key. The signer fills in
    /// the author, key, sequence and body commitment itself.
    SignEvent {
        kind: u16,
        wave: String,
        /// The grant id, `0x` hex.
        auth_ref: String,
        refs: Vec<String>,
        anchor: u64,
        claimed_time: u64,
        /// Canonical JSON of the request body, or none.
        body: Option<String>,
    },
    /// A raw digest. Always refused: blind signing.
    SignDigest { digest: String },
    /// Arbitrary EIP-712 typed data. Refused unless a decoder exists.
    SignTypedData { typed_data: String },
    /// An Ethereum transaction. Refused until a decoder and allowlist exist.
    SignTransaction { transaction: String },
    /// An Arweave format-2 data transaction (`tx`: the unsigned fields as
    /// JSON, `client_codec::arweave::DataTx`), for `network`. The signer
    /// decodes it, checks its allowlist and signs the signature data it
    /// computes itself, with its Arweave key (RSA-PSS).
    SignArweave { network: String, tx: String },
    /// The public half of the signer's Arweave key (its `owner` modulus and
    /// address), if it holds one.
    ArweaveIdentity,
    /// Loads a sanctions release; the signer verifies it against its own
    /// pinned trust root before using it.
    LoadSanctions { release: String, payload: String },
    /// Ends the session.
    Shutdown,
}

impl Request {
    /// The request's type as on the wire, for logs: never any of its contents.
    pub fn kind(&self) -> &'static str {
        match self {
            Request::Identity => "identity",
            Request::InitKeys => "init_keys",
            Request::SignMessage { .. } => "sign_message",
            Request::SignAppGrant { .. } => "sign_app_grant",
            Request::SignGrantRevocation { .. } => "sign_grant_revocation",
            Request::SignEvent { .. } => "sign_event",
            Request::SignDigest { .. } => "sign_digest",
            Request::SignTypedData { .. } => "sign_typed_data",
            Request::SignTransaction { .. } => "sign_transaction",
            Request::SignArweave { .. } => "sign_arweave",
            Request::ArweaveIdentity => "arweave_identity",
            Request::LoadSanctions { .. } => "load_sanctions",
            Request::Shutdown => "shutdown",
        }
    }
}

/// A plain-language description of what is being signed, for the person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub title: String,
    pub lines: Vec<String>,
}

/// Why the signer refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The request cannot be decoded into something a person could approve.
    BlindSigning,
    /// Decoded, but outside the allowlist (domain, audience, chain, scope, kind).
    NotAllowed,
    /// The request is inconsistent (wrong wallet, key, body hash, time).
    Invalid,
    /// The sequence would not increase (P33: never reuse a sequence number).
    SequenceReuse,
    /// The wallet is on the sanctions list.
    Sanctioned,
    /// No verified sanctions list has ever been loaded and policy fails closed.
    NoSanctionsList,
    /// The newest verified list is older than the policy's maximum age.
    StaleSanctionsList,
    /// The keys do not exist yet.
    NoKeys,
    /// The keystore failed.
    Keystore,
}

/// The signer's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Ready {
        version: String,
        protocol: u32,
    },
    Identity {
        /// EIP-55 address, or none before `InitKeys`.
        wallet: Option<String>,
        /// Ed25519 device key for signed messages, `0x` hex.
        device_key: Option<String>,
    },
    Signed {
        summary: Summary,
        /// `0x` hex: 65 bytes (wallet), 64 bytes (device key) or 512 bytes
        /// (Arweave key).
        signature: String,
        /// What was signed, as the parent needs it (the message, the grant
        /// JSON, or the event fields).
        signed: serde_json::Value,
    },
    Refused {
        reason: Refusal,
        /// What the request was decoded to, when it could be.
        summary: Option<Summary>,
        detail: String,
    },
    SanctionsLoaded {
        sequence: u64,
        expired: bool,
    },
    /// The signer's Arweave key, public half only.
    ArweaveIdentity {
        /// The RSA modulus (a transaction's `owner`), base64url.
        owner: String,
        /// `b64url(sha256(owner))`.
        address: String,
    },
    Done,
}

/// Reads one length-prefixed frame; `Ok(None)` at a clean end of stream.
pub fn read_frame<R: std::io::Read>(r: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Writes one length-prefixed frame and flushes.
pub fn write_frame<W: std::io::Write>(w: &mut W, bytes: &[u8]) -> std::io::Result<()> {
    if bytes.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())?;
    w.write_all(bytes)?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh session key: tests use no fixed key values.
    fn random_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS randomness");
        key
    }

    #[test]
    fn app_grant_requests_without_an_mls_key_keep_their_shape() {
        let old = r#"{"type":"sign_app_grant","scopes":["post"]}"#;
        let r: Request = serde_json::from_str(old).unwrap();
        assert_eq!(
            r,
            Request::SignAppGrant {
                scopes: vec!["post".into()],
                mls_device_key: None,
                mls_ciphersuites: None,
            }
        );
        assert_eq!(serde_json::to_string(&r).unwrap(), old);
        let v2 = r#"{"type":"sign_app_grant","scopes":["post"],"mls_device_key":"0x01","mls_ciphersuites":[78]}"#;
        let r: Request = serde_json::from_str(v2).unwrap();
        assert_eq!(serde_json::to_string(&r).unwrap(), v2);
    }

    #[test]
    fn request_kind_is_the_wire_type() {
        let s = || String::from("x");
        for r in [
            Request::Identity,
            Request::InitKeys,
            Request::SignMessage { message: s() },
            Request::SignAppGrant {
                scopes: vec![],
                mls_device_key: None,
                mls_ciphersuites: None,
            },
            Request::SignEvent {
                kind: 1,
                wave: s(),
                auth_ref: s(),
                refs: vec![],
                anchor: 0,
                claimed_time: 0,
                body: None,
            },
            Request::SignDigest { digest: s() },
            Request::SignTypedData { typed_data: s() },
            Request::SignTransaction { transaction: s() },
            Request::SignArweave {
                network: s(),
                tx: s(),
            },
            Request::ArweaveIdentity,
            Request::LoadSanctions {
                release: s(),
                payload: s(),
            },
            Request::Shutdown,
        ] {
            assert_eq!(serde_json::to_value(&r).unwrap()["type"], r.kind());
        }
        // The message first: the kind still comes from the variant.
        let r: Request =
            serde_json::from_str(r#"{"message":"secret text","type":"sign_message"}"#).unwrap();
        assert_eq!(r.kind(), "sign_message");
    }

    #[test]
    fn seal_and_open() {
        let key = random_key();
        let f = Sealed::seal(
            &key,
            Direction::Request,
            1,
            "{\"type\":\"identity\"}".into(),
        );
        assert_eq!(
            f.open(&key, Direction::Request, 1),
            Some("{\"type\":\"identity\"}")
        );
        assert_eq!(f.open(&key, Direction::Request, 2), None, "replay or skip");
        assert_eq!(f.open(&key, Direction::Response, 1), None, "reflected");
        assert_eq!(
            f.open(&random_key(), Direction::Request, 1),
            None,
            "other session"
        );
        let mut tampered = f.clone();
        tampered.body = "{\"type\":\"init_keys\"}".into();
        assert_eq!(tampered.open(&key, Direction::Request, 1), None);
    }

    #[test]
    fn request_wire_form_is_stable() {
        let r = Request::SignDigest {
            digest: "0x00".into(),
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            "{\"type\":\"sign_digest\",\"digest\":\"0x00\"}"
        );
    }
}
