//! The Arweave key: RSA-4096, signing format-2 transactions with RSA-PSS
//! (SHA-256, salt 32 bytes) through `ring`, which runs the private-key
//! operation in constant time. Like the other keys it has no getter for its
//! secret.
//!
//! **No real Arweave key is held yet.** Which key publishes, who funds it
//! and where it is stored is the owner's decision (P48 MG8). Until then the
//! signer takes only a throwaway test key, given for one run in the
//! environment, and only for the local emulator (arlocal); see `main.rs`.

use client_codec::arweave::{address_of, b64url_decode};
use ring::rsa::{KeyPair, KeyPairComponents, PublicKeyComponents};
use std::fmt;
use zeroize::Zeroizing;

/// Arweave keys are 4,096 bits.
pub const MODULUS_BYTES: usize = 512;

/// An Arweave RSA key.
pub struct ArweaveKey {
    pair: KeyPair,
    owner: Vec<u8>,
}

impl fmt::Debug for ArweaveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArweaveKey")
            .field("address", &self.address())
            .finish_non_exhaustive()
    }
}

/// Why a key was not accepted (never includes key material).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyError(pub &'static str);

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "arweave key: {}", self.0)
    }
}

impl std::error::Error for KeyError {}

impl ArweaveKey {
    /// Loads an Arweave wallet in its JWK form (`kty`, `n`, `e`, `d`, `p`,
    /// `q`, `dp`, `dq`, `qi`). The key must be RSA-4096 with e = 65537.
    pub fn from_jwk(jwk: &str) -> Result<ArweaveKey, KeyError> {
        let v: serde_json::Value = serde_json::from_str(jwk).map_err(|_| KeyError("not a JWK"))?;
        if v["kty"].as_str() != Some("RSA") {
            return Err(KeyError("not an RSA key"));
        }
        let part = |k: &'static str| -> Result<Zeroizing<Vec<u8>>, KeyError> {
            v[k].as_str()
                .and_then(b64url_decode)
                .map(Zeroizing::new)
                .ok_or(KeyError("a JWK component is missing or malformed"))
        };
        let (n, e) = (part("n")?, part("e")?);
        if n.len() != MODULUS_BYTES || n[0] & 0x80 == 0 {
            return Err(KeyError("the modulus is not 4096 bits"));
        }
        if e.as_slice() != [1, 0, 1] {
            return Err(KeyError("the public exponent is not 65537"));
        }
        let (d, p, q) = (part("d")?, part("p")?, part("q")?);
        let (dp, dq, qi) = (part("dp")?, part("dq")?, part("qi")?);
        let pair = KeyPair::from_components(&KeyPairComponents {
            public_key: PublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            },
            d: d.as_slice(),
            p: p.as_slice(),
            q: q.as_slice(),
            dP: dp.as_slice(),
            dQ: dq.as_slice(),
            qInv: qi.as_slice(),
        })
        .map_err(|_| KeyError("the key's components are inconsistent"))?;
        Ok(ArweaveKey {
            pair,
            owner: n.to_vec(),
        })
    }

    /// The transaction `owner` field: the modulus.
    pub fn owner(&self) -> &[u8] {
        &self.owner
    }

    /// The Arweave address: `b64url(sha256(owner))`.
    pub fn address(&self) -> String {
        address_of(&self.owner)
    }

    /// RSA-PSS (SHA-256, MGF1-SHA-256, salt 32) over `message`, which is a
    /// transaction's signature data. Private to the crate: only the server
    /// calls it, after decoding and allowing the transaction.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let rng = ring::rand::SystemRandom::new();
        let mut sig = vec![0u8; self.pair.public().modulus_len()];
        self.pair
            .sign(&ring::signature::RSA_PSS_SHA256, &rng, message, &mut sig)
            .map_err(|_| KeyError("signing failed"))?;
        Ok(sig)
    }
}
