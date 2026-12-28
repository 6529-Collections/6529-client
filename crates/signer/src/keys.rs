//! The signer's two keys. Neither has a getter for its secret: they sign
//! inside this module and are zeroized on drop.
//!
//! - The wallet key (secp256k1): signs sign-in messages and device grants,
//!   as an in-app wallet. External wallets (WalletConnect, hardware) are a
//!   later adapter behind the same decoding.
//! - The device key (Ed25519): signs interim events (D111) without prompts,
//!   under a grant the wallet signed.

use crate::keystore::{KeyStore, KeystoreError};
use client_codec::{Address, B32, eth};
use ed25519_dalek::Signer as _;
use std::fmt;
use zeroize::Zeroizing;

/// Keystore entry names.
pub const WALLET_ENTRY: &str = "wallet-secp256k1";
pub const DEVICE_ENTRY: &str = "device-ed25519";

fn random32() -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| KeystoreError(format!("OS randomness: {e}")))?;
    Ok(seed)
}

/// The secp256k1 wallet key.
pub struct WalletKey {
    key: k256::ecdsa::SigningKey,
    address: Address,
}

impl fmt::Debug for WalletKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletKey")
            .field("address", &eth::checksum(&self.address))
            .finish_non_exhaustive()
    }
}

impl WalletKey {
    fn from_secret(secret: &[u8]) -> Result<WalletKey, KeystoreError> {
        let key = k256::ecdsa::SigningKey::from_slice(secret).map_err(|_| {
            KeystoreError("stored wallet key is not a valid secp256k1 scalar".into())
        })?;
        let address = eth::address_of(key.verifying_key());
        Ok(WalletKey { key, address })
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// Signs a 32-byte prehash; `r || s || v` with `v` 27 or 28.
    pub fn sign_prehash(&self, digest: &B32) -> [u8; 65] {
        let (sig, recid) = self.key.sign_prehash_recoverable(digest);
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + recid.to_byte();
        out
    }

    /// EIP-191 `personal_sign`.
    pub fn sign_personal(&self, message: &[u8]) -> [u8; 65] {
        self.sign_prehash(&eth::eip191_hash(message))
    }
}

/// The Ed25519 device key.
pub struct DeviceKey {
    key: ed25519_dalek::SigningKey,
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKey")
            .field("public", &client_codec::hex::encode_0x(&self.public()))
            .finish_non_exhaustive()
    }
}

impl DeviceKey {
    fn from_secret(secret: &[u8]) -> Result<DeviceKey, KeystoreError> {
        let seed: [u8; 32] = secret
            .try_into()
            .map_err(|_| KeystoreError("stored device key is not 32 bytes".into()))?;
        let seed = Zeroizing::new(seed);
        Ok(DeviceKey {
            key: ed25519_dalek::SigningKey::from_bytes(&seed),
        })
    }

    /// The raw public key.
    pub fn public(&self) -> B32 {
        self.key.verifying_key().to_bytes()
    }

    /// Signs the raw bytes of an event id.
    pub fn sign_event_id(&self, event_id: &B32) -> [u8; 64] {
        self.key.sign(event_id).to_bytes()
    }
}

/// Both keys, loaded from the keystore.
#[derive(Debug)]
pub struct Keys {
    pub wallet: WalletKey,
    pub device: DeviceKey,
}

impl Keys {
    /// Loads both keys; `None` if either is absent.
    pub fn load(store: &dyn KeyStore) -> Result<Option<Keys>, KeystoreError> {
        let (Some(w), Some(d)) = (store.get(WALLET_ENTRY)?, store.get(DEVICE_ENTRY)?) else {
            return Ok(None);
        };
        Ok(Some(Keys {
            wallet: WalletKey::from_secret(&w)?,
            device: DeviceKey::from_secret(&d)?,
        }))
    }

    /// Loads both keys, creating whichever is absent from OS randomness.
    pub fn load_or_create(store: &dyn KeyStore) -> Result<Keys, KeystoreError> {
        if store.get(WALLET_ENTRY)?.is_none() {
            loop {
                let seed = random32()?;
                // A seed outside the curve order is astronomically rare; draw again.
                if k256::ecdsa::SigningKey::from_slice(seed.as_ref()).is_ok() {
                    store.put(WALLET_ENTRY, seed.as_ref())?;
                    break;
                }
            }
        }
        if store.get(DEVICE_ENTRY)?.is_none() {
            store.put(DEVICE_ENTRY, random32()?.as_ref())?;
        }
        Keys::load(store)?.ok_or_else(|| KeystoreError("keys vanished after creation".into()))
    }

    /// Test keys from fixed secrets (tests only; never real keys).
    #[doc(hidden)]
    pub fn from_test_secrets(wallet: &[u8; 32], device: &[u8; 32]) -> Keys {
        Keys {
            wallet: WalletKey::from_secret(wallet).expect("valid test scalar"),
            device: DeviceKey::from_secret(device).expect("32 bytes"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MemoryKeyStore;

    #[test]
    fn create_once_then_reload_the_same() {
        let store = MemoryKeyStore::default();
        assert!(Keys::load(&store).unwrap().is_none());
        let a = Keys::load_or_create(&store).unwrap();
        let b = Keys::load_or_create(&store).unwrap();
        assert_eq!(a.wallet.address(), b.wallet.address());
        assert_eq!(a.device.public(), b.device.public());
    }

    #[test]
    fn personal_sign_recovers() {
        let store = MemoryKeyStore::default();
        let k = Keys::load_or_create(&store).unwrap();
        let sig = k.wallet.sign_personal(b"hello");
        assert_eq!(
            eth::recover_personal(b"hello", &sig),
            Some(k.wallet.address())
        );
    }
}
