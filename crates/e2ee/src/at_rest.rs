//! Device state at rest: every stored record is sealed with AES-256-GCM
//! under one 32-byte state key per profile, and that key lives only in the
//! OS keystore (Windows: Credential Manager, DPAPI-protected per user;
//! macOS Keychain and the Linux Secret Service come later behind the same
//! `KeyStore` trait). The database file alone opens nothing.
//!
//! Sealed format version 1: `0x01 || nonce(12) || AES-256-GCM(key, nonce,
//! plaintext, aad)`, where the aad names the store format, the profile, the
//! table and the row key, so a sealed value cannot be moved to another row,
//! table or profile without failing authentication.

use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
use client_signer::keystore::{KeyStore, KeystoreError};
use std::fmt;
use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Serializes first-use key creation between threads of this process; the
/// lock file of [`StateKey::load_or_create_locked`] does it between
/// processes.
static CREATE: Mutex<()> = Mutex::new(());

/// The sealed-value format version (first byte).
pub const SEALED_FORMAT: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const AAD_PREFIX: &str = "6529-e2ee-store-v1";

/// The keystore entry that holds a profile's state key.
pub fn state_key_entry(profile_id: &str) -> String {
    format!("e2ee/{profile_id}/state-key")
}

/// A failure to seal or open a value. Carries no secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRestError {
    /// The keystore failed.
    Keystore(String),
    /// Authentication failed: the wrong key, a moved row or tampered bytes.
    Corrupt,
    /// The OS random generator failed.
    Random,
}

impl fmt::Display for AtRestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AtRestError::Keystore(e) => write!(f, "state key: {e}"),
            AtRestError::Corrupt => f.write_str("sealed state did not authenticate"),
            AtRestError::Random => f.write_str("no OS randomness"),
        }
    }
}

impl std::error::Error for AtRestError {}

impl From<KeystoreError> for AtRestError {
    fn from(e: KeystoreError) -> Self {
        AtRestError::Keystore(e.0)
    }
}

/// One profile's state key. Never printed, never written outside the
/// keystore.
pub struct StateKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    profile_id: String,
}

impl fmt::Debug for StateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateKey")
            .field("profile_id", &self.profile_id)
            .finish_non_exhaustive()
    }
}

impl StateKey {
    /// The profile's key from the keystore, created there on first use.
    ///
    /// Creation is exclusive within this process: callers wait for one
    /// another, so a second caller adopts the key the first one stored
    /// instead of overwriting it. Callers in other processes must also hold
    /// the same lock file: use [`StateKey::load_or_create_locked`] (as
    /// `E2eeStore::open_with_keystore` does).
    pub fn load_or_create(ks: &dyn KeyStore, profile_id: &str) -> Result<StateKey, AtRestError> {
        // A poisoned lock only means another thread panicked while holding
        // it; the keystore is the source of truth, so carry on.
        let _guard = CREATE.lock().unwrap_or_else(|e| e.into_inner());
        Self::load_or_create_unlocked(ks, profile_id)
    }

    /// [`StateKey::load_or_create`] under an exclusive lock on the file
    /// `lock` (created if absent), so that openers in different processes
    /// cannot race into creating two keys: the first creates and stores it,
    /// every later one finds and adopts it.
    pub fn load_or_create_locked(
        ks: &dyn KeyStore,
        profile_id: &str,
        lock: &Path,
    ) -> Result<StateKey, AtRestError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock)
            .map_err(|e| AtRestError::Keystore(format!("state key lock: {e}")))?;
        file.lock()
            .map_err(|e| AtRestError::Keystore(format!("state key lock: {e}")))?;
        // Released when `file` is dropped, after the key is stored or read.
        Self::load_or_create(ks, profile_id)
    }

    fn load_or_create_unlocked(
        ks: &dyn KeyStore,
        profile_id: &str,
    ) -> Result<StateKey, AtRestError> {
        let entry = state_key_entry(profile_id);
        if let Some(bytes) = ks.get(&entry)? {
            let key: [u8; KEY_LEN] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| AtRestError::Keystore("state key has the wrong length".into()))?;
            let key = Zeroizing::new(key);
            return Ok(StateKey {
                key,
                profile_id: profile_id.into(),
            });
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(key.as_mut()).map_err(|_| AtRestError::Random)?;
        ks.put(&entry, key.as_ref())?;
        // Read it back: a keystore that silently dropped the write would
        // otherwise leave state nobody can open after a restart.
        match ks.get(&entry)? {
            Some(b) if b.as_slice() == key.as_ref() => Ok(StateKey {
                key,
                profile_id: profile_id.into(),
            }),
            _ => Err(AtRestError::Keystore("state key did not persist".into())),
        }
    }

    /// A key held only in memory (tests and throwaway engines).
    pub fn ephemeral(profile_id: &str) -> Result<StateKey, AtRestError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(key.as_mut()).map_err(|_| AtRestError::Random)?;
        Ok(StateKey {
            key,
            profile_id: profile_id.into(),
        })
    }

    /// Removes the profile's key from the keystore: everything sealed under
    /// it becomes unreadable.
    pub fn destroy(ks: &dyn KeyStore, profile_id: &str) -> Result<(), AtRestError> {
        ks.delete(&state_key_entry(profile_id))?;
        Ok(())
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    fn aad(&self, table: &str, key: &str) -> String {
        format!("{AAD_PREFIX}|{}|{table}|{key}", self.profile_id)
    }

    /// Seals `plaintext` for row `key` of `table`.
    pub fn seal(&self, table: &str, key: &str, plaintext: &[u8]) -> Result<Vec<u8>, AtRestError> {
        let cipher =
            Aes256Gcm::new_from_slice(self.key.as_ref()).map_err(|_| AtRestError::Corrupt)?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| AtRestError::Random)?;
        let aad = self.aad(table, key);
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                AeadPayload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| AtRestError::Corrupt)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(SEALED_FORMAT);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Opens a value sealed for row `key` of `table`.
    pub fn open(
        &self,
        table: &str,
        key: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AtRestError> {
        if sealed.len() < 1 + NONCE_LEN || sealed[0] != SEALED_FORMAT {
            return Err(AtRestError::Corrupt);
        }
        let cipher =
            Aes256Gcm::new_from_slice(self.key.as_ref()).map_err(|_| AtRestError::Corrupt)?;
        let nonce: [u8; NONCE_LEN] = sealed[1..1 + NONCE_LEN]
            .try_into()
            .map_err(|_| AtRestError::Corrupt)?;
        let aad = self.aad(table, key);
        cipher
            .decrypt(
                &Nonce::from(nonce),
                AeadPayload {
                    msg: &sealed[1 + NONCE_LEN..],
                    aad: aad.as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| AtRestError::Corrupt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use client_signer::keystore::MemoryKeyStore;

    #[test]
    fn the_key_is_created_once_and_reused() {
        let ks = MemoryKeyStore::default();
        let a = StateKey::load_or_create(&ks, "p1").unwrap();
        let sealed = a.seal("groups", "g", b"secret").unwrap();
        let b = StateKey::load_or_create(&ks, "p1").unwrap();
        assert_eq!(
            b.open("groups", "g", &sealed).unwrap().as_slice(),
            b"secret"
        );
        // Another profile's key cannot open it.
        let c = StateKey::load_or_create(&ks, "p2").unwrap();
        assert_eq!(c.open("groups", "g", &sealed), Err(AtRestError::Corrupt));
    }

    /// A keystore that is slow to answer "absent", which widens the window
    /// in which two openers both see no key and both create one.
    struct SlowFirstUse {
        inner: MemoryKeyStore,
        puts: std::sync::atomic::AtomicU32,
    }

    impl KeyStore for SlowFirstUse {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
            let v = self.inner.get(name)?;
            if v.is_none() {
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
            Ok(v)
        }
        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeystoreError> {
            self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.put(name, secret)
        }
        fn delete(&self, name: &str) -> Result<(), KeystoreError> {
            self.inner.delete(name)
        }
    }

    /// Every opener ends up with the one stored key: a value sealed by any
    /// of them opens with any other's.
    fn assert_one_key(keys: &[StateKey]) {
        let sealed = keys[0].seal("t", "k", b"x").unwrap();
        for k in keys {
            assert_eq!(k.open("t", "k", &sealed).unwrap().as_slice(), b"x");
        }
    }

    fn race(n: usize, open: impl Fn() -> StateKey + Sync) -> Vec<StateKey> {
        let barrier = std::sync::Barrier::new(n);
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        open()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        })
    }

    #[test]
    fn first_use_creation_is_exclusive_between_threads() {
        let ks = SlowFirstUse {
            inner: MemoryKeyStore::default(),
            puts: Default::default(),
        };
        let keys = race(8, || StateKey::load_or_create(&ks, "p1").unwrap());
        assert_one_key(&keys);
        assert_eq!(ks.puts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Separate handles on one lock file stand in for separate processes:
    /// the file lock alone makes creation exclusive.
    #[test]
    fn first_use_creation_is_exclusive_across_lock_holders() {
        let dir = std::env::temp_dir().join(format!(
            "c6529-e2ee-keylock-{}",
            crate::payload::new_message_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("state.sqlite.lock");
        let ks = SlowFirstUse {
            inner: MemoryKeyStore::default(),
            puts: Default::default(),
        };
        let keys = race(8, || {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock)
                .unwrap();
            file.lock().unwrap();
            StateKey::load_or_create_unlocked(&ks, "p1").unwrap()
        });
        assert_one_key(&keys);
        assert_eq!(ks.puts.load(std::sync::atomic::Ordering::SeqCst), 1);
        let again = StateKey::load_or_create_locked(&ks, "p1", &lock).unwrap();
        assert_one_key(&[again, keys.into_iter().next().unwrap()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_sealed_value_is_bound_to_its_row_and_table() {
        let k = StateKey::ephemeral("p1").unwrap();
        let sealed = k.seal("groups", "g1", b"x").unwrap();
        assert_eq!(k.open("groups", "g2", &sealed), Err(AtRestError::Corrupt));
        assert_eq!(k.open("outbox", "g1", &sealed), Err(AtRestError::Corrupt));
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(k.open("groups", "g1", &tampered), Err(AtRestError::Corrupt));
        let mut wrong_version = sealed;
        wrong_version[0] = 2;
        assert_eq!(
            k.open("groups", "g1", &wrong_version),
            Err(AtRestError::Corrupt)
        );
    }

    #[test]
    fn seals_are_randomized() {
        let k = StateKey::ephemeral("p1").unwrap();
        assert_ne!(
            k.seal("t", "k", b"x").unwrap(),
            k.seal("t", "k", b"x").unwrap()
        );
    }

    #[test]
    fn destroying_the_key_makes_state_unreadable() {
        let ks = MemoryKeyStore::default();
        let sealed = StateKey::load_or_create(&ks, "p1")
            .unwrap()
            .seal("t", "k", b"x")
            .unwrap();
        StateKey::destroy(&ks, "p1").unwrap();
        let fresh = StateKey::load_or_create(&ks, "p1").unwrap();
        assert_eq!(fresh.open("t", "k", &sealed), Err(AtRestError::Corrupt));
    }

    #[test]
    fn debug_never_prints_the_key() {
        let k = StateKey::ephemeral("p1").unwrap();
        let shown = format!("{k:?}");
        assert!(shown.contains("p1") && !shown.contains("key:"));
    }

    /// Creates, reads and destroys one throwaway state key in the real
    /// Credential Manager of the user running the tests.
    #[cfg(windows)]
    #[test]
    fn credential_manager_holds_the_state_key() {
        use client_signer::keystore::CredentialManager;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let profile = format!(
            "test-{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let ks = CredentialManager::new("6529-client-test");
        let a = StateKey::load_or_create(&ks, &profile).unwrap();
        let sealed = a.seal("device", "device", b"state").unwrap();
        let b = StateKey::load_or_create(&ks, &profile).unwrap();
        assert_eq!(
            b.open("device", "device", &sealed).unwrap().as_slice(),
            b"state"
        );
        StateKey::destroy(&ks, &profile).unwrap();
        assert!(ks.get(&state_key_entry(&profile)).unwrap().is_none());
    }
}
