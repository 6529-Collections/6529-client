//! The engine's local state (contract 8.7, the web's `lib/e2ee/storage.ts`):
//! SQLite, one file per profile, every record sealed under the profile's
//! state key (`at_rest`). Schema version [`SCHEMA_VERSION`].
//!
//! - **Atomic checkpoints.** A [`Batch`] lands in one transaction: the MLS
//!   state and the group records and messages derived from it are never
//!   split by a crash.
//! - **Compare-and-swap.** Every write names the state version it was
//!   derived from. Another engine on the same profile (another process)
//!   that wrote first makes the write fail with [`StoreError::Conflict`]
//!   instead of putting older state over newer state, which would bring
//!   deleted epoch secrets back to disk. The version survives a clear.
//! - **What is plaintext.** Contents, members, names, grants, keys and MLS
//!   state are sealed. The columns that index and order rows are not:
//!   - `meta`: the schema version, the profile id and the state version;
//!   - `sealed`: the fixed names of its rows (`device`, `wasm`, `check`,
//!     `aux:backup`);
//!   - `groups`: group ids;
//!   - `messages`: group id, message id, log seq, whether the message is
//!     still pending, its order key (the seq, or the sender's clock while
//!     pending), and whether it is a message or a notice. Notice and
//!     placeholder ids carry the seq of their log entry;
//!   - `outbox`: item id, group id and creation time.
//!
//!   The size of every sealed value and the number of rows are visible
//!   too. Pending flags, send times, notices and outbox times are local
//!   facts the delivery service does not have.

use crate::at_rest::{AtRestError, StateKey};
use crate::records::{StoredDevice, StoredGroup, StoredMessage, StoredOutboxItem, history_key};
use client_signer::keystore::KeyStore;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

/// The store's schema version.
pub const SCHEMA_VERSION: i64 = 1;

/// A store failure.
#[derive(Debug)]
pub enum StoreError {
    /// Another engine wrote this profile's state after this one loaded it.
    Conflict,
    /// The file belongs to another profile, or its key is not this one.
    WrongKey,
    /// A record did not authenticate or parse.
    Corrupt(String),
    /// The database failed.
    Db(String),
    /// The state key could not be used.
    Key(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Conflict => f.write_str("E2EE_STATE_CONFLICT"),
            StoreError::WrongKey => {
                f.write_str("the state file does not open with this profile's key")
            }
            StoreError::Corrupt(e) => write!(f, "corrupt state: {e}"),
            StoreError::Db(e) => write!(f, "state store: {e}"),
            StoreError::Key(e) => write!(f, "state key: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Db(e.to_string())
    }
}

impl From<AtRestError> for StoreError {
    fn from(e: AtRestError) -> Self {
        match e {
            AtRestError::Corrupt => StoreError::Corrupt("authentication failed".into()),
            other => StoreError::Key(other.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Writes applied atomically (the web's `E2eeStorageBatch`).
#[derive(Default)]
pub struct Batch {
    /// Compare-and-swap on the persisted state version: applied only if the
    /// stored version equals it, which then becomes `+1`. `None` skips the
    /// check and keeps the version (the web's sign-in key adoption).
    pub expected_version: Option<u64>,
    pub device: Option<StoredDevice>,
    pub wasm_state: Option<Zeroizing<Vec<u8>>>,
    pub groups: Vec<StoredGroup>,
    pub delete_groups: Vec<String>,
    pub messages: Vec<StoredMessage>,
    pub delete_messages: Vec<(String, String)>,
    pub outbox: Vec<StoredOutboxItem>,
    pub delete_outbox: Vec<String>,
}

impl fmt::Debug for Batch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Batch")
            .field("expected_version", &self.expected_version)
            .field("device", &self.device.is_some())
            .field("wasm_state", &self.wasm_state.as_ref().map(|s| s.len()))
            .field("groups", &self.groups.len())
            .field("messages", &self.messages.len())
            .field("outbox", &self.outbox.len())
            .finish_non_exhaustive()
    }
}

/// The encrypted store of one profile.
pub struct E2eeStore {
    conn: Connection,
    key: StateKey,
}

impl fmt::Debug for E2eeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eeStore")
            .field("profile_id", &self.key.profile_id())
            .finish_non_exhaustive()
    }
}

const T_DEVICE: &str = "device";
const T_WASM: &str = "wasm";
const T_GROUPS: &str = "groups";
const T_MESSAGES: &str = "messages";
const T_OUTBOX: &str = "outbox";
const T_CHECK: &str = "check";
const CHECK_PLAINTEXT: &[u8] = b"6529-e2ee-store";

fn message_row_key(g: &str, id: &str) -> String {
    format!("{g}|{id}")
}

impl E2eeStore {
    /// Opens (or creates) the profile's store at `path`. Opening holds an
    /// exclusive lock on `<path>.lock` (see [`E2eeStore::open_with_keystore`]),
    /// so openers in other processes wait while a new file is set up.
    pub fn open(path: &Path, key: StateKey) -> Result<E2eeStore> {
        let _lock = Self::lock(path)?;
        Self::init(Connection::open(path)?, key)
    }

    /// Opens (or creates) the profile's store at `path` with its state key
    /// from the OS keystore, creating the key on first use. The key and the
    /// new file are created under an exclusive lock on `<path>.lock`, so
    /// two processes opening the same profile cannot create two keys: one
    /// creates the key and the file, the other adopts both.
    pub fn open_with_keystore(
        path: &Path,
        ks: &dyn KeyStore,
        profile_id: &str,
    ) -> Result<E2eeStore> {
        let _lock = Self::lock(path)?;
        let key = StateKey::load_or_create(ks, profile_id)?;
        Self::init(Connection::open(path)?, key)
    }

    /// The exclusive lock on `<path>.lock`, held while a store is opened;
    /// released when the returned file is dropped.
    fn lock(path: &Path) -> Result<std::fs::File> {
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(std::path::PathBuf::from(name))
            .map_err(|e| StoreError::Key(format!("state lock: {e}")))?;
        file.lock()
            .map_err(|e| StoreError::Key(format!("state lock: {e}")))?;
        Ok(file)
    }

    /// A store in memory (tests and throwaway engines).
    pub fn in_memory(key: StateKey) -> Result<E2eeStore> {
        Self::init(Connection::open_in_memory()?, key)
    }

    fn init(mut conn: Connection, key: StateKey) -> Result<E2eeStore> {
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS sealed (k TEXT PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS groups (g TEXT PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS messages (
               g TEXT NOT NULL, id TEXT NOT NULL,
               pending INTEGER NOT NULL, ord INTEGER NOT NULL, kind INTEGER NOT NULL,
               seq INTEGER NOT NULL, v BLOB NOT NULL,
               PRIMARY KEY (g, id));
             CREATE INDEX IF NOT EXISTS messages_order ON messages (g, pending, ord, kind, id);
             CREATE TABLE IF NOT EXISTS outbox (
               id TEXT PRIMARY KEY, g TEXT NOT NULL, created_at INTEGER NOT NULL, v BLOB NOT NULL);",
        )?;
        Self::check_identity(&mut conn, &key)?;
        Ok(E2eeStore { conn, key })
    }

    /// The file must belong to this profile and open with this key. A new
    /// file is stamped inside one IMMEDIATE transaction, so two openers of a
    /// new file cannot both stamp it: the second waits, then finds the
    /// first's stamp and checks it.
    fn check_identity(conn: &mut Connection, key: &StateKey) -> Result<()> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let schema: Option<i64> = tx
            .query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))
            .optional()?;
        match schema {
            None => {
                let check = key.seal("meta", T_CHECK, CHECK_PLAINTEXT)?;
                tx.execute(
                    "INSERT INTO meta (k, v) VALUES ('schema', ?1), ('profile', ?2), ('state_version', 0)",
                    params![SCHEMA_VERSION, key.profile_id()],
                )?;
                tx.execute(
                    "INSERT INTO sealed (k, v) VALUES (?1, ?2)",
                    params![T_CHECK, check],
                )?;
                tx.commit()?;
                Ok(())
            }
            Some(SCHEMA_VERSION) => {
                let profile: Option<String> = tx
                    .query_row("SELECT v FROM meta WHERE k = 'profile'", [], |r| r.get(0))
                    .optional()?;
                if profile.as_deref() != Some(key.profile_id()) {
                    return Err(StoreError::WrongKey);
                }
                let check: Option<Vec<u8>> = tx
                    .query_row("SELECT v FROM sealed WHERE k = ?1", [T_CHECK], |r| r.get(0))
                    .optional()?;
                match check.map(|c| key.open("meta", T_CHECK, &c)) {
                    Some(Ok(p)) if p.as_slice() == CHECK_PLAINTEXT => Ok(()),
                    _ => Err(StoreError::WrongKey),
                }
            }
            Some(other) => Err(StoreError::Corrupt(format!(
                "unknown schema version {other}"
            ))),
        }
    }

    fn meta_int(&self, k: &str) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
            .optional()?)
    }

    pub fn profile_id(&self) -> &str {
        self.key.profile_id()
    }

    fn seal_json<T: Serialize>(&self, table: &str, key: &str, value: &T) -> Result<Vec<u8>> {
        let json = Zeroizing::new(
            serde_json::to_vec(value).map_err(|e| StoreError::Corrupt(e.to_string()))?,
        );
        Ok(self.key.seal(table, key, &json)?)
    }

    fn open_json<T: DeserializeOwned>(&self, table: &str, key: &str, sealed: &[u8]) -> Result<T> {
        let json = self.key.open(table, key, sealed)?;
        serde_json::from_slice(&json).map_err(|e| StoreError::Corrupt(format!("{table}: {e}")))
    }

    /// Monotonic version of the persisted state (0 when never written).
    pub fn state_version(&self) -> Result<u64> {
        Ok(self.meta_int("state_version")?.unwrap_or(0).max(0) as u64)
    }

    pub fn device(&self) -> Result<Option<StoredDevice>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT v FROM sealed WHERE k = ?1", [T_DEVICE], |r| {
                r.get(0)
            })
            .optional()?;
        row.map(|v| self.open_json(T_DEVICE, T_DEVICE, &v))
            .transpose()
    }

    /// The MLS device state (`6529MLS1`), as last checkpointed.
    pub fn wasm_state(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT v FROM sealed WHERE k = ?1", [T_WASM], |r| r.get(0))
            .optional()?;
        Ok(row.map(|v| self.key.open(T_WASM, T_WASM, &v)).transpose()?)
    }

    pub fn groups(&self) -> Result<Vec<StoredGroup>> {
        let mut stmt = self.conn.prepare("SELECT g, v FROM groups ORDER BY g")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (g, v) = row?;
            out.push(self.open_json(T_GROUPS, &g, &v)?);
        }
        Ok(out)
    }

    /// Every message of `g` in history order (`records::history_key`).
    pub fn messages(&self, g: &str) -> Result<Vec<StoredMessage>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, v FROM messages WHERE g = ?1 ORDER BY pending, ord, kind, id")?;
        let rows = stmt.query_map([g], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            out.push(self.open_json(T_MESSAGES, &message_row_key(g, &id), &v)?);
        }
        Ok(out)
    }

    pub fn message(&self, g: &str, id: &str) -> Result<Option<StoredMessage>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT v FROM messages WHERE g = ?1 AND id = ?2",
                params![g, id],
                |r| r.get(0),
            )
            .optional()?;
        row.map(|v| self.open_json(T_MESSAGES, &message_row_key(g, id), &v))
            .transpose()
    }

    /// The last sequenced (not pending) entry of `g` in history order.
    pub fn last_sequenced(&self, g: &str) -> Result<Option<StoredMessage>> {
        let row: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT id, v FROM messages WHERE g = ?1 AND pending = 0
                 ORDER BY ord DESC, kind DESC, id DESC LIMIT 1",
                [g],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(id, v)| self.open_json(T_MESSAGES, &message_row_key(g, &id), &v))
            .transpose()
    }

    /// The highest sequenced message seq of `g` (0 when none).
    pub fn max_seq(&self, g: &str) -> Result<u64> {
        let max: Option<i64> = self.conn.query_row(
            "SELECT MAX(seq) FROM messages WHERE g = ?1 AND pending = 0",
            [g],
            |r| r.get(0),
        )?;
        Ok(max.unwrap_or(0).max(0) as u64)
    }

    pub fn outbox(&self) -> Result<Vec<StoredOutboxItem>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, v FROM outbox ORDER BY created_at, id")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            out.push(self.open_json(T_OUTBOX, &id, &v)?);
        }
        Ok(out)
    }

    /// Applies `batch` atomically (one transaction), with the CAS of
    /// `expected_version`.
    pub fn write_batch(&mut self, batch: &Batch) -> Result<()> {
        // Seal outside the transaction (keeps the write lock short).
        let device = batch
            .device
            .as_ref()
            .map(|d| self.seal_json(T_DEVICE, T_DEVICE, d))
            .transpose()?;
        let wasm = batch
            .wasm_state
            .as_ref()
            .map(|s| self.key.seal(T_WASM, T_WASM, s))
            .transpose()?;
        let mut groups = Vec::with_capacity(batch.groups.len());
        for g in &batch.groups {
            groups.push((g.g.clone(), self.seal_json(T_GROUPS, &g.g, g)?));
        }
        let mut messages = Vec::with_capacity(batch.messages.len());
        for m in &batch.messages {
            let sealed = self.seal_json(T_MESSAGES, &message_row_key(&m.g, &m.id), m)?;
            messages.push((m, sealed));
        }
        let mut outbox = Vec::with_capacity(batch.outbox.len());
        for o in &batch.outbox {
            outbox.push((o, self.seal_json(T_OUTBOX, &o.id, o)?));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 = tx
            .query_row("SELECT v FROM meta WHERE k = 'state_version'", [], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(0);
        if let Some(expected) = batch.expected_version
            && i64::try_from(expected).ok() != Some(current)
        {
            return Err(StoreError::Conflict);
        }
        if let Some(v) = device {
            tx.execute(
                "INSERT OR REPLACE INTO sealed (k, v) VALUES (?1, ?2)",
                params![T_DEVICE, v],
            )?;
        }
        if let Some(v) = wasm {
            tx.execute(
                "INSERT OR REPLACE INTO sealed (k, v) VALUES (?1, ?2)",
                params![T_WASM, v],
            )?;
        }
        for g in &batch.delete_groups {
            tx.execute("DELETE FROM groups WHERE g = ?1", [g])?;
            tx.execute("DELETE FROM messages WHERE g = ?1", [g])?;
            tx.execute("DELETE FROM outbox WHERE g = ?1", [g])?;
        }
        for (g, v) in &groups {
            tx.execute(
                "INSERT OR REPLACE INTO groups (g, v) VALUES (?1, ?2)",
                params![g, v],
            )?;
        }
        for (m, v) in &messages {
            let (pending, ord, kind, _) = history_key(m);
            tx.execute(
                "INSERT OR REPLACE INTO messages (g, id, pending, ord, kind, seq, v)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    m.g,
                    m.id,
                    pending,
                    ord,
                    kind,
                    i64::try_from(m.seq).unwrap_or(i64::MAX),
                    v
                ],
            )?;
        }
        for (g, id) in &batch.delete_messages {
            tx.execute(
                "DELETE FROM messages WHERE g = ?1 AND id = ?2",
                params![g, id],
            )?;
        }
        for (o, v) in &outbox {
            tx.execute(
                "INSERT OR REPLACE INTO outbox (id, g, created_at, v) VALUES (?1, ?2, ?3, ?4)",
                params![o.id, o.g, o.created_at, v],
            )?;
        }
        for id in &batch.delete_outbox {
            tx.execute("DELETE FROM outbox WHERE id = ?1", [id])?;
        }
        if batch.expected_version.is_some() {
            tx.execute(
                "UPDATE meta SET v = ?1 WHERE k = 'state_version'",
                [current + 1],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Moves this profile off a device whose grant no longer admits the
    /// current suite (D172), in one compare-and-swap: the device record, its
    /// MLS state, the outbox and the backup state go; `groups` (now
    /// superseded) and `messages` are written; the pending local echoes in
    /// `delete_messages` go; every other group and message stays; the move
    /// itself is recorded for `Engine::upgrade`.
    pub fn supersede_device(
        &mut self,
        expected_version: u64,
        groups: &[StoredGroup],
        messages: &[StoredMessage],
        delete_messages: &[(String, String)],
        record: &crate::records::SuiteMove,
    ) -> Result<()> {
        let mut sealed = Vec::with_capacity(groups.len());
        for g in groups {
            sealed.push((g.g.clone(), self.seal_json(T_GROUPS, &g.g, g)?));
        }
        let mut sealed_messages = Vec::with_capacity(messages.len());
        for m in messages {
            let v = self.seal_json(T_MESSAGES, &message_row_key(&m.g, &m.id), m)?;
            sealed_messages.push((m, v));
        }
        let move_key = "aux:suite-move".to_string();
        let move_sealed = self.seal_json("aux", &move_key, record)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 = tx
            .query_row("SELECT v FROM meta WHERE k = 'state_version'", [], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(0);
        if i64::try_from(expected_version).ok() != Some(current) {
            return Err(StoreError::Conflict);
        }
        for k in [T_DEVICE, T_WASM, "aux:backup"] {
            tx.execute("DELETE FROM sealed WHERE k = ?1", [k])?;
        }
        tx.execute("DELETE FROM outbox", [])?;
        for (g, v) in &sealed {
            tx.execute(
                "INSERT OR REPLACE INTO groups (g, v) VALUES (?1, ?2)",
                params![g, v],
            )?;
        }
        for (m, v) in &sealed_messages {
            let (pending, ord, kind, _) = history_key(m);
            tx.execute(
                "INSERT OR REPLACE INTO messages (g, id, pending, ord, kind, seq, v)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    m.g,
                    m.id,
                    pending,
                    ord,
                    kind,
                    i64::try_from(m.seq).unwrap_or(i64::MAX),
                    v
                ],
            )?;
        }
        for (g, id) in delete_messages {
            tx.execute(
                "DELETE FROM messages WHERE g = ?1 AND id = ?2",
                params![g, id],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO sealed (k, v) VALUES (?1, ?2)",
            params![move_key, move_sealed],
        )?;
        tx.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'state_version'",
            [current + 1],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes the profile's records. The state version survives and goes
    /// up by one, so an engine that loaded the old state cannot write it
    /// back. With `expected_version`, the clear is a compare-and-swap.
    pub fn clear_profile(&mut self, expected_version: Option<u64>) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 = tx
            .query_row("SELECT v FROM meta WHERE k = 'state_version'", [], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(0);
        if let Some(expected) = expected_version
            && i64::try_from(expected).ok() != Some(current)
        {
            return Err(StoreError::Conflict);
        }
        tx.execute("DELETE FROM sealed WHERE k <> ?1", [T_CHECK])?;
        tx.execute_batch("DELETE FROM groups; DELETE FROM messages; DELETE FROM outbox;")?;
        tx.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'state_version'",
            [current + 1],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// A small sealed value outside the engine's batches (the backup
    /// module's local state). `None` deletes it.
    pub fn put_aux<T: Serialize>(&mut self, name: &str, value: Option<&T>) -> Result<()> {
        let key = format!("aux:{name}");
        match value {
            Some(v) => {
                let sealed = self.seal_json("aux", &key, v)?;
                self.conn.execute(
                    "INSERT OR REPLACE INTO sealed (k, v) VALUES (?1, ?2)",
                    params![key, sealed],
                )?;
            }
            None => {
                self.conn
                    .execute("DELETE FROM sealed WHERE k = ?1", [key])?;
            }
        }
        Ok(())
    }

    pub fn get_aux<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let key = format!("aux:{name}");
        let row: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT v FROM sealed WHERE k = ?1", [&key], |r| r.get(0))
            .optional()?;
        row.map(|v| self.open_json("aux", &key, &v)).transpose()
    }

    /// Every stored blob, for tests that check nothing is plaintext.
    #[cfg(test)]
    fn all_blobs(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for sql in [
            "SELECT v FROM sealed",
            "SELECT v FROM groups",
            "SELECT v FROM messages",
            "SELECT v FROM outbox",
        ] {
            let mut stmt = self.conn.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap();
            out.extend(rows.map(|r| r.unwrap()));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::{Payload, PayloadBody};
    use crate::records::*;
    use client_signer::keystore::MemoryKeyStore;
    use std::collections::BTreeMap;

    const P: &str = "profile-1";
    const G: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

    fn device() -> StoredDevice {
        StoredDevice {
            profile_id: P.into(),
            device_key: format!("0x{}", "ab".repeat(32)),
            wallet: format!("0x{}", "cd".repeat(20)),
            grant: DeviceGrant {
                version: 1,
                ciphersuites: vec![],
                wallet: format!("0x{}", "cd".repeat(20)),
                device_key: format!("0x{}", "ab".repeat(32)),
                ciphersuite: E2EE_CIPHERSUITE_AES128,
                issued_at: 1_700_000_000,
                expires_at: 1_715_552_000,
                origin: "6529 Desktop".into(),
            },
            grant_id: format!("0x{}", "ef".repeat(32)),
            wallet_signature: "0x00".into(),
            registered: true,
            login_grant_id: Some(format!("0x{}", "ef".repeat(32))),
            provisioned: true,
            label: "Desktop".into(),
            platform: Platform::Desktop,
            created_at: 1,
            last_resort_at: None,
            trust: None,
        }
    }

    fn group() -> StoredGroup {
        StoredGroup {
            g: G.into(),
            status: GroupStatus::Active,
            metadata: GroupMetadata {
                v: 1,
                g: G.into(),
                kind: ConversationKind::Group,
                name: Some("secret group name".into()),
                admins: vec![P.into()],
                created_by: P.into(),
                history: "from_join".into(),
            },
            cursor: 3,
            epoch: 2,
            epoch_fp: "00".into(),
            epoch_fps: BTreeMap::new(),
            commit_key: "0x00".into(),
            members: vec![],
            split_view: false,
            invalid_reason: None,
            delayed: false,
            leaving: vec![],
            bad_grants: vec![],
            activity: BTreeMap::new(),
            last_self_update_at: 0,
            self_update_requested: false,
            roster_check_needed: false,
            sent_seqs: vec![],
            sent_changes: BTreeMap::new(),
            settled: BTreeMap::new(),
            read_seq: 0,
            created_at: 0,
            joined_at: 0,
            updated_at: 0,
            pending_commit: None,
            ciphersuite: 0x004f,
            successor: None,
            predecessor: None,
        }
    }

    #[test]
    fn a_group_record_without_the_newer_fields_still_opens() {
        let old = serde_json::to_value(group()).unwrap();
        assert!(old.get("sentChanges").is_none());
        assert!(old.get("settled").is_none());
        assert_eq!(serde_json::from_value::<StoredGroup>(old).unwrap(), group());
    }

    fn message(id: &str, seq: u64, text: &str) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            g: G.into(),
            seq,
            kind: MessageKind::Message,
            sender_profile_id: Some("p2".into()),
            sender_device_key: None,
            ts: 10,
            server_ts: 10,
            text: text.into(),
            mentions: vec![],
            reply: None,
            attachments: vec![],
            edited_at: None,
            deleted: false,
            reactions: BTreeMap::new(),
            sig_ok: true,
            undecryptable: false,
            pending: false,
            notice: None,
            epoch: Some(2),
            body: None,
            sig: None,
            latest_edit: None,
            imported: None,
        }
    }

    fn store() -> E2eeStore {
        E2eeStore::in_memory(StateKey::ephemeral(P).unwrap()).unwrap()
    }

    #[test]
    fn a_checkpoint_lands_whole_and_reads_back() {
        let mut s = store();
        assert_eq!(s.state_version().unwrap(), 0);
        let item = StoredOutboxItem {
            id: "o1".into(),
            g: G.into(),
            payload: Payload {
                id: "00112233445566778899aabbccddeeff".into(),
                ts: 1,
                body: PayloadBody::Del {
                    target: "ffeeddccbbaa99887766554433221100".into(),
                },
            },
            notify: vec![],
            created_at: 5,
            sealed: None,
        };
        s.write_batch(&Batch {
            expected_version: Some(0),
            device: Some(device()),
            wasm_state: Some(Zeroizing::new(b"6529MLS1 state".to_vec())),
            groups: vec![group()],
            messages: vec![message("b", 2, "two"), message("a", 1, "one")],
            outbox: vec![item.clone()],
            ..Batch::default()
        })
        .unwrap();
        assert_eq!(s.state_version().unwrap(), 1);
        assert_eq!(s.device().unwrap().unwrap(), device());
        assert_eq!(
            s.wasm_state().unwrap().unwrap().as_slice(),
            b"6529MLS1 state"
        );
        assert_eq!(s.groups().unwrap(), vec![group()]);
        let texts: Vec<String> = s.messages(G).unwrap().into_iter().map(|m| m.text).collect();
        assert_eq!(texts, ["one", "two"]);
        assert_eq!(s.max_seq(G).unwrap(), 2);
        assert_eq!(s.outbox().unwrap(), vec![item]);
        assert_eq!(s.message(G, "a").unwrap().unwrap().text, "one");
    }

    #[test]
    fn nothing_secret_is_stored_in_the_clear() {
        let mut s = store();
        s.write_batch(&Batch {
            expected_version: Some(0),
            device: Some(device()),
            wasm_state: Some(Zeroizing::new(b"MLS-SECRET-STATE".to_vec())),
            groups: vec![group()],
            messages: vec![message("a", 1, "a private message")],
            ..Batch::default()
        })
        .unwrap();
        for blob in s.all_blobs() {
            for needle in [
                &b"MLS-SECRET-STATE"[..],
                b"a private message",
                b"secret group name",
                b"6529 Desktop",
            ] {
                assert!(!blob.windows(needle.len()).any(|w| w == needle));
            }
        }
    }

    #[test]
    fn a_stale_engine_cannot_overwrite_newer_state() {
        let dir = std::env::temp_dir().join(format!(
            "c6529-e2ee-store-{}",
            crate::payload::new_message_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.sqlite");
        let ks = MemoryKeyStore::default();
        let mut a = E2eeStore::open(&path, StateKey::load_or_create(&ks, P).unwrap()).unwrap();
        let mut b = E2eeStore::open(&path, StateKey::load_or_create(&ks, P).unwrap()).unwrap();
        let loaded_by_b = b.state_version().unwrap();
        a.write_batch(&Batch {
            expected_version: Some(0),
            groups: vec![group()],
            ..Batch::default()
        })
        .unwrap();
        // B loaded version 0 and writes with it: refused, nothing written.
        let mut stale = group();
        stale.epoch = 1;
        let refused = b.write_batch(&Batch {
            expected_version: Some(loaded_by_b),
            groups: vec![stale],
            ..Batch::default()
        });
        assert!(matches!(refused, Err(StoreError::Conflict)));
        assert_eq!(a.groups().unwrap()[0].epoch, 2);
        // A write without a version (sign-in key adoption) keeps the version.
        b.write_batch(&Batch {
            device: Some(device()),
            ..Batch::default()
        })
        .unwrap();
        assert_eq!(a.state_version().unwrap(), 1);
        drop((a, b));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn clearing_keeps_and_bumps_the_version() {
        let mut s = store();
        s.write_batch(&Batch {
            expected_version: Some(0),
            device: Some(device()),
            groups: vec![group()],
            messages: vec![message("a", 1, "x")],
            ..Batch::default()
        })
        .unwrap();
        assert!(matches!(
            s.clear_profile(Some(0)),
            Err(StoreError::Conflict)
        ));
        s.clear_profile(Some(1)).unwrap();
        assert_eq!(s.state_version().unwrap(), 2);
        assert!(s.device().unwrap().is_none());
        assert!(s.groups().unwrap().is_empty());
        assert!(s.messages(G).unwrap().is_empty());
        // The engine that loaded version 1 is now stale.
        assert!(matches!(
            s.write_batch(&Batch {
                expected_version: Some(1),
                groups: vec![group()],
                ..Batch::default()
            }),
            Err(StoreError::Conflict)
        ));
    }

    #[test]
    fn deleting_a_group_deletes_its_messages_and_outbox() {
        let mut s = store();
        s.write_batch(&Batch {
            expected_version: Some(0),
            groups: vec![group()],
            messages: vec![message("a", 1, "x")],
            ..Batch::default()
        })
        .unwrap();
        s.write_batch(&Batch {
            expected_version: Some(1),
            delete_groups: vec![G.into()],
            ..Batch::default()
        })
        .unwrap();
        assert!(s.groups().unwrap().is_empty());
        assert!(s.messages(G).unwrap().is_empty());
    }

    #[test]
    fn the_file_opens_only_with_its_profile_and_key() {
        let dir = std::env::temp_dir().join(format!(
            "c6529-e2ee-key-{}",
            crate::payload::new_message_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.sqlite");
        let ks = MemoryKeyStore::default();
        let mut s = E2eeStore::open(&path, StateKey::load_or_create(&ks, P).unwrap()).unwrap();
        s.write_batch(&Batch {
            expected_version: Some(0),
            device: Some(device()),
            ..Batch::default()
        })
        .unwrap();
        drop(s);
        // A replaced keystore key (another machine, a wiped keystore).
        assert!(matches!(
            E2eeStore::open(&path, StateKey::ephemeral(P).unwrap()),
            Err(StoreError::WrongKey)
        ));
        // Another profile's key on this profile's file.
        assert!(matches!(
            E2eeStore::open(&path, StateKey::load_or_create(&ks, "other").unwrap()),
            Err(StoreError::WrongKey)
        ));
        let s = E2eeStore::open(&path, StateKey::load_or_create(&ks, P).unwrap()).unwrap();
        assert!(s.device().unwrap().is_some());
        drop(s);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Openers of one new file at the same moment: one stamps it, the
    /// others wait for that and check the stamp. None fails.
    #[test]
    fn concurrent_openers_of_a_new_file_all_succeed() {
        let ks = MemoryKeyStore::default();
        for round in 0..3 {
            let dir = std::env::temp_dir().join(format!(
                "c6529-e2ee-race-{round}-{}",
                crate::payload::new_message_id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("state.sqlite");
            let barrier = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..4)
                    .map(|i| {
                        let (ks, path, barrier) = (&ks, &path, &barrier);
                        scope.spawn(move || {
                            barrier.wait();
                            if i % 2 == 0 {
                                E2eeStore::open_with_keystore(path, ks, P).map(|_| ())
                            } else {
                                let key = StateKey::load_or_create(ks, P).unwrap();
                                E2eeStore::open(path, key).map(|_| ())
                            }
                        })
                    })
                    .collect();
                for h in handles {
                    h.join().unwrap().unwrap();
                }
            });
            let s = E2eeStore::open_with_keystore(&path, &ks, P).unwrap();
            assert_eq!(s.state_version().unwrap(), 0);
            drop(s);
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn aux_values_are_sealed_and_removable() {
        let mut s = store();
        s.put_aux("backup", Some(&serde_json::json!({"backupId": "x"})))
            .unwrap();
        let v: serde_json::Value = s.get_aux("backup").unwrap().unwrap();
        assert_eq!(v["backupId"], "x");
        s.put_aux::<serde_json::Value>("backup", None).unwrap();
        assert!(s.get_aux::<serde_json::Value>("backup").unwrap().is_none());
    }
}
