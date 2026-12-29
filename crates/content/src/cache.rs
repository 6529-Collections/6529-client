//! The local content cache (R17 §8): one per profile, holding only verified
//! objects, with cache classes, LRU eviction and immediate purges.
//!
//! - **Layout.** `<profile dir>/content/` holds `cache.sqlite` (the index) and
//!   `objects/<aa>/<sha256>` (the bytes, named by their sha256, so the CIDv0
//!   and CIDv1 of one file share a copy). The index row records the sha256
//!   taken when the object was verified; every read hashes the file again
//!   and drops it on a mismatch, so local corruption is refetched, never
//!   served.
//! - **Per profile.** A shared cache would show one profile what another
//!   viewed. Sign-out or a profile switch wipes the directory (C48).
//! - **Only verified bytes go in.** [`ContentCache::put`] takes
//!   [`VerifiedBytes`]. Decrypted E2EE media is a different type, so it
//!   cannot be cached: private media stays ciphertext at rest (C48).
//!
//! | Class | Kept | Evicted |
//! | --- | --- | --- |
//! | `OwnUpload` | until two pinner receipts, then demoted to `Followed` (`Pinned` while a pin lasts) | never before the receipts |
//! | `Followed` | the caller's window (NC11) and the byte cap | oldest access first beyond the cap |
//! | `Viewed` | LRU | first |
//! | `PrivateCiphertext` | as `Followed` | as `Followed`; ciphertext only |
//! | `Pinned` | while `pinned_until` is in the future (pinner mode) | never while pinned; then as `Followed` |
//! | `Thumbnail` | a separate cap | LRU within that cap |

use crate::ContentError;
use crate::cid::sha256;
use crate::verify::{ContentId, VerifiedBy, VerifiedBytes};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::{Path, PathBuf};

// Only a successful put can replace this marker with a verification method.
// Keep the actual length for accounting, including legitimate empty objects.
const PURGE_PENDING: &str = "purge-pending";

/// The index's format version, stored in the database.
pub const CACHE_FORMAT: &str = "content-cache-v1";

/// Why an object is kept, which decides when it may be evicted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheClass {
    OwnUpload,
    Followed,
    Viewed,
    PrivateCiphertext,
    Pinned,
    Thumbnail,
}

impl CacheClass {
    fn code(self) -> i64 {
        match self {
            CacheClass::OwnUpload => 1,
            CacheClass::Followed => 2,
            CacheClass::Viewed => 3,
            CacheClass::PrivateCiphertext => 4,
            CacheClass::Pinned => 5,
            CacheClass::Thumbnail => 6,
        }
    }

    fn from_code(c: i64) -> Option<CacheClass> {
        Some(match c {
            1 => CacheClass::OwnUpload,
            2 => CacheClass::Followed,
            3 => CacheClass::Viewed,
            4 => CacheClass::PrivateCiphertext,
            5 => CacheClass::Pinned,
            6 => CacheClass::Thumbnail,
            _ => return None,
        })
    }

    /// When one object is put under two classes, the stronger one holds.
    fn strength(self) -> u8 {
        match self {
            CacheClass::Thumbnail | CacheClass::Viewed => 0,
            CacheClass::Followed | CacheClass::PrivateCiphertext => 1,
            CacheClass::Pinned => 2,
            CacheClass::OwnUpload => 3,
        }
    }
}

/// Why an object is purged now rather than evicted later (R17 §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgeReason {
    /// The last referencing event was tombstoned or hidden.
    Tombstone,
    /// A `csam` or `ncii` label from a subscribed list: purged and never
    /// fetched again.
    Label,
    /// A denylist hit: purged and never fetched again.
    Denylist,
    /// The object was shredded (its key deleted everywhere).
    Shred,
}

impl PurgeReason {
    fn blocks_refetch(self) -> bool {
        matches!(self, PurgeReason::Label | PurgeReason::Denylist)
    }

    fn as_str(self) -> &'static str {
        match self {
            PurgeReason::Tombstone => "tombstone",
            PurgeReason::Label => "label",
            PurgeReason::Denylist => "denylist",
            PurgeReason::Shred => "shred",
        }
    }
}

/// Byte caps (R17 §8 defaults, estimates).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheCaps {
    /// Everything except thumbnails.
    pub main_bytes: u64,
    pub thumbnail_bytes: u64,
    /// The `Followed` window (NC11), in milliseconds; `None` keeps by cap only.
    pub followed_window_ms: Option<i64>,
}

impl CacheCaps {
    pub const DESKTOP: CacheCaps = CacheCaps {
        main_bytes: 5 * 1024 * 1024 * 1024,
        thumbnail_bytes: 256 * 1024 * 1024,
        followed_window_ms: None,
    };
    pub const PHONE: CacheCaps = CacheCaps {
        main_bytes: 512 * 1024 * 1024,
        thumbnail_bytes: 64 * 1024 * 1024,
        followed_window_ms: None,
    };
}

/// What [`ContentCache::put`] records besides the bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutMeta {
    pub class: CacheClass,
    pub mime: Option<String>,
    /// The bytes are ciphertext. Required for `PrivateCiphertext`.
    pub encrypted: bool,
    /// Where the bytes came from (a source id, for diagnostics).
    pub source: Option<String>,
}

/// One index row, as [`ContentCache::entry`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    pub id: String,
    pub sha256: String,
    pub size: u64,
    pub mime: Option<String>,
    pub class: CacheClass,
    pub encrypted: bool,
    pub last_access: i64,
    pub refcount: i64,
    pub receipts: i64,
    pub pinned_until: Option<i64>,
    pub source: Option<String>,
    pub verified_by: String,
}

/// Totals for diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: u64,
    pub main_bytes: u64,
    pub thumbnail_bytes: u64,
    pub blocked: u64,
}

type Clock = Box<dyn Fn() -> i64 + Send>;

/// A profile's content cache.
pub struct ContentCache {
    dir: PathBuf,
    db: Connection,
    caps: CacheCaps,
    clock: Clock,
}

impl std::fmt::Debug for ContentCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentCache")
            .field("dir", &self.dir)
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

fn db_err(e: rusqlite::Error) -> ContentError {
    ContentError::Io(format!("cache index: {e}"))
}

fn io_err(e: std::io::Error) -> ContentError {
    ContentError::Io(format!("cache: {e}"))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The cache key of a content id: the canonical CID or `sha256:<hex>`.
pub fn cache_key(id: &ContentId) -> String {
    id.to_string()
}

impl ContentCache {
    /// Opens (creating if needed) the cache under `<profile_dir>/content/`.
    pub fn open(profile_dir: &Path, caps: CacheCaps) -> Result<ContentCache, ContentError> {
        let dir = profile_dir.join("content");
        std::fs::create_dir_all(dir.join("objects")).map_err(io_err)?;
        let db = Connection::open(dir.join("cache.sqlite")).map_err(db_err)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS content (
               id TEXT PRIMARY KEY,
               sha256 TEXT NOT NULL,
               size INTEGER NOT NULL,
               mime TEXT,
               class INTEGER NOT NULL,
               encrypted INTEGER NOT NULL,
               last_access INTEGER NOT NULL,
               refcount INTEGER NOT NULL DEFAULT 0,
               receipts INTEGER NOT NULL DEFAULT 0,
               pinned_until INTEGER,
               source TEXT,
               verified_at INTEGER NOT NULL,
               verified_by TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS content_evict ON content (class, last_access);
             CREATE INDEX IF NOT EXISTS content_sha ON content (sha256);
             CREATE TABLE IF NOT EXISTS blocked (
               id TEXT PRIMARY KEY,
               reason TEXT NOT NULL,
               at INTEGER NOT NULL
             );",
        )
        .map_err(db_err)?;
        let format: Option<String> = db
            .query_row("SELECT v FROM meta WHERE k = 'format'", [], |r| r.get(0))
            .optional()
            .map_err(db_err)?;
        match format.as_deref() {
            None => {
                db.execute(
                    "INSERT INTO meta (k, v) VALUES ('format', ?1)",
                    [CACHE_FORMAT],
                )
                .map_err(db_err)?;
            }
            Some(CACHE_FORMAT) => {}
            Some(_) => return Err(ContentError::Unsupported("cache format")),
        }
        Ok(ContentCache {
            dir,
            db,
            caps,
            clock: Box::new(now_ms),
        })
    }

    /// Replaces the clock (milliseconds since the epoch), for tests.
    pub fn set_clock(&mut self, clock: impl Fn() -> i64 + Send + 'static) {
        self.clock = Box::new(clock);
    }

    fn object_path(&self, sha_hex: &str) -> PathBuf {
        self.dir.join("objects").join(&sha_hex[..2]).join(sha_hex)
    }

    /// Whether `id` was purged for a label or a denylist hit.
    pub fn is_blocked(&self, id: &ContentId) -> Result<bool, ContentError> {
        self.db
            .query_row(
                "SELECT 1 FROM blocked WHERE id = ?1",
                [cache_key(id)],
                |_| Ok(()),
            )
            .optional()
            .map(|r| r.is_some())
            .map_err(db_err)
    }

    /// Stores verified bytes. Refused for a blocked id, and for a
    /// `PrivateCiphertext` object not marked as ciphertext.
    pub fn put(&mut self, v: &VerifiedBytes, meta: &PutMeta) -> Result<(), ContentError> {
        if self.is_blocked(v.content_id())? {
            return Err(ContentError::Blocked(cache_key(v.content_id())));
        }
        if meta.class == CacheClass::PrivateCiphertext && !meta.encrypted {
            return Err(ContentError::Unsupported(
                "private media is cached as ciphertext only",
            ));
        }
        let sha = crate::hex(&sha256(v.as_bytes()));
        let path = self.object_path(&sha);
        // Write unless an intact copy is already there (another id may share it).
        let intact = std::fs::read(&path).is_ok_and(|b| crate::hex(&sha256(&b)) == sha);
        if !intact {
            let parent = path.parent().unwrap_or(&self.dir);
            std::fs::create_dir_all(parent).map_err(io_err)?;
            let tmp = path.with_extension("part");
            std::fs::write(&tmp, v.as_bytes()).map_err(io_err)?;
            std::fs::rename(&tmp, &path).map_err(io_err)?;
        }
        let key = cache_key(v.content_id());
        let now = (self.clock)();
        let class = match self.entry_by_key(&key)? {
            // An upload that has its receipts does not wait for them again.
            Some(old)
                if old.class == CacheClass::Pinned
                    && meta.class == CacheClass::OwnUpload
                    && old.receipts >= 2 =>
            {
                old.class
            }
            Some(old) if old.class.strength() > meta.class.strength() => old.class,
            _ => meta.class,
        };
        self.db
            .execute(
                "INSERT INTO content (id, sha256, size, mime, class, encrypted, last_access,
                   source, verified_at, verified_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7, ?9)
                 ON CONFLICT (id) DO UPDATE SET sha256 = ?2, size = ?3,
                   mime = COALESCE(?4, mime), class = ?5, encrypted = ?6,
                   last_access = ?7, source = ?8, verified_at = ?7, verified_by = ?9",
                params![
                    key,
                    sha,
                    v.len() as i64,
                    meta.mime,
                    class.code(),
                    meta.encrypted,
                    now,
                    meta.source,
                    format!("{:?}", v.verified_by()),
                ],
            )
            .map_err(db_err)?;
        self.enforce_caps()
    }

    /// The cached object, hashed again on the way out. A file that no
    /// longer matches its index row is dropped and `None` returned, so the
    /// caller fetches and verifies it again.
    pub fn get(&mut self, id: &ContentId) -> Result<Option<VerifiedBytes>, ContentError> {
        if self.is_blocked(id)? {
            return Err(ContentError::Blocked(cache_key(id)));
        }
        let key = cache_key(id);
        let Some(row) = self.entry_by_key(&key)? else {
            return Ok(None);
        };
        if row.verified_by == PURGE_PENDING {
            // A failed unlink leaves the marker in place for the next retry.
            let _ = self.delete_row(&key, &row.sha256);
            return Ok(None);
        }
        let path = self.object_path(&row.sha256);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.delete_row(&key, &row.sha256)?;
                return Ok(None);
            }
            Err(e) => return Err(io_err(e)),
        };
        let damaged = crate::hex(&sha256(&bytes)) != row.sha256;
        if damaged || bytes.len() as u64 != row.size {
            // If the file cannot be removed, the next `put` replaces it.
            let _ = self.delete_row(&key, &row.sha256);
            // An intact file may belong to another id, so it is left alone.
            if damaged {
                let _ = std::fs::remove_file(&path);
            }
            return Ok(None);
        }
        self.db
            .execute(
                "UPDATE content SET last_access = ?2 WHERE id = ?1",
                params![key, (self.clock)()],
            )
            .map_err(db_err)?;
        Ok(Some(VerifiedBytes::new(
            id.clone(),
            bytes,
            VerifiedBy::Cache,
        )))
    }

    fn entry_by_key(&self, key: &str) -> Result<Option<CacheEntry>, ContentError> {
        self.db
            .query_row(
                "SELECT id, sha256, size, mime, class, encrypted, last_access, refcount,
                   receipts, pinned_until, source, verified_by
                 FROM content WHERE id = ?1",
                [key],
                |r| {
                    Ok(CacheEntry {
                        id: r.get(0)?,
                        sha256: r.get(1)?,
                        size: r.get::<_, i64>(2)? as u64,
                        mime: r.get(3)?,
                        class: CacheClass::from_code(r.get(4)?).unwrap_or(CacheClass::Viewed),
                        encrypted: r.get(5)?,
                        last_access: r.get(6)?,
                        refcount: r.get(7)?,
                        receipts: r.get(8)?,
                        pinned_until: r.get(9)?,
                        source: r.get(10)?,
                        verified_by: r.get(11)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)
    }

    /// The index row for `id`, without touching its access time.
    pub fn entry(&self, id: &ContentId) -> Result<Option<CacheEntry>, ContentError> {
        self.entry_by_key(&cache_key(id))
    }

    /// Deletes a row, and its file when no other row shares it. The file
    /// goes first: if that fails, the row stays and a retry can finish.
    fn delete_row(&mut self, key: &str, sha_hex: &str) -> Result<(), ContentError> {
        let shared: i64 = self
            .db
            .query_row(
                "SELECT COUNT(*) FROM content WHERE sha256 = ?1 AND id != ?2",
                [sha_hex, key],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if shared == 0 {
            match std::fs::remove_file(self.object_path(sha_hex)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_err(e)),
            }
        }
        self.db
            .execute("DELETE FROM content WHERE id = ?1", [key])
            .map_err(db_err)?;
        Ok(())
    }

    /// A new event references `id`.
    pub fn add_ref(&mut self, id: &ContentId) -> Result<(), ContentError> {
        self.db
            .execute(
                "UPDATE content SET refcount = refcount + 1 WHERE id = ?1",
                [cache_key(id)],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// A referencing event was tombstoned or hidden; the last one going
    /// purges the object at once. Returns whether it was purged.
    pub fn release_ref(&mut self, id: &ContentId) -> Result<bool, ContentError> {
        let key = cache_key(id);
        self.db
            .execute(
                "UPDATE content SET refcount = MAX(refcount - 1, 0) WHERE id = ?1",
                [&key],
            )
            .map_err(db_err)?;
        match self.entry_by_key(&key)? {
            Some(row) if row.refcount == 0 => {
                self.purge(id, PurgeReason::Tombstone)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Records a pinner receipt for an own upload; the second demotes it to
    /// `Followed`, after which it may be evicted, or to `Pinned` while a pin
    /// on it lasts.
    pub fn record_receipt(&mut self, id: &ContentId) -> Result<(), ContentError> {
        self.db
            .execute(
                "UPDATE content SET receipts = receipts + 1,
                   class = CASE WHEN class != ?2 OR receipts + 1 < 2 THEN class
                                WHEN pinned_until > ?5 THEN ?4 ELSE ?3 END
                 WHERE id = ?1",
                params![
                    cache_key(id),
                    CacheClass::OwnUpload.code(),
                    CacheClass::Followed.code(),
                    CacheClass::Pinned.code(),
                    (self.clock)()
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Keeps `id` (pinner mode) until `until_ms`. An own upload still waiting
    /// for its receipts stays one, so the pin running out does not release it.
    pub fn pin_until(&mut self, id: &ContentId, until_ms: i64) -> Result<(), ContentError> {
        self.db
            .execute(
                "UPDATE content SET pinned_until = ?2,
                   class = CASE WHEN class = ?4 THEN class ELSE ?3 END
                 WHERE id = ?1",
                params![
                    cache_key(id),
                    until_ms,
                    CacheClass::Pinned.code(),
                    CacheClass::OwnUpload.code()
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Removes `id` now. A label or denylist purge also blocks refetching,
    /// and the block holds even if the removal fails. After an error, call
    /// it again to finish the removal.
    pub fn purge(&mut self, id: &ContentId, why: PurgeReason) -> Result<(), ContentError> {
        let key = cache_key(id);
        if why.blocks_refetch() {
            self.db
                .execute(
                    "INSERT INTO blocked (id, reason, at) VALUES (?1, ?2, ?3)
                     ON CONFLICT (id) DO NOTHING",
                    params![key, why.as_str(), (self.clock)()],
                )
                .map_err(db_err)?;
        }
        if let Some(row) = self.entry_by_key(&key)? {
            // Invalidate the verification before attempting to unlink the file.
            self.db
                .execute(
                    "UPDATE content SET verified_by = ?2 WHERE id = ?1",
                    params![key, PURGE_PENDING],
                )
                .map_err(db_err)?;
            self.delete_row(&key, &row.sha256)?;
        }
        Ok(())
    }

    /// Sign-out or profile switch: deletes the whole cache directory.
    pub fn wipe(self) -> Result<(), ContentError> {
        let dir = self.dir.clone();
        drop(self.db);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e)),
        }
    }

    fn bytes_in(&self, thumbnails: bool) -> Result<u64, ContentError> {
        let op = if thumbnails { "=" } else { "!=" };
        self.db
            .query_row(
                &format!(
                    "SELECT COALESCE(SUM(size), 0) FROM
                       (SELECT MAX(size) AS size FROM content WHERE class {op} ?1 GROUP BY sha256)"
                ),
                [CacheClass::Thumbnail.code()],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as u64)
            .map_err(db_err)
    }

    pub fn stats(&self) -> Result<CacheStats, ContentError> {
        let count = |sql: &str| -> Result<u64, ContentError> {
            self.db
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .map(|n| n as u64)
                .map_err(db_err)
        };
        Ok(CacheStats {
            entries: count("SELECT COUNT(*) FROM content")?,
            main_bytes: self.bytes_in(false)?,
            thumbnail_bytes: self.bytes_in(true)?,
            blocked: count("SELECT COUNT(*) FROM blocked")?,
        })
    }

    /// Evicts until both caps hold: `Viewed` first by least recent access,
    /// then `Followed`, `PrivateCiphertext` and expired pins by oldest
    /// access. Own uploads before their receipts and live pins are never
    /// evicted. An object that cannot be removed is skipped and tried again
    /// next time; it is an error only if a cap is still exceeded.
    pub fn enforce_caps(&mut self) -> Result<(), ContentError> {
        let now = (self.clock)();
        if let Some(window) = self.caps.followed_window_ms {
            let old: Vec<(String, String)> = self.candidates(
                "class IN (?1, ?2) AND last_access < ?3",
                params![
                    CacheClass::Followed.code(),
                    CacheClass::PrivateCiphertext.code(),
                    now - window
                ],
            )?;
            for (key, sha) in old {
                let _ = self.delete_row(&key, &sha);
            }
        }
        for thumbnails in [false, true] {
            let cap = if thumbnails {
                self.caps.thumbnail_bytes
            } else {
                self.caps.main_bytes
            };
            if self.bytes_in(thumbnails)? <= cap {
                continue;
            }
            let order = if thumbnails {
                self.candidates(
                    "class = ?1 ORDER BY last_access ASC",
                    params![CacheClass::Thumbnail.code()],
                )?
            } else {
                self.candidates(
                    "class IN (?1, ?2, ?3, ?4)
                       AND (pinned_until IS NULL OR pinned_until <= ?5)
                     ORDER BY CASE class WHEN ?1 THEN 0 ELSE 1 END, last_access ASC",
                    params![
                        CacheClass::Viewed.code(),
                        CacheClass::Followed.code(),
                        CacheClass::PrivateCiphertext.code(),
                        CacheClass::Pinned.code(),
                        now
                    ],
                )?
            };
            let mut failed = None;
            for (key, sha) in order {
                if self.bytes_in(thumbnails)? <= cap {
                    break;
                }
                if let Err(e) = self.delete_row(&key, &sha) {
                    failed.get_or_insert(e);
                }
            }
            if let Some(e) = failed
                && self.bytes_in(thumbnails)? > cap
            {
                return Err(e);
            }
        }
        Ok(())
    }

    fn candidates(
        &self,
        filter: &str,
        p: impl rusqlite::Params,
    ) -> Result<Vec<(String, String)>, ContentError> {
        let mut stmt = self
            .db
            .prepare(&format!("SELECT id, sha256 FROM content WHERE {filter}"))
            .map_err(db_err)?;
        let rows = stmt
            .query_map(p, |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db_err)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)
    }
}
