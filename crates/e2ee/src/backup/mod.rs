//! Encrypted message-history backup (history backup v2, P35 8), a port of
//! the web's `lib/e2ee/backup`: the same envelope, chunk, hash-chain and
//! segment formats, so a backup made on one side restores on the other.
//! The backup holds decrypted history, never MLS state or device keys.
//!
//! - [`recovery`]: the 256-bit recovery code, shown once.
//! - [`crypto`]: HKDF-SHA256 key derivation, the envelope and padded chunks.
//! - [`chain`]: the hash chain that makes reordering, replay and gaps
//!   detectable.
//! - [`format`]: the segment JSON.
//! - [`api`], [`manager`]: the `/e2ee/backup*` routes and the backup manager.

pub mod api;
pub mod chain;
pub mod crypto;
pub mod format;
pub mod manager;
mod merge;
pub mod recovery;

pub use manager::{BackupManager, BackupPhase, BackupSnapshot, RestoreResult};

/// A backup failure, with the web's codes (`backup/errors.ts`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupError {
    /// A malformed or mistyped recovery code.
    CodeFormat,
    /// A well-formed code that does not open this backup.
    WrongCode,
    /// No backup to restore.
    None,
    /// Undecryptable, malformed, reordered or incomplete backup data.
    Corrupt,
    SegmentTooLarge,
    /// Encrypted messages are not set up on this device.
    NotReady,
    /// Turned off or replaced on another device.
    Replaced,
    /// The profile's backup storage is full (413).
    Quota,
    /// The daily chunk or byte budget is used up (429).
    RateLimited,
    /// Anything else (network, server error, unexpected response).
    Failed,
}

impl BackupError {
    pub fn code(&self) -> &'static str {
        match self {
            BackupError::CodeFormat => "E2EE_BACKUP_CODE_FORMAT",
            BackupError::WrongCode => "E2EE_BACKUP_WRONG_CODE",
            BackupError::None => "E2EE_BACKUP_NONE",
            BackupError::Corrupt => "E2EE_BACKUP_CORRUPT",
            BackupError::SegmentTooLarge => "E2EE_BACKUP_SEGMENT_TOO_LARGE",
            BackupError::NotReady => "E2EE_BACKUP_NOT_READY",
            BackupError::Replaced => "E2EE_BACKUP_REPLACED",
            BackupError::Quota => "E2EE_BACKUP_QUOTA",
            BackupError::RateLimited => "E2EE_RATE_LIMITED",
            BackupError::Failed => "E2EE_BACKUP_FAILED",
        }
    }

    pub(crate) fn from_api(e: &crate::api::ApiError) -> BackupError {
        match e.code.as_deref() {
            Some("E2EE_BACKUP_QUOTA") => BackupError::Quota,
            Some("E2EE_RATE_LIMITED") => BackupError::RateLimited,
            _ => BackupError::Failed,
        }
    }
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BackupError {}
