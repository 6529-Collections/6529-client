//! Getting the signed sanctions list to the signer (R13 section 6.3).
//!
//! The core fetches the latest release and its payload and hands the bytes
//! to the signer, which verifies them itself against the trust root built
//! into it (signature, sha256, CID, length, sequence and age) before it
//! signs anything. The core holds no trust: a wrong or stale list only makes
//! the signer refuse. Keeping the fetch here keeps the signer free of
//! network code.

use crate::media::{Fetcher, MediaError};

/// Staging's latest release (R13 staging resources).
pub const STAGING_LATEST: &str = "https://staging.6529.io/sanctions/v1/latest/";
/// The payload file a release names.
pub const PAYLOAD_PATH: &str = "sanctions-list.v1.json";
/// Both files are far below this (a release is under 1 KiB, the list about 44 KiB).
const MAX_BYTES: u64 = 1024 * 1024;

/// The release envelope and its payload, as fetched (unverified).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub release: String,
    pub payload: String,
}

/// Fetches `base` + `release.json` and the payload it names.
pub fn fetch_latest(fetcher: &dyn Fetcher, base: &str) -> Result<Fetched, MediaError> {
    let text = |bytes: Vec<u8>| {
        String::from_utf8(bytes).map_err(|_| MediaError::Fetch("not UTF-8".into()))
    };
    let release = text(fetcher.get(&format!("{base}release.json"), MAX_BYTES)?)?;
    let path = serde_json::from_str::<serde_json::Value>(&release)
        .ok()
        .and_then(|v| v["signed"]["payload"]["path"].as_str().map(str::to_string))
        .ok_or_else(|| MediaError::Fetch("release.json names no payload".into()))?;
    if path != PAYLOAD_PATH {
        return Err(MediaError::Fetch(format!("unexpected payload path {path}")));
    }
    let payload = text(fetcher.get(&format!("{base}{path}"), MAX_BYTES)?)?;
    Ok(Fetched { release, payload })
}
