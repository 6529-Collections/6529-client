//! The signer process: device keys in the OS keystore, a
//! minimal authenticated stdio protocol (`client_codec::ipc`), plain-language
//! decoding of every request, allowlists, and no blind signing.
//!
//! - [`keystore`]: Windows Credential Manager (and a memory store for tests).
//! - [`keys`]: the wallet (secp256k1) and device (Ed25519) keys.
//! - [`arweave`]: the Arweave key (RSA-4096, RSA-PSS through `ring`), for
//!   a throwaway test key on the local emulator until MG8 is decided.
//! - [`state`]: the persisted sequence, grants and sanctions release.
//! - [`decode`]: requests to summaries or refusals; the allowlists.
//! - [`server`]: request handling and the stdio session.

pub mod arweave;
pub mod decode;
pub mod keys;
pub mod keystore;
pub mod server;
pub mod state;

/// The staging sanctions trust root (`6529.sanctions-keys.v1`, role
/// `sanctions`, 1 of 1): the staging KMS key whose address is
/// `0x0918649003d01b30a339702c8ca6df6288f191a4`. A
/// staging signer verifies every release against it. Production has no root
/// yet, so a production signer signs nothing (ruling R3).
pub const STAGING_SANCTIONS_ROOT: &str = r#"{"schema":"6529.sanctions-keys.v1","roles":{"sanctions":{"threshold":1,"keys":[{"keyid":"0x0918649003d01b30a339702c8ca6df6288f191a4","method":"eip191-secp256k1"}]}}}"#;

/// A 32-byte key as `0x` hex (any case), or `None`.
pub(crate) fn hex_key(s: &str) -> Option<[u8; 32]> {
    client_codec::hex::decode_fixed::<32>(&s.to_ascii_lowercase())
}

/// The signer's version, reported in its ready message.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Tests that start a program and tests that reopen a locked state file take
/// turns: a new child process holds a copy of every open lock until it execs.
#[cfg(test)]
pub(crate) fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}
