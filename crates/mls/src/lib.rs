//! End-to-end encryption for private waves and DMs (D109, P35, P58).
//!
//! The device is the web's own OpenMLS device, `vendor/mls-wasm` (the
//! frontend's `native/mls-wasm`, vendored byte for byte at a pinned commit),
//! compiled natively here instead of to WebAssembly. One implementation, one
//! wire format and one state format (`6529MLS1`).
//!
//! Two ciphersuites, both X-Wing hybrid post-quantum key exchange
//! (ML-KEM-768 + X25519) with Ed25519 signatures:
//! - 0x004F, `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`: the default,
//!   which every device uses today;
//! - 0x004E, `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`: AES-256-GCM
//!   and SHA-384, the suite devices are moving to.
//!
//! One device key serves both, and one device can hold groups and
//! KeyPackages of both. A group never changes suite. Tests in `tests/`
//! check interoperation, both ways, with the web's shipped build (0x004F)
//! and with its multi-suite build (0x004F and 0x004E).

pub use mls_wasm::codec;
pub use mls_wasm::device::supported_ciphersuite;
pub use mls_wasm::{Code, Device, MlsError};

/// The default ciphersuite: new KeyPackages and groups use it unless the
/// caller names another (the web's `E2EE_CIPHERSUITE`, the backend's
/// default).
pub const CIPHERSUITE: u16 = 0x004f;

/// 0x004E: AES-256-GCM and SHA-384 with the same X-Wing key exchange.
pub const CIPHERSUITE_AES256: u16 = 0x004e;

/// Every suite the device can create, join and process groups in.
pub const SUPPORTED_CIPHERSUITES: [u16; 2] = [CIPHERSUITE, CIPHERSUITE_AES256];

/// The vendored module's facts (versions, suite, state format), as JSON.
pub fn module_info() -> serde_json::Value {
    serde_json::from_str(&mls_wasm::module_info()).unwrap_or(serde_json::Value::Null)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_suites_are_the_hybrid_post_quantum_ones() {
        let info = super::module_info();
        assert_eq!(info["ciphersuite"], u64::from(super::CIPHERSUITE));
        assert_eq!(
            info["ciphersuites"],
            serde_json::json!(super::SUPPORTED_CIPHERSUITES)
        );
        assert_eq!(info["openmls"], "0.9.1");
        assert_eq!(info["state_format"], "6529MLS1");
        for code in super::SUPPORTED_CIPHERSUITES {
            assert_eq!(u16::from(super::supported_ciphersuite(code).unwrap()), code);
        }
        assert!(super::supported_ciphersuite(0x0001).is_err());
    }
}
