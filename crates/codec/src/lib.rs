//! Wire formats shared by the 6529 client core and its signer.
//!
//! Everything here is pure: no file, network or clock access. Callers pass
//! the time in. Each format names its version, and each mirrors a format
//! documented in its module.
//!
//! - [`hex`]: `0x` hex.
//! - [`eth`]: keccak256, EIP-191, addresses, secp256k1 recovery.
//! - [`eip712`]: the typed-data words and digests used here.
//! - [`cjson`]: canonical JSON (the web's device-signing form and the strict
//!   RFC 8785 subset of the sanctions list).
//! - [`time`]: UTC calendar arithmetic for signed text.
//! - [`auth`]: the 6529 structured sign-in message and ERC-4361 (SIWE).
//! - [`grant`]: device grants (sign-in resource and the EIP-712 app grant).
//! - [`event`]: the interim signed event (P33-shaped, D111).
//! - [`sanctions`]: `6529.sanctions-list.v1`, its checks and release envelope.
//! - [`arweave`]: Arweave format-2 transactions: base64url, the deep hash,
//!   the signed fields and their JSON (arweave-js).
//! - [`ipc`]: the signer protocol messages (version 1).

pub mod arweave;
pub mod auth;
pub mod cjson;
pub mod eip712;
pub mod eth;
pub mod event;
pub mod grant;
pub mod hex;
pub mod ipc;
pub mod sanctions;
pub mod time;

/// A 32-byte hash or key.
pub type B32 = [u8; 32];

/// A 20-byte Ethereum address.
pub type Address = [u8; 20];
