//! Signed events for the 6529 client core and for relays (R16 milestone 1,
//! item 1).
//!
//! Pure: no file, network or clock access, and no SQLite or network crates,
//! so a relay and a WebAssembly build can use it unchanged. The wire format
//! itself (the interim event's fields, `eventId`, `bodyHash`, Ed25519, the
//! grant messages) lives in `client-codec`; this crate decides what those
//! bytes mean.
//!
//! - [`verify`]: verification of today's v1 interim events (D111) and their
//!   grant proofs, as served by `GET /drops/{id}/signed-events`. The
//!   drop-level verdict matches the web's; [`verify::check_event`] checks one
//!   event as a relay would and names the reason when it fails.
//! - [`merge`]: the P33 section 3.5 merge rules with C10 (an edit resets
//!   endorsements), and the `(t(e), eventId)` display order.
//! - [`revocation`]: wallet-signed revocations of device grants, as relays
//!   and clients check and apply them.
//!
//! Byte compatibility is checked against vectors generated from both
//! TypeScript implementations live on 6529.io (`tests/vectors/`).

pub mod merge;
pub mod revocation;
pub mod verify;

pub use client_codec::event::{Fields, Kind};

/// An event id: the EIP-712 digest of the event's fields.
pub type EventId = client_codec::B32;
