//! The 6529 client core.
//!
//! Headless: every 6529 client links or spawns this crate, whichever UI
//! toolkit wins. Private keys never live here; signing goes to the
//! separate `client-signer` process.
//!
//! - [`api`]: today's 6529.io API behind the `Api` trait (C9).
//! - [`transport`], [`ws`]: pushed events behind the `Transport` trait (WebSocket
//!   today, a relay mesh later).
//! - [`media`]: the content store: hash-verified fetch and cache.
//! - [`store`]: the SQLite wave store, outbox and media index.
//! - [`sync`]: incremental sync by serial number, with gap repair.
//! - [`outbox`]: pending sends with `client_drop_id` and a lifecycle.
//! - [`lifecycle`]: the action state machine, as the web's.
//! - [`verify`]: signed-event verification on this device (from
//!   `client-events`, re-exported so existing paths keep working).
//! - [`signer_client`], [`auth`]: the signer process and desktop sign-in.
//! - [`session`]: keeping the session's access token fresh, and who a
//!   token is (for re-authenticating an open socket in place).
//! - [`sanctions`]: fetching the signed sanctions list for the signer to verify.

pub mod api;
pub mod auth;
pub mod lifecycle;
pub mod live;
pub mod media;
pub mod outbox;
pub mod sanctions;
pub mod session;
pub mod signer_client;
pub mod store;
pub mod sync;
pub mod transport;
mod wave_owner;
mod wave_reader;
pub mod ws;
pub mod wsio;

pub use client_events::verify;

/// The core's own version, reported by the CLI and the loopback API.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
