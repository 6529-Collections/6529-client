//! The native end-to-end encryption engine (M2, decision C63 (a)): a port of
//! the web's `lib/e2ee/engine` on the same OpenMLS device (`client-mls`:
//! X-Wing hybrid post-quantum: new devices and groups on 0x004E, groups of
//! 0x004F kept readable after the D172 move),
//! with the same state and event names, so a desktop device and a web
//! device are members of the same groups. See `docs/mls.md`.
//!
//! - [`records`], [`payload`], [`types`]: the state model, as the web's.
//! - [`at_rest`], [`store`]: device state encrypted at rest under a key in
//!   the OS keystore, written in atomic compare-and-swap checkpoints.
//! - [`api`]: the `/e2ee/*` delivery service behind a trait.
//! - [`mls`]: a typed facade over the shared OpenMLS device.
//! - [`grant`], [`directory`], [`trust`]: device grants, the device
//!   directory with this client's own verification, trust on first use.
//! - [`engine`], [`enroll`], [`claims`]: the engine, enrollment with the
//!   combined grant, the KeyPackage pool and claims.
//! - [`commit`], [`process`], [`sync`], [`maintenance`], [`required`],
//!   [`validate`]: commit ordering (first commit wins, persisted before
//!   submission), 8.1 processing and validation, 8.2 required changes,
//!   catch-up and the Welcome inbox.
//! - [`dm`]: direct messages: the DM peer, the usable-DM rule, the web's
//!   choice of the current session, threads, restart.
//! - [`membership`], [`send`], [`messages`], [`notices`], [`groups`],
//!   [`controller`]: conversations, the outbox, the timeline, and the
//!   sync passes the host drives.
//! - [`live`]: the WebSocket's wake hints, coalesced as the web does, and
//!   the web's polling, on the host's thread.
//! - [`media`]: encrypted attachments in the content crate's
//!   `6529-e2ee-blob-v1` format, in the 6529.io blob store.
//! - [`backup`], [`history`]: the encrypted history backup, in the web's
//!   formats.
//! - [`suite`]: moving this device to a new MLS ciphersuite while keeping
//!   its history (D172).

pub mod api;
pub mod at_rest;
pub mod backup;
pub mod claims;
pub mod commit;
pub mod controller;
pub mod directory;
pub mod dm;
pub mod engine;
pub mod enroll;
pub mod error;
pub mod grant;
pub mod groups;
pub mod history;
pub mod live;
pub mod maintenance;
pub mod media;
pub mod membership;
pub mod messages;
pub mod mls;
pub mod notices;
pub mod payload;
pub mod process;
pub mod records;
pub mod required;
pub mod send;
pub mod store;
pub mod suite;
pub mod sync;
pub mod trust;
pub mod types;
pub mod validate;

pub use controller::{Conversation, Wake};
pub use engine::{Engine, EngineDeps, EngineOptions, GrantProvider, IssuedGrant};
pub use error::E2eeError;
pub use live::LiveStats;
pub use types::EngineStatus;
