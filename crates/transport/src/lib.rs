//! Delivery for the 6529 client core (R16 milestone 1, item 2).
//!
//! - [`model`]: what transports carry: [`model::Signal`] (with `Gap` and
//!   `Resync`), cursors, keysets, receipts, capabilities, errors.
//! - [`ports`]: the R16 section 12 ports: [`ports::Transport`],
//!   [`ports::Orderer`], [`ports::Inbox`], [`ports::RightsSource`], and the
//!   store-facing [`ports::EventSink`] and [`ports::SyncIndex`].
//! - [`legacy`]: adapter #1, today's 6529.io REST and WebSocket contracts,
//!   built on the core's `ws::WsTransport` and `api::HttpApi`.
//! - [`manager`]: the [`manager::DeliveryManager`]: dedupe, verification,
//!   coverage, cursors, gap repair and the outbox, over N transports.
//! - [`sink`]: the core's SQLite store and an in-memory store as sinks.
//! - [`crp`]: CRP v1, the client-relay protocol's frames.
//! - [`relay`]: the [`relay::RelayAdapter`], CRP over a WebSocket to one
//!   relay; [`grants`]: the grant proofs it learns, as a `RightsSource`.
//! - [`mock`]: an in-memory CRP relay for tests.
//! - [`conformance`]: one suite every adapter must pass, on the mock and on
//!   staging.
//!
//! The core is blocking (one threading model with `ureq` and
//! `tungstenite`), so the ports are too: R16 sketches them with `async`,
//! but the trait boundaries are what it fixes. Pushed signals go to a
//! channel, so one consumer waits on every transport with no polling.

pub mod conformance;
pub mod crp;
pub mod grants;
pub mod legacy;
pub mod manager;
pub mod mock;
pub mod model;
pub mod ports;
pub mod relay;
pub mod sink;
