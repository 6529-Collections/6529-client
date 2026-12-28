//! `client-serve`: the 6529 Core loopback API (D160), run as `c6529 serve`.
//!
//! The desktop host starts the engine as a child process; the engine binds
//! `127.0.0.1` on a port the OS chooses, makes a 256-bit token, and writes one
//! ready line to stdout, which only the parent can read. Every request must
//! carry the token, a `Host` naming this server and no browser markers.
//! Version 0 serves health, version and read-only status only: no keys, no
//! signing, no account data. The design and threat model are in
//! docs/serve.md.

pub mod api;
pub mod auth;
pub mod http;
pub mod server;
mod signals;

pub use api::{API_VERSION, BuildInfo};
pub use server::{Config, DEFAULT_LISTEN, LIFELINE_ENV, Limits, Server, parse_listen, run, start};
