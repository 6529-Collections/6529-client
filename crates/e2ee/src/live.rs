//! Live operation: the web's `startBackground`, `onWake` and polling
//! (`lib/e2ee/engine/controller.ts`, contracts 5 and 12), for a host that
//! owns the thread and the socket.
//!
//! - **Hints.** The app WebSocket's content-free `E2EE_*` hints become
//!   [`Wake`]s ([`Wake::from_signal`] for the transport crate's signals).
//!   [`Engine::hint`] arms the web's 50 ms coalescing timers: a group event
//!   or roster change syncs that group, a Welcome syncs everything, and a
//!   device added or revoked drops the directory caches at once and
//!   maintains the groups it touches. A burst of hints for one group is one
//!   catch-up.
//! - **Resync.** When the socket reconnects, or the server says it dropped
//!   frames, hints may have been lost, so everything syncs ([`Wake::Resync`]).
//!   The web relies on its poll for this.
//! - **Polling**, as the web's and no more: every 30 s, or every 5 s while a
//!   conversation is open and the socket has sent no hint for 60 s. It can
//!   be switched off ([`Engine::start_background`]).
//! - The host waits for the next hint or until [`Engine::next_due`],
//!   whichever comes first, and then calls [`Engine::run_due`]. Everything
//!   runs on the host's thread; the engine starts no threads or timers.

use crate::controller::Wake;
use crate::engine::Engine;
use crate::error::Result;
use crate::types::EngineStatus;
use client_core::transport::E2eeHint;
use client_transport::model::{Signal, WakeReason};

/// Poll interval while a conversation is open and the socket is quiet.
pub const POLL_OPEN_MS: i64 = 5_000;
/// Poll interval otherwise.
pub const POLL_IDLE_MS: i64 = 30_000;
/// Hints for the same work within this window are coalesced.
pub const WAKE_DEBOUNCE_MS: i64 = 50;
/// The socket counts as quiet after this long without a hint.
pub const WS_QUIET_MS: i64 = 60_000;
/// Marking a conversation read keeps it open for this long.
pub const OPEN_CONVERSATION_MS: i64 = 60_000;

/// What a live host has fed the engine, for diagnostics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiveStats {
    /// Hints accepted (the engine was ready and running in the background).
    pub hints: u64,
    /// Resync requests (reconnects, server-dropped frames).
    pub resyncs: u64,
    /// Polls run.
    pub polls: u64,
    /// When the last hint arrived (Unix ms), 0 for never.
    pub last_hint_at: i64,
}

#[derive(Debug, Default)]
pub(crate) struct LiveState {
    pub(crate) background: bool,
    pub(crate) polling: bool,
    pub(crate) last_wake_at: i64,
    pub(crate) open: Option<String>,
    pub(crate) open_until: i64,
    pub(crate) stats: LiveStats,
}

impl Wake {
    /// The engine's reading of a decoded hint.
    pub fn from_hint(hint: &E2eeHint) -> Wake {
        match hint {
            E2eeHint::GroupEvent { group, .. } | E2eeHint::RosterChanged { group } => {
                Wake::Group(group.clone())
            }
            E2eeHint::Welcome { .. } => Wake::Welcome,
            E2eeHint::Device {
                revoked,
                profile_id,
                device_key,
            } => Wake::Device {
                revoked: *revoked,
                profile_id: profile_id.clone(),
                device_key: device_key.clone(),
            },
        }
    }

    /// The wake a transport signal carries: an E2EE hint, or a resync (a
    /// reconnect or dropped frames, after which hints may be missing).
    pub fn from_signal(signal: &Signal) -> Option<Wake> {
        match signal {
            Signal::Wake {
                reason: WakeReason::E2ee(h),
            } => Some(Wake::from_hint(h)),
            Signal::Resync { .. } => Some(Wake::Resync),
            _ => None,
        }
    }
}

impl Engine {
    fn live_ready(&self) -> bool {
        !self.disposed && self.status == EngineStatus::Ready && self.mls.is_some()
    }

    /// Starts accepting hints, and polls unless `polling` is false (the
    /// web's `startBackground`).
    pub fn start_background(&mut self, polling: bool) {
        self.live.background = true;
        self.live.polling = polling;
        self.arm_poll();
    }

    /// Stops accepting hints and polling; `start_background` resumes both.
    pub fn stop_background(&mut self) {
        self.live.background = false;
        self.timers.remove("poll");
    }

    pub fn live_stats(&self) -> LiveStats {
        self.live.stats
    }

    /// Records a wake hint and schedules its work (the web's `onWake`). Only
    /// a device event does anything now: the directory caches drop at once.
    /// The rest runs from [`Engine::run_due`].
    pub fn hint(&mut self, wake: Wake) -> Result<()> {
        if !self.live.background || !self.live_ready() {
            return Ok(());
        }
        if wake == Wake::Resync {
            // Not a hint: the socket's quiet clock does not move.
            self.live.stats.resyncs += 1;
            self.debounce("inbox");
            return Ok(());
        }
        let now = self.now();
        self.live.last_wake_at = now;
        self.live.stats.hints += 1;
        self.live.stats.last_hint_at = now;
        match wake {
            Wake::Group(g) => self.debounce(&format!("sync:{}", g.to_ascii_lowercase())),
            Wake::Device {
                revoked,
                profile_id,
                device_key,
            } => match self.on_device_event(revoked, &profile_id, &device_key) {
                Ok(groups) => {
                    for g in groups {
                        self.debounce(&format!("maintain:{g}"));
                    }
                }
                Err(e) => self.guard(Err(e))?,
            },
            Wake::Welcome | Wake::Resync => self.debounce("inbox"),
        }
        Ok(())
    }

    /// Opens a conversation, or closes it with `None` (the web's
    /// `setOpenConversation`): an open conversation polls every 5 s while the
    /// socket is quiet, and opening one catches it up and maintains it.
    pub fn set_open_conversation(&mut self, g: Option<&str>) -> Result<()> {
        let key = g.map(str::to_ascii_lowercase);
        let changed = key != self.live.open;
        self.live.open = key.clone();
        self.live.open_until = if key.is_none() { 0 } else { i64::MAX };
        if let Some(k) = key
            && changed
            && self.live_ready()
        {
            self.arm_poll();
            self.sync_group(&k)?;
            self.maintain(&k)?;
        }
        Ok(())
    }

    /// Keeps `g` counted as open for a minute (reading it is a sign of use).
    pub(crate) fn touch_open(&mut self, g: &str) {
        self.live.open = Some(g.to_string());
        self.live.open_until = self
            .live
            .open_until
            .max(self.now().saturating_add(OPEN_CONVERSATION_MS));
    }

    fn open_conversation(&self) -> Option<String> {
        self.live
            .open
            .clone()
            .filter(|_| self.now() <= self.live.open_until)
    }

    /// Arms the web's 50 ms timer for `key`, unless one is armed.
    fn debounce(&mut self, key: &str) {
        let at = self.now() + WAKE_DEBOUNCE_MS;
        self.timers.entry(key.to_string()).or_insert(at);
    }

    /// (Re)arms the poll at the cadence for the current state.
    fn arm_poll(&mut self) {
        if !self.live.background || !self.live.polling || self.disposed {
            self.timers.remove("poll");
            return;
        }
        let quiet = self.now() - self.live.last_wake_at > WS_QUIET_MS;
        let ms = if self.open_conversation().is_some() && quiet {
            POLL_OPEN_MS
        } else {
            POLL_IDLE_MS
        };
        let at = self.now() + ms;
        self.timers.insert("poll".into(), at);
    }

    /// One poll: the open conversation if everything synced recently,
    /// otherwise everything. The poll is armed again either way.
    pub(crate) fn poll_once(&mut self) -> Result<()> {
        let r = if self.live_ready() {
            self.live.stats.polls += 1;
            match self.open_conversation() {
                Some(g) if self.now() - self.last_full_sync_at < POLL_IDLE_MS => {
                    self.sync_group(&g)
                }
                _ => self.sync(),
            }
        } else {
            Ok(())
        };
        self.arm_poll();
        r
    }
}
