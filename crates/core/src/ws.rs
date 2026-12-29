//! The live WebSocket transport for today's 6529.io (`wss://ws.6529.io`,
//! staging `wss://ws.staging.6529.io`), behind the [`Transport`] trait.
//!
//! - One socket per purpose. The app socket carries everything; a typing
//!   socket (`?purpose=typing`, which the server sends nothing but
//!   `USER_IS_TYPING` and control frames) is opened only when typing is
//!   wanted ([`WsTransport::typing`]).
//! - Connect: the URL advertises `recovery_capability=resync_v1` (and any
//!   `caps`, such as `batch_v1`, which servers that do not know them
//!   ignore); then `AUTHENTICATE` with the access token, and the session is
//!   up only after `AUTHENTICATED` arrives (the acknowledgement). A refused
//!   token is never retried. `SUBSCRIBE_TO_WAVE` is sent again after every
//!   reconnect.
//! - Heartbeat: a WebSocket ping after a quiet interval; no pong within the
//!   timeout means the connection is dead.
//! - Reconnect: exponential backoff with jitter (the web's schedule: 2 s,
//!   times 1.5 per attempt, at most 30 s, +/-25%). After a reconnect the
//!   transport emits [`Inbound::Reconnected`], so the sync engine catches up
//!   and repairs the gap with the REST path it already has.
//!
//! - Token rotation (the web's #4740): [`WsTransport::reauthenticate`] gives
//!   the socket a fresh access token. A token for the same identity (JWT
//!   `sub` and `role`) is sent as `AUTHENTICATE` on the open connection: the
//!   server swaps the token and its expiry and keeps the connection, its
//!   open wave and its delivery state. Another identity, an unusable token,
//!   no settled session, or no `AUTHENTICATED` within 8 s replaces the
//!   socket. The server sends E2EE hints only to connections whose token
//!   has not expired, so a long-running host must rotate.
//!
//! Sockets are non-blocking and woken by readiness (`crate::wsio`): no
//! receive timeouts, which Windows can fail with os error 997 and leave the
//! socket indeterminate.
//!
//! Secrets: the token is sent only in the `AUTHENTICATE` frame (not in the
//! URL) and never logged.

use crate::session;
use crate::transport::{Inbound, Transport, decode_frame};
use crate::wsio::{self, Io, Ws};
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use tungstenite::Message;

type Socket = Ws;

/// How long a send may wait for a server that is not reading.
const SEND_PATIENCE: Duration = Duration::from_secs(10);

/// Staging's WebSocket endpoint.
pub const STAGING_WS: &str = "wss://ws.staging.6529.io";

/// How long an in-place `AUTHENTICATE` may wait for its answer before the
/// socket is replaced (the web's `AUTHENTICATION_TIMEOUT_MS`).
pub const REAUTH_TIMEOUT: Duration = Duration::from_millis(8_000);

/// What a socket is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Every frame of the profile and the open wave.
    App,
    /// Only `USER_IS_TYPING` (and control frames).
    Typing,
}

/// The reconnect schedule.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Backoff {
    pub base: Duration,
    pub factor: f64,
    pub max: Duration,
    /// +/- this share of the delay, so clients do not reconnect together.
    pub jitter: f64,
}

/// The web's schedule (`WebSocketProvider.tsx`).
pub const WEB_BACKOFF: Backoff = Backoff {
    base: Duration::from_millis(2_000),
    factor: 1.5,
    max: Duration::from_millis(30_000),
    jitter: 0.25,
};

impl Backoff {
    /// The delay before reconnect attempt `attempt` (0-based), jittered by
    /// `unit` in [0, 1).
    pub fn delay(&self, attempt: u32, unit: f64) -> Duration {
        let raw = self.base.as_secs_f64() * self.factor.powi(attempt.min(40) as i32);
        let capped = raw.min(self.max.as_secs_f64());
        let jittered = capped * (1.0 + self.jitter * (2.0 * unit - 1.0));
        Duration::from_secs_f64(jittered.max(0.0))
    }
}

/// Options for one socket.
#[derive(Clone)]
pub struct WsOptions {
    pub url: String,
    /// The access token; `None` connects anonymously.
    pub token: Option<String>,
    pub purpose: Purpose,
    /// Extra capabilities to advertise (`caps=`), e.g. `batch_v1`.
    pub caps: Vec<String>,
    pub backoff: Backoff,
    /// Send a ping after this long without traffic.
    pub heartbeat: Duration,
    /// Give up on a ping (and reconnect) after this long.
    pub pong_timeout: Duration,
    /// Wait this long for `AUTHENTICATED`.
    pub auth_timeout: Duration,
    /// Wait this long for the answer to an in-place `AUTHENTICATE`.
    pub reauth_timeout: Duration,
}

impl std::fmt::Debug for WsOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsOptions")
            .field("url", &self.url)
            .field("purpose", &self.purpose)
            .field("caps", &self.caps)
            .field("authenticated", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl WsOptions {
    pub fn new(url: &str, token: Option<String>, purpose: Purpose) -> WsOptions {
        WsOptions {
            url: url.into(),
            token,
            purpose,
            caps: Vec::new(),
            backoff: WEB_BACKOFF,
            heartbeat: Duration::from_secs(240),
            pong_timeout: Duration::from_secs(20),
            auth_timeout: Duration::from_secs(10),
            reauth_timeout: REAUTH_TIMEOUT,
        }
    }

    /// The connect URL. The token never goes here.
    pub fn connect_url(&self) -> String {
        let mut q = vec!["recovery_capability=resync_v1".to_string()];
        if self.purpose == Purpose::Typing {
            q.push("purpose=typing".into());
        }
        if !self.caps.is_empty() {
            q.push(format!("caps={}", self.caps.join(",")));
        }
        // A request line needs a path: `wss://host?x` becomes `wss://host/?x`.
        let mut base = self.url.clone();
        let after_scheme = base.split_once("://").map_or("", |(_, r)| r);
        if !after_scheme.contains('/') {
            match base.find('?') {
                Some(i) => base.insert(i, '/'),
                None => base.push('/'),
            }
        }
        let sep = if base.contains('?') { '&' } else { '?' };
        format!("{base}{sep}{}", q.join("&"))
    }
}

/// Counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WsStats {
    pub connects: u32,
    pub reconnects: u32,
    pub frames: u64,
    pub pings_sent: u32,
    pub pongs: u32,
    pub dead_by_heartbeat: u32,
    /// Fresh tokens accepted on an open connection (no reconnect).
    pub reauths: u32,
    /// Fresh tokens that needed a new connection (another identity, no
    /// settled session, or no answer in time).
    pub reauth_reconnects: u32,
}

/// What [`WsTransport::reauthenticate`] did with a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reauth {
    /// The socket already uses this token.
    Unchanged,
    /// Sent as `AUTHENTICATE` on the open connection.
    InPlace,
    /// The socket is replaced with one authenticated by this token.
    Reconnecting,
}

/// Why the transport cannot continue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsError {
    /// The server refused the token; reconnecting with it would not help.
    AuthenticationFailed,
    Connect(String),
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsError::AuthenticationFailed => f.write_str("the server refused the access token"),
            WsError::Connect(e) => write!(f, "connect: {e}"),
        }
    }
}

impl std::error::Error for WsError {}

/// One live socket with reconnects.
pub struct WsTransport {
    opts: WsOptions,
    socket: Option<Socket>,
    /// The socket's readiness poll.
    io: Io,
    subscribed: Option<String>,
    attempt: u32,
    next_attempt_at: Option<Instant>,
    last_traffic: Instant,
    ping_sent_at: Option<Instant>,
    queue: VecDeque<Inbound>,
    pub stats: WsStats,
    typing: Option<Box<WsTransport>>,
    /// Failed attempts to open the typing socket, and when to try again.
    typing_attempt: u32,
    typing_next_at: Option<Instant>,
    failed: Option<WsError>,
    /// Who the open connection is authenticated as.
    identity: Option<String>,
    /// An in-place `AUTHENTICATE` waiting for its answer, until this time.
    reauth_deadline: Option<Instant>,
}

impl std::fmt::Debug for WsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsTransport")
            .field("opts", &self.opts)
            .field("connected", &self.socket.is_some())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

fn unit_random() -> f64 {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

impl WsTransport {
    /// Connects now (and authenticates). Fails only if the first attempt
    /// fails; later losses reconnect by themselves.
    pub fn connect(opts: WsOptions) -> Result<WsTransport, WsError> {
        let mut t = WsTransport {
            opts,
            socket: None,
            io: Io::new().map_err(|e| WsError::Connect(e.to_string()))?,
            subscribed: None,
            attempt: 0,
            next_attempt_at: None,
            last_traffic: Instant::now(),
            ping_sent_at: None,
            queue: VecDeque::new(),
            stats: WsStats::default(),
            typing: None,
            typing_attempt: 0,
            typing_next_at: None,
            failed: None,
            identity: None,
            reauth_deadline: None,
        };
        t.open()?;
        Ok(t)
    }

    fn open(&mut self) -> Result<(), WsError> {
        let deadline = Instant::now() + self.opts.auth_timeout.max(Duration::from_secs(10));
        let mut socket = wsio::connect(&self.opts.connect_url(), &mut self.io, deadline)
            .map_err(WsError::Connect)?;
        if let Err(e) = self.settle(&mut socket) {
            self.io.forget(&mut socket);
            return Err(e);
        }
        self.socket = Some(socket);
        self.identity = Some(session::identity_key(self.opts.token.as_deref()));
        self.reauth_deadline = None;
        self.stats.connects += 1;
        self.attempt = 0;
        self.next_attempt_at = None;
        self.last_traffic = Instant::now();
        self.ping_sent_at = None;
        Ok(())
    }

    /// Authenticates a fresh socket (waiting for `AUTHENTICATED`) and opens
    /// the subscribed wave again.
    fn settle(&mut self, socket: &mut Socket) -> Result<(), WsError> {
        let connect = |e: String| WsError::Connect(e);
        if let Some(token) = &self.opts.token {
            let auth =
                serde_json::json!({"type": "AUTHENTICATE", "access_token": token}).to_string();
            wsio::send(socket, &mut self.io, Message::text(auth), SEND_PATIENCE)
                .map_err(connect)?;
            let deadline = Instant::now() + self.opts.auth_timeout;
            'auth: loop {
                while let Some(m) = wsio::read(socket).map_err(|e| connect(e.to_string()))? {
                    let Message::Text(t) = m else { continue };
                    let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap_or_default();
                    match v.get("type").and_then(|x| x.as_str()) {
                        Some("AUTHENTICATED") => break 'auth,
                        Some("AUTHENTICATION_FAILED") => {
                            self.failed = Some(WsError::AuthenticationFailed);
                            return Err(WsError::AuthenticationFailed);
                        }
                        // Frames before the acknowledgement are kept, in order.
                        _ => self.queue.extend(decode_frame(t.as_str())),
                    }
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(WsError::Connect("no AUTHENTICATED in time".into()));
                }
                self.io.wait(Some(left));
            }
        }
        if let Some(wave) = &self.subscribed {
            let sub = serde_json::json!({"type": "SUBSCRIBE_TO_WAVE", "wave_id": wave}).to_string();
            wsio::send(socket, &mut self.io, Message::text(sub), SEND_PATIENCE).map_err(connect)?;
        }
        Ok(())
    }

    /// Drops the socket without a close handshake.
    fn forget_socket(&mut self) {
        if let Some(mut s) = self.socket.take() {
            self.io.forget(&mut s);
        }
    }

    /// Closes the socket politely.
    fn close_socket(&mut self) {
        if let Some(mut s) = self.socket.take() {
            wsio::close(&mut s, &mut self.io);
        }
    }

    /// Sends a text frame on the open socket; `false` if there is none or
    /// the send failed.
    fn send_text(&mut self, text: String) -> bool {
        match self.socket.as_mut() {
            Some(s) => wsio::send(s, &mut self.io, Message::text(text), SEND_PATIENCE).is_ok(),
            None => false,
        }
    }

    /// Drops the connection without a close handshake, as a network loss
    /// would. The next `next` call reconnects. For tests and for the app's
    /// "the network changed" signal.
    pub fn kill(&mut self) {
        self.forget_socket();
        self.schedule_reconnect();
    }

    fn schedule_reconnect(&mut self) {
        let delay = self.opts.backoff.delay(self.attempt, unit_random());
        self.next_attempt_at = Some(Instant::now() + delay);
    }

    fn lost(&mut self) {
        self.forget_socket();
        self.reauth_deadline = None;
        self.schedule_reconnect();
    }

    /// Gives the socket a fresh access token (the web's `reauthenticate`):
    /// in place on the open connection when the identity is the same,
    /// otherwise by replacing the connection. The typing socket follows.
    pub fn reauthenticate(&mut self, token: String) -> Reauth {
        if let Some(t) = self.typing.as_mut() {
            t.reauthenticate(token.clone());
        }
        self.typing_next_at = None;
        let open = self.socket.is_some() && self.failed.is_none();
        if open && self.opts.token.as_deref() == Some(token.as_str()) {
            return Reauth::Unchanged;
        }
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let same = self.identity.as_deref() == Some(session::identity_key(Some(&token)).as_str());
        let in_place =
            open && self.reauth_deadline.is_none() && same && session::usable(&token, now_s);
        self.opts.token = Some(token);
        if !same {
            // Frames already read belong to the previous identity.
            self.queue.clear();
        }
        if in_place {
            let auth = serde_json::json!({
                "type": "AUTHENTICATE",
                "access_token": self.opts.token,
            })
            .to_string();
            if self.send_text(auth) {
                self.reauth_deadline = Some(Instant::now() + self.opts.reauth_timeout);
                return Reauth::InPlace;
            }
        }
        // Another identity, or no settled session to update: start over.
        self.replace_now();
        self.stats.reauth_reconnects += 1;
        Reauth::Reconnecting
    }

    /// Drops the connection and reconnects at the next `next` call.
    fn replace_now(&mut self) {
        self.close_socket();
        self.failed = None;
        self.reauth_deadline = None;
        self.next_attempt_at = Some(Instant::now());
    }

    /// Who the open connection is authenticated as (the web's socket
    /// identity key), if it is open.
    pub fn identity(&self) -> Option<&str> {
        self.socket.as_ref().and(self.identity.as_deref())
    }

    /// Handles the server's answer to an in-place `AUTHENTICATE`. Returns
    /// whether the frame was one.
    fn on_auth_frame(&mut self, text: &str) -> bool {
        if !text.contains("AUTHENTICAT") {
            return false;
        }
        let kind = serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_string));
        match kind.as_deref() {
            Some("AUTHENTICATED") => {
                if self.reauth_deadline.take().is_some() {
                    self.identity = Some(session::identity_key(self.opts.token.as_deref()));
                    self.stats.reauths += 1;
                }
                true
            }
            Some("AUTHENTICATION_FAILED") => {
                // The server refused the token: disconnect, as the web does.
                // A newer token (`reauthenticate`) tries again.
                self.close_socket();
                self.reauth_deadline = None;
                self.failed = Some(WsError::AuthenticationFailed);
                true
            }
            _ => false,
        }
    }

    /// Whether a socket is open right now.
    pub fn is_connected(&self) -> bool {
        self.socket.is_some()
    }

    /// The typing socket, opened on first use and again after it was lost.
    /// After a failed attempt, the next one waits for the backoff delay.
    pub fn typing(&mut self) -> Result<&mut WsTransport, WsError> {
        if self.typing.as_ref().is_some_and(|t| !t.is_connected()) {
            self.typing = None;
        }
        if self.typing.is_none() {
            if self.typing_next_at.is_some_and(|at| Instant::now() < at) {
                return Err(WsError::Connect("typing socket is reconnecting".into()));
            }
            let mut o = self.opts.clone();
            o.purpose = Purpose::Typing;
            let connected = WsTransport::connect(o).and_then(|mut t| {
                if let Some(w) = self.subscribed.as_deref() {
                    t.subscribe(Some(w)).map_err(WsError::Connect)?;
                    if !t.is_connected() {
                        return Err(WsError::Connect("typing subscription failed".into()));
                    }
                }
                Ok(t)
            });
            let t = match connected {
                Ok(t) => t,
                Err(e) => {
                    let delay = self.opts.backoff.delay(self.typing_attempt, unit_random());
                    self.typing_attempt = self.typing_attempt.saturating_add(1);
                    self.typing_next_at = Some(Instant::now() + delay);
                    return Err(e);
                }
            };
            self.typing_attempt = 0;
            self.typing_next_at = None;
            self.typing = Some(Box::new(t));
        }
        Ok(self.typing.as_mut().map(|b| b.as_mut()).expect("set above"))
    }

    /// Sends `USER_IS_TYPING` for the subscribed wave on a typing socket:
    /// this one if it is a typing socket, otherwise the typing socket opened
    /// on first use.
    pub fn send_typing(&mut self) -> Result<(), WsError> {
        let wave = self
            .subscribed
            .clone()
            .ok_or_else(|| WsError::Connect("no wave open".into()))?;
        let msg = serde_json::json!({"type": "USER_IS_TYPING", "wave_id": wave}).to_string();
        let t = if self.opts.purpose == Purpose::Typing {
            self
        } else {
            self.typing()?
        };
        match t.socket.as_mut() {
            Some(s) => wsio::send(s, &mut t.io, Message::text(msg), SEND_PATIENCE)
                .map_err(WsError::Connect),
            None => Err(WsError::Connect("typing socket is reconnecting".into())),
        }
    }

    /// Closes politely.
    pub fn close(mut self) {
        self.close_socket();
        if let Some(t) = self.typing.take() {
            t.close();
        }
    }

    /// Reads everything received so far (readiness is edge-triggered) and
    /// handles it. Returns whether there was nothing.
    fn receive(&mut self) -> bool {
        let Some(socket) = self.socket.as_mut() else {
            return true;
        };
        let mut got = Vec::new();
        let mut broken = false;
        loop {
            match wsio::read(socket) {
                Ok(Some(m)) => got.push(m),
                Ok(None) => break,
                Err(_) => {
                    broken = true;
                    break;
                }
            }
        }
        let quiet = got.is_empty() && !broken;
        for msg in got {
            self.last_traffic = Instant::now();
            match msg {
                Message::Text(t) => {
                    self.stats.frames += 1;
                    if !self.on_auth_frame(t.as_str()) {
                        self.queue.extend(decode_frame(t.as_str()));
                    }
                }
                Message::Pong(_) => {
                    self.ping_sent_at = None;
                    self.stats.pongs += 1;
                }
                // tungstenite queues the pong itself; flush it.
                Message::Ping(_) => {
                    if let Some(s) = self.socket.as_mut() {
                        let _ = wsio::flush(s, &mut self.io, SEND_PATIENCE);
                    }
                }
                Message::Close(_) => self.lost(),
                _ => {}
            }
        }
        if broken {
            self.lost();
        }
        quiet
    }

    /// Reads the typing socket, which nobody else does: token answers, pings
    /// and closes. A lost one is dropped; `typing` opens it again.
    fn service_typing(&mut self) {
        let Some(t) = self.typing.as_mut() else {
            return;
        };
        t.receive();
        t.heartbeat();
        // Events are taken from the app socket only.
        t.queue.clear();
        let unanswered = t.reauth_deadline.is_some_and(|d| Instant::now() >= d);
        if (unanswered || !t.is_connected())
            && let Some(t) = self.typing.take()
        {
            t.close();
        }
    }

    fn heartbeat(&mut self) {
        let now = Instant::now();
        if let Some(sent) = self.ping_sent_at {
            if now.duration_since(sent) > self.opts.pong_timeout {
                self.stats.dead_by_heartbeat += 1;
                self.lost();
            }
            return;
        }
        if now.duration_since(self.last_traffic) >= self.opts.heartbeat
            && let Some(s) = self.socket.as_mut()
        {
            if wsio::send(
                s,
                &mut self.io,
                Message::Ping(Vec::new().into()),
                SEND_PATIENCE,
            )
            .is_ok()
            {
                self.ping_sent_at = Some(now);
                self.stats.pings_sent += 1;
            } else {
                self.lost();
            }
        }
    }
}

impl Transport for WsTransport {
    fn subscribe(&mut self, wave_id: Option<&str>) -> Result<(), String> {
        self.subscribed = wave_id.map(str::to_string);
        let msg = serde_json::json!({"type": "SUBSCRIBE_TO_WAVE", "wave_id": wave_id}).to_string();
        if self.socket.is_some() && !self.send_text(msg) {
            self.lost();
        }
        Ok(())
    }

    fn next(&mut self, timeout: Duration) -> Result<Option<Inbound>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(ev) = self.queue.pop_front() {
                return Ok(Some(ev));
            }
            if let Some(e) = &self.failed {
                return Err(e.to_string());
            }
            self.service_typing();
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            if self.socket.is_none() {
                let at = *self.next_attempt_at.get_or_insert(now);
                if now < at {
                    std::thread::sleep((at - now).min(deadline - now));
                    continue;
                }
                self.attempt += 1;
                match self.open() {
                    Ok(()) => {
                        self.stats.reconnects += 1;
                        self.queue.push_front(Inbound::Reconnected);
                    }
                    Err(WsError::AuthenticationFailed) => {
                        return Err(WsError::AuthenticationFailed.to_string());
                    }
                    Err(_) => self.schedule_reconnect(),
                }
                continue;
            }
            if self.reauth_deadline.is_some_and(|d| now >= d) {
                // No answer to the fresh token: replace the socket.
                self.replace_now();
                self.stats.reauth_reconnects += 1;
                continue;
            }
            // A pong may have arrived while the caller was busy.
            let quiet = self.receive();
            if self.socket.is_some() {
                self.heartbeat();
            }
            if self.socket.is_none() {
                continue;
            }
            if quiet {
                // Sleep until traffic, the caller's deadline, or the next
                // heartbeat or re-authentication step.
                let mut until = deadline;
                let beat = match self.ping_sent_at {
                    Some(sent) => sent + self.opts.pong_timeout,
                    None => self.last_traffic + self.opts.heartbeat,
                };
                until = until.min(beat);
                if let Some(d) = self.reauth_deadline {
                    until = until.min(d);
                }
                let left = until.saturating_duration_since(Instant::now());
                self.io.wait(Some(left.max(Duration::from_millis(1))));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two frames arrive together; the host reads one, then takes `next`.
    fn after_a_burst(next: &str) -> Inbound {
        let (url, _seen, push) = server();
        let opts = WsOptions::new(&url, Some(tok("0xabc", "r", 1)), Purpose::App);
        let mut t = WsTransport::connect(opts).unwrap();
        for g in ["0x01", "0x02"] {
            push.send(format!(
                r#"{{"type":"E2EE_WELCOME","data":{{"group":"{g}"}}}}"#
            ))
            .unwrap();
            // The server sends one frame per wake-up. Let each arrive, so the
            // client reads both at once.
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(matches!(
            t.next(Duration::from_secs(2)),
            Ok(Some(Inbound::E2ee(_)))
        ));
        assert_eq!(t.queue.len(), 1);
        t.reauthenticate(tok(next, "r", 2));
        t.next(Duration::from_secs(5)).unwrap().unwrap()
    }

    #[test]
    fn frames_for_the_previous_account_are_dropped_on_a_switch() {
        assert_eq!(after_a_burst("0xdef"), Inbound::Reconnected);
    }

    #[test]
    fn a_rotated_token_keeps_frames_already_read() {
        assert!(matches!(after_a_burst("0xabc"), Inbound::E2ee(_)));
    }

    #[test]
    fn urls_carry_capabilities_never_the_token() {
        let mut o = WsOptions::new(STAGING_WS, Some("secret-token".into()), Purpose::Typing);
        o.caps = vec!["batch_v1".into()];
        let url = o.connect_url();
        assert_eq!(
            url,
            "wss://ws.staging.6529.io/?recovery_capability=resync_v1&purpose=typing&caps=batch_v1"
        );
        assert!(!url.contains("secret"));
        assert!(!format!("{o:?}").contains("secret"));
        let app = WsOptions::new(STAGING_WS, None, Purpose::App).connect_url();
        assert_eq!(
            app,
            "wss://ws.staging.6529.io/?recovery_capability=resync_v1"
        );
    }

    use crate::session::test_token;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex, mpsc};

    /// What the fake server saw: per connection, the tokens it was given.
    type Seen = Arc<Mutex<Vec<Vec<String>>>>;

    /// Test tokens issued at these times get no answer, or a refusal.
    const SILENT: i64 = 777;
    const REFUSED: i64 = 666;
    /// Pushed to a connection, this makes the server drop it.
    const HANG_UP: &str = "hang up";

    /// A local app-socket server: answers `AUTHENTICATE` with `AUTHENTICATED`,
    /// except for tokens issued at [`SILENT`] (no answer) or [`REFUSED`]
    /// (`AUTHENTICATION_FAILED`). Frames sent to `push` go to the newest
    /// connection.
    fn server() -> (String, Seen, Push) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let (tx, pushed) = mpsc::channel::<String>();
        let pushed = Arc::new(Mutex::new(pushed));
        let newest: Arc<Mutex<Option<wsio::Wake>>> = Arc::default();
        let push = Push {
            tx,
            newest: newest.clone(),
        };
        let s = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let (seen, pushed, newest) = (s.clone(), pushed.clone(), newest.clone());
                let index = {
                    let mut v = seen.lock().unwrap();
                    v.push(Vec::new());
                    v.len() - 1
                };
                std::thread::spawn(move || {
                    let mut io = Io::new().unwrap();
                    *newest.lock().unwrap() = Some(io.wake_handle());
                    let deadline = Instant::now() + Duration::from_secs(10);
                    let Ok(p) = wsio::Pending::from_std(stream) else {
                        return;
                    };
                    let Ok(mut ws) = wsio::accept(p, &mut io, deadline) else {
                        return;
                    };
                    let patience = Duration::from_secs(10);
                    loop {
                        if seen.lock().unwrap().len() == index + 1
                            && let Ok(f) = pushed.lock().unwrap().try_recv()
                            && (f == HANG_UP
                                || wsio::send(&mut ws, &mut io, Message::text(f), patience)
                                    .is_err())
                        {
                            return;
                        }
                        loop {
                            let t = match wsio::read(&mut ws) {
                                Ok(None) => break,
                                Ok(Some(Message::Text(t))) => t,
                                Ok(Some(Message::Close(_))) | Err(_) => return,
                                Ok(Some(_)) => continue,
                            };
                            let v: serde_json::Value =
                                serde_json::from_str(t.as_str()).unwrap_or_default();
                            if v["type"] != "AUTHENTICATE" {
                                continue;
                            }
                            let token = v["access_token"].as_str().unwrap_or("").to_string();
                            seen.lock().unwrap()[index].push(token.clone());
                            let iat = crate::session::claims(&token).and_then(|c| c.iat);
                            let answer = match iat {
                                Some(SILENT) => continue,
                                Some(REFUSED) => "AUTHENTICATION_FAILED",
                                _ => "AUTHENTICATED",
                            };
                            let frame = Message::text(format!(r#"{{"type":"{answer}"}}"#));
                            let _ = wsio::send(&mut ws, &mut io, frame, patience);
                        }
                        // Sleep until the client sends or a push arrives.
                        io.wait(None);
                    }
                });
            }
        });
        (url, seen, push)
    }

    /// Frames for the test server's newest connection.
    struct Push {
        tx: mpsc::Sender<String>,
        newest: Arc<Mutex<Option<wsio::Wake>>>,
    }

    impl Push {
        fn send(&self, f: String) -> Result<(), mpsc::SendError<String>> {
            self.tx.send(f)?;
            if let Some(w) = self.newest.lock().unwrap().as_ref() {
                w.wake();
            }
            Ok(())
        }
    }

    /// A test token issued at `iat`, valid for the next hour.
    fn tok(sub: &str, role: &str, iat: i64) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        test_token(serde_json::json!({"sub": sub, "role": role, "iat": iat, "exp": now + 3600}))
    }

    /// Reads until `cond` holds or a few seconds pass.
    fn pump_until(
        t: &mut WsTransport,
        mut cond: impl FnMut(&WsTransport, &[Inbound]) -> bool,
    ) -> Vec<Inbound> {
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end && !cond(t, &got) {
            if let Ok(Some(ev)) = t.next(Duration::from_millis(50)) {
                got.push(ev);
            }
        }
        assert!(cond(t, &got), "timed out: {:?} {got:?}", t.stats);
        got
    }

    #[test]
    fn a_rotated_token_re_authenticates_the_open_connection() {
        let (url, seen, push) = server();
        let first = tok("0xabc", "r", 1);
        let mut opts = WsOptions::new(&url, Some(first.clone()), Purpose::App);
        opts.reauth_timeout = Duration::from_millis(300);
        let mut t = WsTransport::connect(opts).unwrap();
        assert_eq!(t.identity(), Some("wallet:0xabc|role:r"));
        assert_eq!(t.reauthenticate(first.clone()), Reauth::Unchanged);
        // Same wallet and role: in place, on the same connection.
        let rotated = tok("0xABC", "R", 2);
        assert_eq!(t.reauthenticate(rotated.clone()), Reauth::InPlace);
        pump_until(&mut t, |t, _| t.stats.reauths == 1);
        assert_eq!((t.stats.connects, t.stats.reconnects), (1, 0));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![vec![first.clone(), rotated.clone()]]
        );
        // Hints keep arriving on it.
        push.send(r#"{"type":"E2EE_WELCOME","data":{"group":"0x01"}}"#.into())
            .unwrap();
        let got = pump_until(&mut t, |_, got| !got.is_empty());
        assert!(matches!(got[0], Inbound::E2ee(_)), "{got:?}");
        // Another identity: a new connection, signalled as a reconnect.
        let other = tok("0xdef", "r", 3);
        assert_eq!(t.reauthenticate(other.clone()), Reauth::Reconnecting);
        let got = pump_until(&mut t, |t, _| t.stats.reconnects == 1);
        assert!(got.contains(&Inbound::Reconnected));
        assert_eq!(seen.lock().unwrap()[1], vec![other.clone()]);
        assert_eq!(t.identity(), Some("wallet:0xdef|role:r"));
    }

    #[test]
    fn a_pong_that_waited_for_a_busy_caller_counts() {
        let (url, _seen, _push) = server();
        let mut opts = WsOptions::new(&url, Some(tok("0xabc", "r", 1)), Purpose::App);
        opts.heartbeat = Duration::from_millis(100);
        opts.pong_timeout = Duration::from_millis(200);
        let mut t = WsTransport::connect(opts).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        // Sends the ping and returns before the pong is read.
        t.heartbeat();
        assert_eq!(t.stats.pings_sent, 1);
        // The caller is busy for longer than the pong timeout.
        std::thread::sleep(Duration::from_millis(400));
        let _ = t.next(Duration::from_millis(20));
        assert_eq!(t.stats.dead_by_heartbeat, 0);
        assert_eq!(t.stats.pongs, 1);
        assert!(t.is_connected());
    }

    #[test]
    fn a_server_that_never_answers_a_ping_is_dropped() {
        // Accepts the connection, then never reads again.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (done, wait) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut io = Io::new().unwrap();
            let p = wsio::Pending::from_std(stream).unwrap();
            let _ws = wsio::accept(p, &mut io, Instant::now() + Duration::from_secs(5)).unwrap();
            let _ = wait.recv();
        });
        let mut opts = WsOptions::new(&url, None, Purpose::App);
        opts.heartbeat = Duration::from_millis(50);
        opts.pong_timeout = Duration::from_millis(100);
        let mut t = WsTransport::connect(opts).unwrap();
        pump_until(&mut t, |t, _| t.stats.dead_by_heartbeat == 1);
        drop(done);
        server.join().unwrap();
    }

    #[test]
    fn an_unanswered_or_refused_token_is_handled_as_on_the_web() {
        let (url, seen, _push) = server();
        let mut opts = WsOptions::new(&url, Some(tok("0xabc", "r", SILENT)), Purpose::App);
        opts.auth_timeout = Duration::from_millis(200);
        opts.reauth_timeout = Duration::from_millis(200);
        // The first connection needs an answer: a silent server fails it.
        assert!(WsTransport::connect(opts.clone()).is_err());
        opts.token = Some(tok("0xabc", "r", 1));
        let mut t = WsTransport::connect(opts).unwrap();
        // No answer to an in-place token in time: the socket is replaced.
        assert_eq!(t.reauthenticate(tok("0xabc", "r", SILENT)), Reauth::InPlace);
        pump_until(&mut t, |t, _| t.stats.reauth_reconnects == 1);
        assert_eq!(t.stats.reauths, 0);
        // A newer token brings it back at once.
        assert_eq!(t.reauthenticate(tok("0xabc", "r", 2)), Reauth::Reconnecting);
        pump_until(&mut t, |t, _| t.is_connected());
        // A refused in-place token disconnects, as on the web ...
        assert_eq!(
            t.reauthenticate(tok("0xabc", "r", REFUSED)),
            Reauth::InPlace
        );
        let end = Instant::now() + Duration::from_secs(5);
        let mut failed = false;
        while Instant::now() < end && !failed {
            failed = t.next(Duration::from_millis(50)).is_err();
        }
        assert!(failed, "a refused token stops the socket");
        assert!(!t.is_connected());
        // ... and a newer one tries again.
        assert_eq!(t.reauthenticate(tok("0xabc", "r", 3)), Reauth::Reconnecting);
        pump_until(&mut t, |t, _| t.is_connected());
        assert_eq!(t.identity(), Some("wallet:0xabc|role:r"));
        assert!(seen.lock().unwrap().len() >= 4);
    }

    fn typing_client() -> (WsTransport, Seen, Push) {
        let (url, seen, push) = server();
        let opts = WsOptions::new(&url, Some(tok("0xabc", "r", 1)), Purpose::App);
        let mut t = WsTransport::connect(opts).unwrap();
        t.subscribe(Some("w1")).unwrap();
        t.send_typing().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
        (t, seen, push)
    }

    /// Reads the app socket for a moment, as the pump does.
    fn pump_for(t: &mut WsTransport, d: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            let _ = t.next(Duration::from_millis(20));
        }
    }

    #[test]
    fn typing_still_works_after_two_token_rotations() {
        let (mut t, seen, _push) = typing_client();
        for iat in [2, 3] {
            t.reauthenticate(tok("0xabc", "r", iat));
            pump_for(&mut t, Duration::from_millis(300));
        }
        t.send_typing().unwrap();
        // Both rotations were accepted on the same typing connection.
        assert_eq!(seen.lock().unwrap().len(), 2);
        assert_eq!(seen.lock().unwrap()[1].len(), 3);
    }

    #[test]
    fn a_closed_typing_socket_is_opened_again() {
        let (mut t, seen, push) = typing_client();
        push.send(HANG_UP.into()).unwrap();
        pump_for(&mut t, Duration::from_millis(300));
        t.send_typing().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 3);
        assert_eq!(t.stats.connects, 1, "the app socket is untouched");
    }

    #[test]
    fn a_failing_typing_socket_is_not_retried_at_once() {
        let (url, seen, _push) = server();
        let opts = WsOptions::new(&url, Some(tok("0xabc", "r", 1)), Purpose::App);
        let mut t = WsTransport::connect(opts).unwrap();
        t.subscribe(Some("w1")).unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        t.opts.url = format!("ws://{}", closed.local_addr().unwrap());
        drop(closed);
        assert!(t.send_typing().is_err());
        // The endpoint works again, but the delay has not passed.
        t.opts.url = url;
        assert!(t.send_typing().is_err());
        assert_eq!(seen.lock().unwrap().len(), 1);
        // A fresh token tries at once.
        t.reauthenticate(tok("0xabc", "r", 2));
        t.send_typing().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn backoff_grows_caps_and_jitters() {
        let b = WEB_BACKOFF;
        assert_eq!(b.delay(0, 0.5), Duration::from_secs(2));
        assert_eq!(b.delay(1, 0.5), Duration::from_secs(3));
        assert_eq!(b.delay(20, 0.5), Duration::from_secs(30));
        assert_eq!(b.delay(20, 0.0), Duration::from_millis(22_500));
        assert!(b.delay(20, 0.999_999) <= Duration::from_millis(37_500));
        let u = unit_random();
        assert!((0.0..1.0).contains(&u));
    }
}
