//! WebSockets on non-blocking sockets, woken by readiness, never by receive
//! timeouts.
//!
//! On Windows, a blocking receive that reaches its `SO_RCVTIMEO` can fail
//! with `ERROR_IO_PENDING` (os error 997) instead of a timeout, and
//! Microsoft documents the socket as indeterminate after a receive timeout.
//! Polling sockets with short receive timeouts therefore dropped links under
//! load. Here every socket is non-blocking and registered with a readiness
//! poll ([`mio`]). Its owner thread sleeps in [`Io::wait`] until a socket is
//! ready, another thread wakes it through a [`Mailbox`], or the owner's own
//! deadline (a keepalive, a reconnect) passes. Then it reads until the socket
//! would block. A write that finds the send buffer full waits for
//! writability the same way.
//!
//! Readiness is edge-triggered: an owner reads every socket until it would
//! block (and drains its mailbox) before each [`Io::wait`].
//!
//! Each [`Io`] holds a poll and a waker (on Linux an epoll and an eventfd
//! descriptor), so a link costs three descriptors per side instead of one.
//! A relay serving many clients needs its open-file limit raised to match.

use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token, Waker};
use std::io::{self, ErrorKind};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::HandshakeError;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

/// A WebSocket on a non-blocking socket (TLS for `wss://`).
pub type Ws = WebSocket<MaybeTlsStream<TcpStream>>;

/// Sockets share one token: owners read every socket after a wake.
const SOCKET: Token = Token(0);
const WAKE: Token = Token(1);

/// One thread's readiness poll: its sockets, and a waker for other threads.
pub struct Io {
    poll: Poll,
    events: Events,
    waker: Arc<Waker>,
    /// A send waited for writability and may have taken a readiness event
    /// meant for the owner's next wait: that wait returns at once.
    missed: bool,
}

impl std::fmt::Debug for Io {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Io").finish_non_exhaustive()
    }
}

impl Io {
    pub fn new() -> io::Result<Io> {
        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKE)?);
        Ok(Io {
            poll,
            events: Events::with_capacity(16),
            waker,
            missed: false,
        })
    }

    /// Sleeps until a watched socket is ready, the waker fires, or `timeout`
    /// passes (`None`: no limit). Spurious returns are possible. Call it
    /// only after reading every socket until it would block.
    pub fn wait(&mut self, timeout: Option<Duration>) {
        if std::mem::take(&mut self.missed) {
            return;
        }
        self.sleep(timeout);
    }

    /// A wait inside a send: the owner must read again before sleeping.
    fn wait_to_send(&mut self, timeout: Duration) {
        self.missed = true;
        self.sleep(Some(timeout));
    }

    fn sleep(&mut self, timeout: Option<Duration>) {
        match self.poll.poll(&mut self.events, timeout) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // Never spin on a broken poll.
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }

    /// A handle that wakes this thread's [`Io::wait`] from another thread.
    pub fn wake_handle(&self) -> Wake {
        Wake(self.waker.clone())
    }

    /// Watches a socket for reads. Writability is watched only while a send
    /// waits for it: on Windows, mio re-arms every interest after each read
    /// that would block, so an idle (always writable) socket watched for
    /// writes would wake its owner at once, over and over.
    fn watch(&self, s: &mut impl mio::event::Source) -> io::Result<()> {
        self.poll.registry().register(s, SOCKET, Interest::READABLE)
    }

    fn watch_writes(&self, ws: &mut Ws, on: bool) {
        let interest = if on {
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        };
        if let Some(s) = tcp(ws) {
            let _ = self.poll.registry().reregister(s, SOCKET, interest);
        }
    }

    /// Stops watching `ws`'s socket (before dropping it).
    pub fn forget(&self, ws: &mut Ws) {
        if let Some(s) = tcp(ws) {
            let _ = self.poll.registry().deregister(s);
        }
    }
}

/// Wakes a thread sleeping in [`Io::wait`] (to notice a stop flag, say).
#[derive(Clone)]
pub struct Wake(Arc<Waker>);

impl std::fmt::Debug for Wake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wake")
    }
}

impl Wake {
    pub fn wake(&self) {
        let _ = self.0.wake();
    }
}

/// A channel to a thread that sleeps in [`Io::wait`]: sending wakes it.
pub struct Mailbox<T> {
    tx: Sender<T>,
    waker: Wake,
}

impl<T> Clone for Mailbox<T> {
    fn clone(&self) -> Self {
        Mailbox {
            tx: self.tx.clone(),
            waker: self.waker.clone(),
        }
    }
}

impl<T> std::fmt::Debug for Mailbox<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mailbox").finish_non_exhaustive()
    }
}

impl<T> Mailbox<T> {
    /// A mailbox for the thread that owns `io`, and its receiving end.
    pub fn new(io: &Io) -> (Mailbox<T>, Receiver<T>) {
        let (tx, rx) = mpsc::channel();
        (
            Mailbox {
                tx,
                waker: io.wake_handle(),
            },
            rx,
        )
    }

    /// Queues `t` and wakes the owner; `Err(t)` once the owner is gone.
    pub fn send(&self, t: T) -> Result<(), T> {
        self.tx.send(t).map_err(|e| e.0)?;
        self.waker.wake();
        Ok(())
    }

    /// Wakes the owner without a message (to notice a stop flag).
    pub fn wake(&self) {
        self.waker.wake();
    }
}

fn tcp(ws: &mut Ws) -> Option<&mut TcpStream> {
    match ws.get_mut() {
        MaybeTlsStream::Plain(s) => Some(s),
        MaybeTlsStream::Rustls(s) => Some(&mut s.sock),
        _ => None,
    }
}

/// Whether a tungstenite error only means "nothing more until the socket
/// is ready again".
pub fn would_block(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(io) if io.kind() == ErrorKind::WouldBlock)
}

fn adopt(tcp: std::net::TcpStream) -> io::Result<TcpStream> {
    tcp.set_nodelay(true)?;
    tcp.set_nonblocking(true)?;
    Ok(TcpStream::from_std(tcp))
}

/// Connects to a `ws://` or `wss://` URL, TLS and the WebSocket handshake
/// included, by `deadline`.
pub fn connect(url: &str, io: &mut Io, deadline: Instant) -> Result<Ws, String> {
    let request = url.into_client_request().map_err(|e| e.to_string())?;
    let uri = request.uri();
    let tls = match uri.scheme_str() {
        Some("ws") => false,
        Some("wss") => true,
        _ => return Err(format!("not a ws:// or wss:// URL: {url}")),
    };
    let host = uri.host().ok_or("the URL has no host")?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let mut last = format!("no address for {host}");
    let mut found = None;
    for addr in (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
    {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            last = "no connection in time".into();
            break;
        }
        match std::net::TcpStream::connect_timeout(&addr, left) {
            Ok(s) => {
                found = Some(s);
                break;
            }
            Err(e) => last = e.to_string(),
        }
    }
    let mut stream = adopt(found.ok_or(last)?).map_err(|e| e.to_string())?;
    io.watch(&mut stream).map_err(|e| e.to_string())?;
    let mut shake = tungstenite::client_tls_with_config(request, stream, None, None);
    loop {
        match shake {
            Ok((ws, _)) => return Ok(ws),
            Err(HandshakeError::Failure(e)) => return Err(e.to_string()),
            Err(HandshakeError::Interrupted(mid)) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("no WebSocket handshake in time".into());
                }
                io.wait(Some(left));
                shake = mid.handshake();
            }
        }
    }
}

/// A listening socket watched by an [`Io`]: accept until it would block
/// before each wait.
pub struct Listener(TcpListener);

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Listener")
            .field(&self.0.local_addr().ok())
            .finish()
    }
}

impl Listener {
    pub fn new(l: std::net::TcpListener, io: &Io) -> io::Result<Listener> {
        l.set_nonblocking(true)?;
        let mut l = TcpListener::from_std(l);
        io.poll
            .registry()
            .register(&mut l, SOCKET, Interest::READABLE)?;
        Ok(Listener(l))
    }

    /// A waiting connection; `None` once there is none.
    pub fn accept(&self) -> io::Result<Option<Pending>> {
        match self.0.accept() {
            Ok((s, _)) => Ok(Some(Pending(s))),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// An accepted connection before its handshake, to hand to its own thread.
#[derive(Debug)]
pub struct Pending(TcpStream);

impl Pending {
    /// A connection from a `std` listener (made non-blocking).
    pub fn from_std(s: std::net::TcpStream) -> io::Result<Pending> {
        adopt(s).map(Pending)
    }
}

/// Takes a client's connection (plain WebSocket), handshake included, by
/// `deadline`.
pub fn accept(pending: Pending, io: &mut Io, deadline: Instant) -> Result<Ws, String> {
    let mut stream = pending.0;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    io.watch(&mut stream).map_err(|e| e.to_string())?;
    let mut shake = tungstenite::accept(MaybeTlsStream::Plain(stream));
    loop {
        match shake {
            Ok(ws) => return Ok(ws),
            Err(HandshakeError::Failure(e)) => return Err(e.to_string()),
            Err(HandshakeError::Interrupted(mid)) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("no WebSocket handshake in time".into());
                }
                io.wait(Some(left));
                shake = mid.handshake();
            }
        }
    }
}

/// Passes frames between a client and `upstream` until either side ends,
/// letting `alter` rewrite each text frame from upstream. For test proxies.
pub fn proxy(
    client: Pending,
    upstream: &str,
    mut alter: impl FnMut(String) -> String,
) -> Result<(), String> {
    let mut io = Io::new().map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut down = accept(client, &mut io, deadline)?;
    let mut up = connect(upstream, &mut io, deadline)?;
    let patience = Duration::from_secs(10);
    loop {
        let mut moved = false;
        while let Some(m) = read(&mut down).map_err(|e| e.to_string())? {
            match m {
                Message::Text(t) => {
                    send(&mut up, &mut io, Message::text(t.as_str()), patience)?;
                    moved = true;
                }
                Message::Close(_) => return Ok(()),
                _ => {}
            }
        }
        while let Some(m) = read(&mut up).map_err(|e| e.to_string())? {
            match m {
                Message::Text(t) => {
                    let text = alter(t.as_str().to_string());
                    send(&mut down, &mut io, Message::text(text), patience)?;
                    moved = true;
                }
                Message::Close(_) => return Ok(()),
                _ => {}
            }
        }
        if !moved {
            io.wait(None);
        }
    }
}

/// The next message already received; `None` once the socket would block.
pub fn read(ws: &mut Ws) -> Result<Option<Message>, tungstenite::Error> {
    match ws.read() {
        Ok(m) => Ok(Some(m)),
        Err(e) if would_block(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Sends `msg`, waiting at most `patience` while the send buffer is full.
pub fn send(ws: &mut Ws, io: &mut Io, msg: Message, patience: Duration) -> Result<(), String> {
    match ws.write(msg) {
        // Queued in the WebSocket's buffer either way.
        Ok(()) => {}
        Err(e) if would_block(&e) => {}
        Err(e) => return Err(e.to_string()),
    }
    flush(ws, io, patience)
}

/// Writes out what is queued (a pong, a close), waiting at most `patience`.
pub fn flush(ws: &mut Ws, io: &mut Io, patience: Duration) -> Result<(), String> {
    let deadline = Instant::now() + patience;
    let mut watching = false;
    let result = loop {
        match ws.flush() {
            Ok(()) => break Ok(()),
            Err(e) if would_block(&e) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break Err("the peer is not reading (send buffer full)".into());
                }
                if !watching {
                    io.watch_writes(ws, true);
                    watching = true;
                }
                io.wait_to_send(left);
            }
            Err(e) => break Err(e.to_string()),
        }
    };
    if watching {
        io.watch_writes(ws, false);
    }
    result
}

/// Starts the close handshake and stops watching the socket; drop `ws`
/// after.
pub fn close(ws: &mut Ws, io: &mut Io) {
    let _ = ws.close(None);
    let _ = flush(ws, io, Duration::from_secs(1));
    io.forget(ws);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both ends exchange a burst while each waits only on readiness.
    #[test]
    fn a_socket_pair_exchanges_frames_without_receive_timeouts() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut io = Io::new().unwrap();
            let p = Pending::from_std(s).unwrap();
            let mut ws = accept(p, &mut io, Instant::now() + Duration::from_secs(10)).unwrap();
            // Echo until the client closes.
            let mut echoed = 0;
            'echo: loop {
                loop {
                    match read(&mut ws) {
                        Ok(Some(Message::Text(t))) => {
                            let back = Message::text(t.as_str());
                            send(&mut ws, &mut io, back, Duration::from_secs(10)).unwrap();
                            echoed += 1;
                        }
                        Ok(Some(Message::Close(_))) | Err(_) => break 'echo,
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                    }
                }
                io.wait(Some(Duration::from_secs(10)));
            }
            echoed
        });
        let mut io = Io::new().unwrap();
        let mut ws = connect(&url, &mut io, Instant::now() + Duration::from_secs(10)).unwrap();
        let mut got = 0;
        let take = |ws: &mut Ws, got: &mut usize| {
            while let Some(m) = read(ws).unwrap() {
                if let Message::Text(t) = m {
                    assert!(t.as_str().starts_with(&format!("frame {got} ")));
                    *got += 1;
                }
            }
        };
        for i in 0..200 {
            let text = format!("frame {i} {}", "x".repeat(i * 50));
            send(
                &mut ws,
                &mut io,
                Message::text(text),
                Duration::from_secs(10),
            )
            .unwrap();
            take(&mut ws, &mut got);
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while got < 200 && Instant::now() < deadline {
            take(&mut ws, &mut got);
            if got < 200 {
                io.wait(Some(Duration::from_millis(500)));
            }
        }
        assert_eq!(got, 200);
        close(&mut ws, &mut io);
        assert_eq!(server.join().unwrap(), 200);
    }

    /// Frames that arrive together (one segment, one readiness event) are
    /// all read before the next wait. On Linux readiness is edge-triggered:
    /// an owner that waited after the first frame would wait forever.
    #[test]
    fn frames_sent_back_to_back_are_all_read_after_one_wake() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (go, ready) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut ws = tungstenite::accept(s).unwrap();
            ready.recv().unwrap();
            // Three frames in one buffer, written by one flush.
            for i in 0..3 {
                ws.write(Message::text(format!("burst {i}"))).unwrap();
            }
            ws.flush().unwrap();
            // Keep the socket open until the client has read them.
            let _ = ws.read();
        });
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let mut io = Io::new().unwrap();
            let mut ws = connect(&url, &mut io, Instant::now() + Duration::from_secs(10)).unwrap();
            go.send(()).unwrap();
            let mut got = Vec::new();
            while got.len() < 3 {
                while let Some(m) = read(&mut ws).unwrap() {
                    if let Message::Text(t) = m {
                        got.push(t.as_str().to_string());
                    }
                }
                if got.len() < 3 {
                    io.wait(None);
                }
            }
            close(&mut ws, &mut io);
            let _ = done.send(got);
        });
        // A test timeout: a lost wake-up hangs the reader, never this test.
        let got = result
            .recv_timeout(Duration::from_secs(20))
            .expect("the reader hung waiting for frames it already had");
        assert_eq!(got, ["burst 0", "burst 1", "burst 2"]);
        server.join().unwrap();
    }

    #[test]
    fn a_mailbox_wakes_its_owner() {
        let mut io = Io::new().unwrap();
        let (mb, rx) = Mailbox::<u32>::new(&io);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            mb.send(7).unwrap();
        });
        let start = Instant::now();
        io.wait(Some(Duration::from_secs(20)));
        assert!(start.elapsed() < Duration::from_secs(10));
        t.join().unwrap();
        assert_eq!(rx.try_recv().unwrap(), 7);
    }
}
