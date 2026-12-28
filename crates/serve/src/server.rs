//! The listener, the connection threads and the server's lifetime: the data
//! directory lock, the stdin lifeline and the stop channel.

use crate::api::{self, BuildInfo, Context};
use crate::auth::{Bound, Token};
use crate::http::{self, MAX_HEAD, Response};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

/// The ready line's format version.
pub const READY_VERSION: u32 = 1;
/// The environment variable of the desktop's lifeline contract.
pub const LIFELINE_ENV: &str = "DESKTOP_STDIN_LIFELINE";
/// The default listen address: loopback, a port the OS chooses.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:0";

/// Per-connection limits (docs/serve.md, "Limits").
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// From accept to the end of the request head.
    pub head_timeout: Duration,
    /// For writing the response.
    pub write_timeout: Duration,
    /// Connections in progress; any more are closed at once.
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            head_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            max_connections: 16,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// The profile directory. Locked while serving; only `store.db`'s
    /// existence is ever reported from it.
    pub data_dir: PathBuf,
    /// `127.0.0.1:<port>` or `[::1]:<port>` (see `parse_listen`).
    pub listen: SocketAddr,
    pub build: BuildInfo,
    /// Stop when stdin reaches end of file (`DESKTOP_STDIN_LIFELINE=1`).
    pub lifeline: bool,
    /// Install the process's signal handlers. Off in in-process tests.
    pub signals: bool,
    pub limits: Limits,
}

/// Accepts only the literal loopback addresses, `127.0.0.1` and `::1`.
pub fn parse_listen(s: &str) -> Result<SocketAddr, String> {
    let err = || "--listen must be 127.0.0.1:<port> or [::1]:<port>".to_string();
    let addr: SocketAddr = s.parse().map_err(|_| err())?;
    match addr {
        SocketAddr::V4(a) if *a.ip() == Ipv4Addr::LOCALHOST => Ok(addr),
        SocketAddr::V6(a)
            if *a.ip() == Ipv6Addr::LOCALHOST && a.scope_id() == 0 && a.flowinfo() == 0 =>
        {
            Ok(addr)
        }
        _ => Err(err()),
    }
}

/// One diagnostic line on stderr. Never panics: the host may have closed
/// its end of the pipe, and a failed log must not stop the server.
fn log(msg: &str) {
    let _ = writeln!(std::io::stderr().lock(), "c6529 serve: {msg}");
}

/// Lines that any local process can cause (refused requests, failed
/// accepts) go through this: at most `NOISY_PER_WINDOW` per `NOISY_WINDOW`,
/// then one line counting what was dropped.
struct Noisy {
    start: Option<Instant>,
    logged: u32,
    suppressed: u64,
}

const NOISY_WINDOW: Duration = Duration::from_secs(10);
const NOISY_PER_WINDOW: u32 = 20;
static NOISY: std::sync::Mutex<Noisy> = std::sync::Mutex::new(Noisy {
    start: None,
    logged: 0,
    suppressed: 0,
});

fn log_noisy(msg: &str) {
    let Ok(mut n) = NOISY.lock() else {
        return;
    };
    let now = Instant::now();
    if n.start
        .is_none_or(|t| now.duration_since(t) >= NOISY_WINDOW)
    {
        if n.suppressed > 0 {
            log(&format!(
                "{} similar lines suppressed in {} s",
                n.suppressed,
                NOISY_WINDOW.as_secs()
            ));
        }
        *n = Noisy {
            start: Some(now),
            logged: 0,
            suppressed: 0,
        };
    }
    if n.logged < NOISY_PER_WINDOW {
        n.logged += 1;
        drop(n);
        log(msg);
    } else {
        n.suppressed += 1;
    }
}

/// Out of descriptors or buffers: the only accept errors worth a pause.
/// Per-connection errors (a peer that reset or aborted before accept) are
/// something any local process can cause, so they never slow the loop.
fn is_exhaustion(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            e.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        )
    }
    #[cfg(windows)]
    {
        // WSAEMFILE, WSAENOBUFS.
        matches!(e.raw_os_error(), Some(10024 | 10055))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        true
    }
}

/// A running server. Dropping it releases the data directory lock; the
/// accept thread ends with the process.
#[derive(Debug)]
pub struct Server {
    pub bound: Bound,
    token: Token,
    stop: Sender<String>,
    stopped: Receiver<String>,
    _lock: File,
}

impl Server {
    /// The one line written to stdout. The only place the token appears.
    pub fn ready_line(&self) -> String {
        let host = if self.bound.v6 { "::1" } else { "127.0.0.1" };
        format!(
            r#"{{"v":{READY_VERSION},"host":"{host}","port":{},"token":"{}"}}"#,
            self.bound.port,
            self.token.to_hex()
        )
    }

    /// A handle that stops the server with a reason.
    pub fn stopper(&self) -> Sender<String> {
        self.stop.clone()
    }

    /// Blocks until something asks the server to stop; returns why.
    pub fn wait(self) -> String {
        self.stopped
            .recv()
            .unwrap_or_else(|_| "the stop channel closed".into())
    }
}

/// Locks the data directory, binds, and starts accepting. Prints nothing.
pub fn start(config: Config) -> Result<Server, String> {
    parse_listen(&config.listen.to_string())?;
    let lock = lock_data_dir(&config.data_dir)?;
    let listener = TcpListener::bind(config.listen)
        .map_err(|e| format!("cannot listen on {}: {e}", config.listen))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("listener address: {e}"))?;
    let bound = Bound {
        port: local.port(),
        v6: matches!(local.ip(), IpAddr::V6(_)),
    };
    let token = Token::generate()?;
    let ctx = Arc::new(Context {
        bound,
        token: token.clone(),
        started: Instant::now(),
        store_path: config.data_dir.join("store.db"),
        build: config.build,
    });
    let (stop, stopped) = mpsc::channel();
    if config.signals
        && let Err(e) = crate::signals::install(stop.clone())
    {
        // Without a console (a GUI host), Windows may refuse; the lifeline
        // and the host's job object still end the process.
        log(&format!("signal handlers not installed: {e}"));
    }
    if config.lifeline {
        watch_stdin(stop.clone())?;
    }
    let limits = config.limits;
    let accept_stop = stop.clone();
    std::thread::Builder::new()
        .name("serve-accept".into())
        .spawn(move || accept_loop(&listener, &ctx, limits, &accept_stop))
        .map_err(|e| format!("accept thread: {e}"))?;
    Ok(Server {
        bound,
        token,
        stop,
        stopped,
        _lock: lock,
    })
}

/// `c6529 serve`: start, print the ready line, serve until stopped.
pub fn run(config: Config, stdout: &mut dyn Write) -> Result<(), String> {
    let server = start(config)?;
    writeln!(stdout, "{}", server.ready_line())
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("cannot write the ready line: {e}"))?;
    log(&format!(
        "ready on {}:{} (API v{})",
        if server.bound.v6 {
            "[::1]"
        } else {
            "127.0.0.1"
        },
        server.bound.port,
        api::API_VERSION
    ));
    let reason = server.wait();
    log(&format!("stopping: {reason}"));
    Ok(())
}

/// Creates the directory if needed (0700 on unix) and holds an exclusive OS
/// lock on `serve.lock` in it. The file stays empty; the OS releases the
/// lock however the process ends.
pub fn lock_data_dir(dir: &Path) -> Result<File, String> {
    let existed = dir.is_dir();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .map_err(|e| format!("cannot create the data directory: {e}"))?;
    #[cfg(unix)]
    if existed {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o022 != 0) {
            log("warning: the data directory is writable by its group or by others");
        }
    }
    #[cfg(not(unix))]
    let _ = existed;
    let path = dir.join("serve.lock");
    // A lock file that is a link could point anywhere; refuse it rather than
    // create or lock its target.
    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(SYMLINK_LOCK.into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
    let file = options.open(&path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return SYMLINK_LOCK.to_string();
        }
        format!("cannot open the serve lock: {e}")
    })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("another c6529 serve is using this data directory".into())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(format!("cannot lock the data directory: {e}")),
    }
}

const SYMLINK_LOCK: &str = "serve.lock in the data directory is a symbolic link; refusing it";

/// The lifeline: end of file (or an error) on stdin stops the server. What
/// the host writes, if anything, is ignored.
fn watch_stdin(stop: Sender<String>) -> Result<(), String> {
    std::thread::Builder::new()
        .name("serve-lifeline".into())
        .spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 256];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = stop.send("stdin closed (the host is gone)".into());
                        return;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        let _ = stop.send("stdin failed (the host is gone)".into());
                        return;
                    }
                }
            }
        })
        .map(|_| ())
        .map_err(|e| format!("lifeline thread: {e}"))
}

/// Frees a connection slot when the connection's thread ends.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept_loop(listener: &TcpListener, ctx: &Arc<Context>, limits: Limits, stop: &Sender<String>) {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                log_noisy(&format!("accept failed: {e}"));
                if is_exhaustion(&e) {
                    // Out of descriptors: back off instead of spinning.
                    std::thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
        };
        // Only this thread takes slots, so nothing can raise the count
        // between the check and the increment; a connection ending meanwhile
        // only lowers it. The cap is never exceeded.
        if active.load(Ordering::SeqCst) >= limits.max_connections {
            drop(stream);
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(active.clone());
        let ctx = ctx.clone();
        // If the thread cannot start, the closure (and the slot) is dropped.
        let _ = std::thread::Builder::new()
            .name("serve-conn".into())
            .spawn(move || {
                let _slot = slot;
                serve_connection(stream, &ctx, limits);
            });
    }
    let _ = stop.send("the listener stopped".into());
}

#[derive(Debug, PartialEq, Eq)]
enum ReadError {
    TooLarge,
    /// Closed, timed out or failed: drop the connection without answering.
    Gone,
}

/// Reads until the blank line ending the head, within one deadline from
/// accept and at most `MAX_HEAD` bytes.
fn read_head(stream: &mut TcpStream, timeout: Duration) -> Result<Vec<u8>, ReadError> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ReadError::Gone);
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| ReadError::Gone)?;
        let n = match stream.read(&mut chunk) {
            Ok(0) => return Err(ReadError::Gone),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ReadError::Gone),
        };
        // The blank line may straddle two reads.
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = http::head_len(&buf[from..]) {
            buf.truncate(from + end);
            return Ok(buf);
        }
        if buf.len() > MAX_HEAD {
            return Err(ReadError::TooLarge);
        }
    }
}

fn serve_connection(mut stream: TcpStream, ctx: &Context, limits: Limits) {
    // Bound to loopback, so this holds; checked anyway.
    if !stream.peer_addr().is_ok_and(|a| a.ip().is_loopback()) {
        return;
    }
    let _ = stream.set_nodelay(true);
    if stream
        .set_write_timeout(Some(limits.write_timeout))
        .is_err()
    {
        return;
    }
    let response = match read_head(&mut stream, limits.head_timeout) {
        Ok(head) => match http::parse_head(&head) {
            Ok(req) => {
                let (response, label) = api::handle(ctx, &req);
                if response.status != 200 {
                    log_noisy(&format!("{} {label}", response.status));
                }
                response
            }
            Err(e) => {
                log_noisy(&format!("{} malformed request", e.status()));
                Response::empty(e.status())
            }
        },
        Err(ReadError::TooLarge) => {
            log_noisy("400 request head too large");
            Response::empty(400)
        }
        Err(ReadError::Gone) => return,
    };
    let _ = stream.write_all(&response.to_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("client-serve-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config(dir: &Path, limits: Limits) -> Config {
        Config {
            data_dir: dir.to_path_buf(),
            listen: parse_listen(DEFAULT_LISTEN).unwrap(),
            build: BuildInfo::new("0.1.0", None),
            lifeline: false,
            signals: false,
            limits,
        }
    }

    fn ready(server: &Server) -> (u16, String) {
        let v: serde_json::Value = serde_json::from_str(&server.ready_line()).unwrap();
        (
            u16::try_from(v["port"].as_u64().unwrap()).unwrap(),
            v["token"].as_str().unwrap().to_string(),
        )
    }

    /// Sends raw bytes and returns everything the server answers.
    fn exchange(port: u16, raw: &[u8]) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // The server may already have closed a refused connection.
        let _ = s.write_all(raw);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn get(port: u16, token: &str, path: &str) -> String {
        exchange(
            port,
            format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            )
            .as_bytes(),
        )
    }

    #[test]
    fn listen_accepts_only_literal_loopback() {
        assert!(parse_listen("127.0.0.1:0").is_ok());
        assert!(parse_listen("127.0.0.1:4529").is_ok());
        assert!(parse_listen("[::1]:0").is_ok());
        for bad in [
            "0.0.0.0:0",
            "[::]:0",
            "127.0.0.2:0",
            "192.168.1.10:0",
            "localhost:0",
            "127.0.0.1",
            "[::1%1]:0",
            "[::ffff:127.0.0.1]:0",
            "",
        ] {
            assert!(parse_listen(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_ready_line_has_its_exact_shape() {
        let dir = temp_dir("ready");
        let server = start(config(&dir, Limits::default())).unwrap();
        let line = server.ready_line();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 4);
        assert_eq!(v["v"], 1);
        assert_eq!(v["host"], "127.0.0.1");
        assert_eq!(v["port"].as_u64(), Some(u64::from(server.bound.port)));
        assert_ne!(server.bound.port, 0);
        let token = v["token"].as_str().unwrap();
        assert_eq!(token.len(), 64);
        assert!(line.starts_with(r#"{"v":1,"#));
        assert!(!line.contains('\n'));
        assert!(!format!("{server:?}").contains(token));
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serves_and_stops() {
        let dir = temp_dir("serves");
        let server = start(config(&dir, Limits::default())).unwrap();
        let (port, token) = ready(&server);
        let r = get(port, &token, "/v1/health");
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
        assert!(r.ends_with(r#"{"ok":true,"v":1}"#), "{r}");
        let r = get(port, &"0".repeat(64), "/v1/health");
        assert!(r.starts_with("HTTP/1.1 401 "), "{r}");
        assert!(r.ends_with("\r\n\r\n"), "{r}");
        let stopper = server.stopper();
        stopper.send("test".into()).unwrap();
        assert_eq!(server.wait(), "test");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_server_per_data_directory() {
        let dir = temp_dir("lock");
        let first = start(config(&dir, Limits::default())).unwrap();
        let err = start(config(&dir, Limits::default())).unwrap_err();
        assert!(err.contains("another c6529 serve"), "{err}");
        assert!(!err.contains(&*dir.to_string_lossy()), "{err}");
        drop(first);
        // Released with the server.
        let again = start(config(&dir, Limits::default())).unwrap();
        drop(again);
        let lock = std::fs::read(dir.join("serve.lock")).unwrap();
        assert!(lock.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_data_directory_is_created() {
        let dir = temp_dir("create").join("profile");
        let server = start(config(&dir, Limits::default())).unwrap();
        assert!(dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        drop(server);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn an_oversized_head_is_refused() {
        let dir = temp_dir("big");
        let server = start(config(&dir, Limits::default())).unwrap();
        let (port, _) = ready(&server);
        let mut raw = b"GET /v1/health HTTP/1.1\r\nX: ".to_vec();
        raw.extend(std::iter::repeat_n(b'a', MAX_HEAD + 10));
        // No blank line yet: the server refuses once past the limit.
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(&raw).unwrap();
        let mut out = [0u8; 64];
        let n = s.read(&mut out).unwrap_or(0);
        let text = String::from_utf8_lossy(&out[..n]);
        // A reset is possible because the server leaves bytes unread; when
        // the answer arrives, it is a 400.
        assert!(n == 0 || text.starts_with("HTTP/1.1 400 "), "{text}");
        let r = exchange(port, b"GET / HTTP/1.0\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 505 "), "{r}");
        let r = exchange(port, b"GET / HTTP/1.1\r\nHost : x\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 400 "), "{r}");
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_trickling_request_is_dropped_at_the_deadline() {
        // One byte every 100 ms keeps every single read well inside any
        // per-read timeout; only a deadline from accept ends it.
        let dir = temp_dir("trickle");
        let limits = Limits {
            head_timeout: Duration::from_millis(800),
            ..Limits::default()
        };
        let server = start(config(&dir, limits)).unwrap();
        let (port, _) = ready(&server);
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut writer = s.try_clone().unwrap();
        let t = Instant::now();
        let trickle = std::thread::spawn(move || {
            let head = b"GET /v1/health HTTP/1.1\r\nX: ";
            for b in head.iter().chain(std::iter::repeat(&b'a')) {
                if writer.write_all(&[*b]).is_err() || t.elapsed() > Duration::from_secs(10) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let mut reader = s;
        reader
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut out = Vec::new();
        let _ = reader.read_to_end(&mut out);
        let closed_after = t.elapsed();
        assert!(out.is_empty(), "no answer to an unfinished request");
        assert!(
            closed_after >= Duration::from_millis(700) && closed_after < Duration::from_secs(4),
            "{closed_after:?}"
        );
        let _ = reader.shutdown(Shutdown::Both);
        trickle.join().unwrap();
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_lock_file_is_refused() {
        let dir = temp_dir("symlink");
        let target = dir.join("elsewhere");
        std::os::unix::fs::symlink(&target, dir.join("serve.lock")).unwrap();
        let err = start(config(&dir, Limits::default())).unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
        assert!(!target.exists(), "the link's target was created");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connections_beyond_the_cap_are_closed() {
        let dir = temp_dir("cap");
        let limits = Limits {
            head_timeout: Duration::from_millis(1500),
            max_connections: 2,
            ..Limits::default()
        };
        let server = start(config(&dir, limits)).unwrap();
        let (port, token) = ready(&server);
        // Two idle connections hold both slots until their deadline.
        let idle: Vec<TcpStream> = (0..2)
            .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        let t = Instant::now();
        let r = get(port, &token, "/v1/health");
        assert_eq!(r, "", "the third connection is closed without an answer");
        assert!(
            t.elapsed() < Duration::from_millis(1200),
            "{:?}",
            t.elapsed()
        );
        // Once the idle ones time out, the slots are free again.
        std::thread::sleep(Duration::from_millis(2000));
        let r = get(port, &token, "/v1/health");
        assert!(r.starts_with("HTTP/1.1 200 "), "{r}");
        drop(idle);
        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
