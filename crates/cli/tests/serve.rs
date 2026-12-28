//! `c6529 serve` as the desktop host runs it: a child process with piped
//! stdio and `DESKTOP_STDIN_LIFELINE=1` (docs/serve.md). No network beyond
//! loopback, no profile data, no keystore.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_c6529");

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("c6529-serve-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Engine {
    child: Child,
    port: u16,
    token: String,
    stderr: mpsc::Receiver<String>,
    /// Whatever stdout carries after the ready line, once it closes.
    stdout_rest: mpsc::Receiver<String>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Collects stderr on a thread, so the child never blocks on a full pipe.
fn drain(stderr: ChildStderr) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut all = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut all);
        let _ = tx.send(all);
    });
    rx
}

fn spawn(data_dir: &Path, lifeline: bool) -> Child {
    spawn_with(data_dir, lifeline, &[])
}

fn spawn_with(data_dir: &Path, lifeline: bool, serve_args: &[&str]) -> Child {
    let mut cmd = Command::new(EXE);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("serve")
        .args(serve_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("DESKTOP_STDIN_LIFELINE");
    if lifeline {
        cmd.env("DESKTOP_STDIN_LIFELINE", "1");
    }
    cmd.spawn().expect("start c6529 serve")
}

/// Starts the engine and reads its ready line (within 30 s: a first start on
/// Windows may wait for an antivirus scan).
fn start(data_dir: &Path, lifeline: bool) -> Engine {
    start_with(data_dir, lifeline, &[], "127.0.0.1", true)
}

/// With `keep_stderr` false, the read end of the engine's stderr pipe is
/// closed at once, as a host that stopped reading it would.
fn start_with(
    data_dir: &Path,
    lifeline: bool,
    serve_args: &[&str],
    host: &str,
    keep_stderr: bool,
) -> Engine {
    let mut child = spawn_with(data_dir, lifeline, serve_args);
    let stdout = child.stdout.take().unwrap();
    let stderr_pipe = child.stderr.take().unwrap();
    let stderr = if keep_stderr {
        drain(stderr_pipe)
    } else {
        drop(stderr_pipe);
        mpsc::channel().1
    };
    let (tx, rx) = mpsc::channel();
    let (rest_tx, stdout_rest) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let _ = tx.send(line);
        let mut rest = String::new();
        let _ = reader.read_to_string(&mut rest);
        let _ = rest_tx.send(rest);
    });
    let line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("no ready line");
    let v: serde_json::Value = serde_json::from_str(line.trim_end()).expect("ready line is JSON");
    assert!(line.ends_with('\n'));
    assert_eq!(v.as_object().unwrap().len(), 4, "{line}");
    assert_eq!(v["v"], 1);
    assert_eq!(v["host"], host);
    let port = u16::try_from(v["port"].as_u64().unwrap()).unwrap();
    let token = v["token"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);
    assert!(
        token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    Engine {
        child,
        port,
        token,
        stderr,
        stdout_rest,
    }
}

fn exchange(port: u16, raw: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(raw.as_bytes());
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8(out).unwrap()
}

fn get(e: &Engine, path: &str, extra: &str) -> (u16, String) {
    let r = exchange(
        e.port,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\n{extra}\r\n",
            e.port, e.token
        ),
    );
    let status = r[9..12].parse().unwrap();
    let body = r.split_once("\r\n\r\n").unwrap().1.to_string();
    (status, body)
}

fn wait_exit(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[test]
fn serves_the_three_endpoints_and_exits_when_stdin_closes() {
    let dir = temp_dir("lifeline");
    let mut e = start(&dir, true);

    let (status, body) = get(&e, "/v1/health", "");
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v, serde_json::json!({"v": 1, "ok": true}));

    let (status, body) = get(&e, "/v1/version", "");
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["v"], 1);
    assert_eq!(v["api"], 1);
    assert_eq!(v["engine"], env!("CARGO_PKG_VERSION"));
    assert!(v["commit"].is_null() || v["commit"].is_string());

    let (status, body) = get(&e, "/v1/status", "");
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["v"], 1);
    assert_eq!(v["profile_store"], false);
    assert!(v["uptime_s"].is_u64());

    // A browser page: refused even with the right token, with no detail.
    let (status, body) = get(&e, "/v1/health", "Origin: http://127.0.0.1\r\n");
    assert_eq!((status, body.as_str()), (403, ""));
    // DNS rebinding.
    let r = exchange(
        e.port,
        &format!(
            "GET /v1/health HTTP/1.1\r\nHost: rebind.example:{}\r\nAuthorization: Bearer {}\r\n\r\n",
            e.port, e.token
        ),
    );
    assert!(r.starts_with("HTTP/1.1 403 "), "{r}");
    // Fetch Metadata, as every browser (and Node's built-in fetch) sends it.
    for header in ["Sec-Fetch-Mode: cors\r\n", "Sec-Fetch-Site: cross-site\r\n"] {
        let (status, body) = get(&e, "/v1/health", header);
        assert_eq!((status, body.as_str()), (403, ""), "{header}");
    }
    // No token, and a token sent in the path: 401, never echoed.
    let r = exchange(
        e.port,
        &format!(
            "GET /v1/health?token={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            e.token, e.port
        ),
    );
    assert!(r.starts_with("HTTP/1.1 401 "), "{r}");
    assert!(r.ends_with("\r\n\r\n") && !r.contains(&e.token), "{r}");
    assert!(!r.to_ascii_lowercase().contains("access-control"));

    // The host goes away: stdin reaches end of file.
    drop(e.child.stdin.take());
    let status =
        wait_exit(&mut e.child, Duration::from_secs(20)).expect("still running after stdin closed");
    assert!(status.success(), "{status:?}");
    let stderr = e.stderr.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(stderr.contains("stdin closed"), "{stderr}");
    assert!(!stderr.contains(&e.token), "the token reached stderr");
    assert!(
        !stderr.contains(&e.token[..16]),
        "part of the token reached stderr"
    );
    let rest = e.stdout_rest.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(rest, "", "stdout carries nothing after the ready line");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_second_engine_on_the_same_data_directory_is_refused() {
    let dir = temp_dir("lock");
    let first = start(&dir, true);
    let mut second = spawn(&dir, true);
    let status =
        wait_exit(&mut second, Duration::from_secs(30)).expect("second engine kept running");
    assert!(!status.success());
    let mut out = String::new();
    second
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert!(out.is_empty(), "no ready line from a refused engine: {out}");
    let mut err = String::new();
    second
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(err.contains("another c6529 serve"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    // The first is untouched.
    assert_eq!(get(&first, "/v1/health", "").0, 200);
    drop(first);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The HTTP client the desktop host uses (ureq, the core's pin), with the
/// environment's proxy settings off, as docs/serve.md asks of a host.
#[test]
fn a_plain_http_client_gets_answers() {
    let dir = temp_dir("ureq");
    let e = start(&dir, true);
    let agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .build()
        .new_agent();
    let base = format!("http://127.0.0.1:{}", e.port);
    for path in ["/v1/health", "/v1/version", "/v1/status"] {
        let mut r = agent
            .get(&format!("{base}{path}"))
            .header("Authorization", &format!("Bearer {}", e.token))
            .call()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        let v: serde_json::Value =
            serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(v["v"], 1, "{path}");
    }
    // `localhost` as the host name works too.
    let r = agent
        .get(&format!("http://localhost:{}/v1/health", e.port))
        .header("Authorization", &format!("Bearer {}", e.token))
        .call();
    // localhost may resolve to ::1 first, where nothing listens; ureq then
    // tries 127.0.0.1. Either way the answer, when there is one, is a 200.
    if let Ok(r) = r {
        assert_eq!(r.status().as_u16(), 200);
    }
    // Without the token: 401.
    let r = agent.get(&format!("{base}/v1/health")).call().unwrap();
    assert_eq!(r.status().as_u16(), 401);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A host that closed its end of stderr: logging must not kill a request
/// thread, the accept loop or the process.
#[test]
fn keeps_serving_after_the_host_closes_stderr() {
    let dir = temp_dir("nostderr");
    let mut e = start_with(&dir, true, &[], "127.0.0.1", false);
    // Refusals are logged; each one now hits a broken pipe.
    for _ in 0..5 {
        let (status, _) = get(&e, "/v1/health", "Origin: null\r\n");
        assert_eq!(status, 403);
        let r = exchange(e.port, "BAD\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 400 "), "{r}");
    }
    assert_eq!(get(&e, "/v1/health", "").0, 200);
    assert!(e.child.try_wait().unwrap().is_none(), "the engine died");
    // The stop is logged too, and the exit is still clean.
    drop(e.child.stdin.take());
    let status =
        wait_exit(&mut e.child, Duration::from_secs(20)).expect("still running after stdin closed");
    assert!(status.success(), "{status:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--listen [::1]:0`, where the OS has IPv6 loopback.
#[test]
fn serves_on_ipv6_loopback() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 loopback here");
        return;
    }
    let dir = temp_dir("ipv6");
    let e = start_with(&dir, true, &["--listen", "[::1]:0"], "::1", true);
    let call = |host: &str| {
        let mut s = TcpStream::connect(("::1", e.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = s.write_all(
            format!(
                "GET /v1/health HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\n\r\n",
                e.token
            )
            .as_bytes(),
        );
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };
    let r = call(&format!("[::1]:{}", e.port));
    assert!(r.starts_with("HTTP/1.1 200 "), "{r}");
    let r = call(&format!("localhost:{}", e.port));
    assert!(r.starts_with("HTTP/1.1 200 "), "{r}");
    // The IPv4 literal names another server.
    let r = call(&format!("127.0.0.1:{}", e.port));
    assert!(r.starts_with("HTTP/1.1 403 "), "{r}");
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn without_the_lifeline_variable_stdin_is_not_watched() {
    let dir = temp_dir("nolifeline");
    let mut e = start(&dir, false);
    drop(e.child.stdin.take());
    assert!(wait_exit(&mut e.child, Duration::from_millis(1500)).is_none());
    assert_eq!(get(&e, "/v1/health", "").0, 200);
    drop(e);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn version_prints_the_name_and_version() {
    let out = Command::new(EXE)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let line = text.strip_suffix('\n').unwrap().trim_end_matches('\r');
    let version = line.strip_prefix("c6529 ").expect("c6529 <version>");
    assert!(
        version == env!("CARGO_PKG_VERSION")
            || version.starts_with(&format!("{}+g", env!("CARGO_PKG_VERSION"))),
        "{line}"
    );
    assert!(out.stderr.is_empty());
    // Anything after it is refused plainly, not parsed as a command line.
    for extra in [&["--version", "serve"][..], &["-V", "--data-dir", "x"][..]] {
        let out = Command::new(EXE)
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{extra:?}");
        assert!(out.stdout.is_empty(), "{extra:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("takes no other arguments"), "{err}");
    }
}

#[test]
fn serve_refuses_a_non_loopback_listen_address() {
    let dir = temp_dir("listen");
    for addr in ["0.0.0.0:0", "localhost:0", "[::]:0"] {
        let out = Command::new(EXE)
            .arg("--data-dir")
            .arg(&dir)
            .args(["serve", "--listen", addr])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{addr}");
        assert!(out.stdout.is_empty(), "{addr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Whether this process ignores a signal, which its children then inherit
/// (a shell's background job ignores SIGINT). Linux only; elsewhere, false.
#[cfg(unix)]
fn ignored_here(signo: u32) -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            let mask = s
                .lines()
                .find_map(|l| l.strip_prefix("SigIgn:"))?
                .trim()
                .to_string();
            u64::from_str_radix(&mask, 16).ok()
        })
        .is_some_and(|mask| mask & (1 << (signo - 1)) != 0)
}

#[cfg(unix)]
#[test]
fn sigterm_and_sigint_stop_the_engine_cleanly() {
    for (signal, signo) in [("TERM", 15), ("INT", 2)] {
        // An ignored signal stays ignored in the engine, by design.
        if ignored_here(signo) {
            eprintln!("skipped SIG{signal}: ignored by this test process, so by the engine too");
            continue;
        }
        let dir = temp_dir(&format!("sig{signal}"));
        let mut e = start(&dir, true);
        let pid = e.child.id().to_string();
        let killed = Command::new("kill")
            .args(["-s", signal, &pid])
            .status()
            .unwrap();
        assert!(killed.success());
        let status = wait_exit(&mut e.child, Duration::from_secs(20))
            .expect("still running after the signal");
        assert!(status.success(), "SIG{signal}: {status:?}");
        let stderr = e.stderr.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(
            stderr.contains(&format!("SIG{signal} received")),
            "{stderr}"
        );
        assert!(!stderr.contains(&e.token));
        drop(e);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Ctrl-Break, as a console sends it. The child gets its own process group,
/// so the event reaches only it. Without a console to share (some CI hosts),
/// `GenerateConsoleCtrlEvent` fails and the check is skipped, with a note.
#[cfg(windows)]
#[test]
#[allow(unsafe_code)]
fn ctrl_break_stops_the_engine_cleanly() {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
    use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

    let dir = temp_dir("ctrlbreak");
    let mut cmd = Command::new(EXE);
    cmd.arg("--data-dir")
        .arg(&dir)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("DESKTOP_STDIN_LIFELINE", "1")
        .creation_flags(CREATE_NEW_PROCESS_GROUP);
    let mut child = cmd.spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.starts_with(r#"{"v":1,"#), "{line}");
    let stderr = drain(child.stderr.take().unwrap());
    // SAFETY: a plain call with a process group id this test created.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
    if sent == 0 {
        eprintln!(
            "skipped: no console to send Ctrl-Break through ({})",
            std::io::Error::last_os_error()
        );
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let status = wait_exit(&mut child, Duration::from_secs(20));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let status = status.expect("still running after Ctrl-Break");
    assert!(status.success(), "{status:?}");
    let stderr = stderr.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(stderr.contains("Ctrl-Break received"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}
