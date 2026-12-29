//! `c6529 publish` options, against a fake Kubo RPC on loopback that records
//! what it is sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const EXE: &str = env!("CARGO_BIN_EXE_c6529");
const PLAINTEXT: &[u8] = b"synthetic text that must stay private";

/// Request paths and bodies, in order.
type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn answer(mut stream: TcpStream, seen: &Seen) -> std::io::Result<()> {
    let mut r = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let path = line.split(' ').nth(1).unwrap_or_default().to_string();
    let mut length = 0;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body)?;
    seen.lock().unwrap().push((path.clone(), body));
    // Only the version is answered in full: these tests look at requests.
    let json = if path.starts_with("/api/v0/version") {
        r#"{"Version":"test"}"#
    } else {
        "{}"
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    )
}

/// Runs `publish <file> --to ipfs` with `extra` against a new fake node.
fn publish(tag: &str, extra: &[&str]) -> (Output, Vec<(String, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = answer(stream, &log);
        }
    });
    let file: PathBuf =
        std::env::temp_dir().join(format!("c6529-publish-{tag}-{}", std::process::id()));
    std::fs::write(&file, PLAINTEXT).unwrap();
    let out = Command::new(EXE)
        .arg("publish")
        .arg(&file)
        .args(["--to", "ipfs", "--kubo-api", &api])
        .args(extra)
        .env_remove("C6529_PINNING_TOKEN")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    let seen = seen.lock().unwrap().clone();
    (out, seen)
}

fn has_plaintext(body: &[u8]) -> bool {
    body.windows(PLAINTEXT.len()).any(|w| w == PLAINTEXT)
}

fn assert_refused(tag: &str, extra: &[&str], message: &str) {
    let (out, seen) = publish(tag, extra);
    assert!(
        !seen.iter().any(|(_, body)| has_plaintext(body)),
        "the plaintext was sent"
    );
    assert!(seen.is_empty(), "a request was sent: {}", seen[0].0);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(message), "{err}");
}

#[test]
fn an_unknown_encrypt_value_sends_nothing() {
    assert_refused("value", &["--encrypt", "true"], "--encrypt must be 1 or 0");
}

#[test]
fn a_misspelled_option_sends_nothing() {
    assert_refused("name", &["--encrpyt", "1"], "unknown option --encrpyt");
}

#[test]
fn an_option_without_its_value_sends_nothing() {
    assert_refused(
        "missing",
        &["--encrypt", "--gateway", "http://127.0.0.1:9"],
        "--encrypt must be 1 or 0",
    );
}

#[test]
fn conflicting_publish_options_send_nothing() {
    assert_refused(
        "repeated",
        &["--encrypt", "1", "--encrypt", "0"],
        "repeated option --encrypt",
    );
    assert_refused(
        "missing-value",
        &["--content-type", "--encrypt"],
        "--content-type needs a value",
    );
}

#[test]
fn an_extra_argument_sends_nothing() {
    assert_refused("extra", &["encrypt"], "unexpected argument encrypt");
}

#[test]
fn encrypt_1_sends_only_ciphertext() {
    let (_, seen) = publish("sealed", &["--encrypt", "1", "--private-ok", "1"]);
    assert!(seen.iter().any(|(p, _)| p.starts_with("/api/v0/add")));
    assert!(!seen.iter().any(|(_, body)| has_plaintext(body)));
}

#[test]
fn a_file_is_sent_as_it_is_without_encrypt_or_with_0() {
    for (tag, extra) in [("plain", &[][..]), ("zero", &["--encrypt", "0"][..])] {
        let (_, seen) = publish(tag, extra);
        assert!(
            seen.iter()
                .any(|(p, body)| p.starts_with("/api/v0/add") && has_plaintext(body))
        );
    }
}
