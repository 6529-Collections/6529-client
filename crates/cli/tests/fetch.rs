//! `c6529 fetch` with a profile's cache, against a fake Arweave gateway on
//! loopback.

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};

const EXE: &str = env!("CARGO_BIN_EXE_c6529");
const VECTORS: &str = include_str!("../../content/tests/vectors/arweave/arweave-js.json");
/// The address of the key that signed the fixture.
const OWNER: &str = "nNUNN99QbzNe8iK0VTr6fNxLEXzMTaxtK3qawNeZriE";
/// A well-formed address that did not sign the fixture.
const OTHER_OWNER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn header() -> Value {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    v["transactions"][0]["header"].clone()
}

fn data() -> Vec<u8> {
    (0..70_000).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

fn answer(mut stream: TcpStream) -> std::io::Result<()> {
    let mut r = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
    }
    let body = if line.contains(" /tx/") {
        header().to_string().into_bytes()
    } else {
        data()
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)
}

struct Profile {
    dir: PathBuf,
    gateway: String,
}

impl Profile {
    fn new(tag: &str) -> Profile {
        let dir = std::env::temp_dir().join(format!("c6529-fetch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let gateway = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = answer(stream);
            }
        });
        Profile { dir, gateway }
    }

    fn fetch(&self, extra: &[&str]) -> Output {
        Command::new(EXE)
            .arg("fetch")
            .arg(format!("ar://{}", header()["id"].as_str().unwrap()))
            .arg("--data-dir")
            .arg(&self.dir)
            .args(["--arweave", &self.gateway])
            .args(extra)
            .output()
            .unwrap()
    }

    /// Fetches once without extra options, so the object is in the cache.
    fn filled(tag: &str) -> Profile {
        let p = Profile::new(tag);
        let out = p.fetch(&[]);
        assert!(out.status.success(), "{}", stderr(&out));
        let again = p.fetch(&[]);
        assert!(stdout(&again).contains("\tcache\t"), "{}", stdout(&again));
        p
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn another_owner_is_refused_without_the_cache() {
    let out = Profile::new("owner-fresh").fetch(&["--arweave-owner", OTHER_OWNER]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("expected signer"), "{}", stderr(&out));
}

#[test]
fn another_owner_is_refused_when_the_object_is_cached() {
    let out = Profile::filled("owner-cached").fetch(&["--arweave-owner", OTHER_OWNER]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stderr(&out).contains("expected signer"), "{}", stderr(&out));
}

#[test]
fn the_signer_is_accepted_when_the_object_is_cached() {
    let out = Profile::filled("owner-right").fetch(&["--arweave-owner", OWNER]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn a_cached_object_over_the_size_limit_is_refused() {
    let p = Profile::filled("size");
    assert!(!p.fetch(&["--max-mb", "0"]).status.success());
    assert!(p.fetch(&["--max-mb", "1"]).status.success());
}

#[test]
fn fresh_and_cached_objects_each_produce_one_json_record() {
    let p = Profile::new("json");
    for cached in [false, true] {
        let out = p.fetch(&["--json", "1"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let text = stdout(&out);
        assert_eq!(text.lines().count(), 1, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(v["ok"], true);
        assert_eq!(v["source"] == "cache", cached);
        assert_eq!(v["bytes"], 70_000);
    }
}

#[test]
fn an_owner_check_still_refuses_a_blocked_object_before_fetching() {
    use client_content::fetch::ContentUri;
    use client_content::{CacheCaps, ContentCache, ContentId, PurgeReason};

    let p = Profile::filled("owner-blocked");
    let uri = format!("ar://{}", header()["id"].as_str().unwrap());
    let ContentUri::Arweave(id) = ContentUri::parse(&uri).unwrap() else {
        unreachable!()
    };
    let mut c = ContentCache::open(&p.dir, CacheCaps::DESKTOP).unwrap();
    c.purge(&ContentId::Arweave(id), PurgeReason::Label)
        .unwrap();
    drop(c);
    // If the client asks the gateway first, it will report the wrong signer.
    let out = p.fetch(&["--arweave-owner", OTHER_OWNER]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("blocked:"), "{}", stderr(&out));
}

#[test]
fn a_size_limit_that_does_not_fit_is_an_error() {
    let out = Profile::new("huge").fetch(&["--max-mb", "18446744073709551615"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--max-mb"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("panicked"), "{}", stderr(&out));
}
