//! The signer binary over stdio: hello, sealed requests, and the session
//! ending on any frame that fails authentication.

use client_codec::hex;
use client_codec::ipc::{self, Direction, Hello, Refusal, Request, Response, Sealed};
use std::io::Write;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// A fresh session key: tests use no fixed key values.
fn random_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).expect("OS randomness");
    key
}

struct Session {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    key: [u8; 32],
    seq: u64,
}

impl Session {
    fn start(tag: &str) -> Session {
        let dir = std::env::temp_dir().join(format!(
            "client-signer-session-{tag}-{}",
            std::process::id()
        ));
        let mut child = Command::new(env!("CARGO_BIN_EXE_client-signer"))
            .args([
                "--keystore",
                "memory",
                "--environment",
                "staging",
                "--state-dir",
            ])
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn signer");
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let key = random_key();
        let hello = Hello {
            v: ipc::VERSION,
            session_key: hex::encode_0x(&key),
        };
        ipc::write_frame(&mut stdin, &serde_json::to_vec(&hello).unwrap()).unwrap();
        let ready = read(&mut stdout, &key, 0).expect("ready");
        assert!(
            matches!(ready, Response::Ready { protocol: 1, .. }),
            "{ready:?}"
        );
        Session {
            child,
            stdin,
            stdout,
            key,
            seq: 1,
        }
    }

    fn call(&mut self, req: &Request) -> Option<Response> {
        let frame = Sealed::seal(
            &self.key,
            Direction::Request,
            self.seq,
            serde_json::to_string(req).unwrap(),
        );
        ipc::write_frame(&mut self.stdin, &serde_json::to_vec(&frame).unwrap()).ok()?;
        let r = read(&mut self.stdout, &self.key, self.seq);
        self.seq += 1;
        r
    }
}

fn read(stdout: &mut ChildStdout, key: &[u8; 32], seq: u64) -> Option<Response> {
    let bytes = ipc::read_frame(stdout).ok()??;
    let frame: Sealed = serde_json::from_slice(&bytes).ok()?;
    serde_json::from_str(frame.open(key, Direction::Response, seq)?).ok()
}

#[test]
fn a_session_signs_nothing_blind_and_shuts_down() {
    let mut s = Session::start("ok");
    assert!(matches!(
        s.call(&Request::Identity),
        Some(Response::Identity {
            wallet: None,
            device_key: None
        })
    ));
    let Some(Response::Identity {
        wallet: Some(w),
        device_key: Some(d),
    }) = s.call(&Request::InitKeys)
    else {
        panic!("init keys");
    };
    assert!(w.starts_with("0x") && d.len() == 66);
    let digest = Request::SignDigest {
        digest: hex::encode_0x(&[1u8; 32]),
    };
    assert!(matches!(
        s.call(&digest),
        Some(Response::Refused {
            reason: Refusal::BlindSigning,
            ..
        })
    ));
    assert_eq!(s.call(&Request::Shutdown), Some(Response::Done));
    assert!(s.child.wait().unwrap().success());
}

#[test]
fn a_forged_or_replayed_frame_ends_the_session() {
    let mut s = Session::start("forged");
    // A frame sealed with another key.
    let forged = Sealed::seal(
        &random_key(),
        Direction::Request,
        1,
        serde_json::to_string(&Request::InitKeys).unwrap(),
    );
    ipc::write_frame(&mut s.stdin, &serde_json::to_vec(&forged).unwrap()).unwrap();
    assert!(read(&mut s.stdout, &s.key, 1).is_none());
    assert!(!s.child.wait().unwrap().success());

    let mut s = Session::start("replay");
    let frame = Sealed::seal(
        &s.key,
        Direction::Request,
        1,
        serde_json::to_string(&Request::Identity).unwrap(),
    );
    let bytes = serde_json::to_vec(&frame).unwrap();
    ipc::write_frame(&mut s.stdin, &bytes).unwrap();
    assert!(read(&mut s.stdout, &s.key, 1).is_some());
    // The same frame again: sequence 1 was used.
    ipc::write_frame(&mut s.stdin, &bytes).unwrap();
    s.stdin.flush().unwrap();
    assert!(read(&mut s.stdout, &s.key, 2).is_none());
    assert!(!s.child.wait().unwrap().success());
}
