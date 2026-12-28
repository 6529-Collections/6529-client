//! The core's side of the signer protocol (D160): spawns the signer as a
//! child process, opens a sealed session over its stdio, and calls it.

use client_codec::hex;
use client_codec::ipc::{self, Direction, Hello, Request, Response, Sealed};
use std::io;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// A running signer.
pub struct SignerClient {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    key: [u8; 32],
    seq: u64,
    /// The signer's version, from its ready message.
    pub version: String,
}

impl std::fmt::Debug for SignerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerClient")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

impl SignerClient {
    /// Starts `exe` with `args` and opens a session with a fresh key.
    pub fn spawn(exe: &Path, args: &[String]) -> io::Result<SignerClient> {
        let mut child = Command::new(exe)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or_else(|| bad("no stdin"))?;
        let mut stdout = child.stdout.take().ok_or_else(|| bad("no stdout"))?;
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|e| io::Error::other(e.to_string()))?;
        let hello = Hello {
            v: ipc::VERSION,
            session_key: hex::encode_0x(&key),
        };
        ipc::write_frame(
            &mut stdin,
            &serde_json::to_vec(&hello).map_err(io::Error::other)?,
        )?;
        let bytes =
            ipc::read_frame(&mut stdout)?.ok_or_else(|| bad("signer closed before ready"))?;
        let frame: Sealed = serde_json::from_slice(&bytes).map_err(|_| bad("bad ready frame"))?;
        let body = frame
            .open(&key, Direction::Response, 0)
            .ok_or_else(|| bad("ready frame failed authentication"))?;
        let version = match serde_json::from_str::<Response>(body).map_err(|_| bad("bad ready"))? {
            Response::Ready { version, protocol } if protocol == ipc::VERSION => version,
            _ => return Err(bad("unexpected ready")),
        };
        Ok(SignerClient {
            child,
            stdin,
            stdout,
            key,
            seq: 1,
            version,
        })
    }

    /// One request and its answer.
    pub fn call(&mut self, req: &Request) -> io::Result<Response> {
        let body = serde_json::to_string(req).map_err(io::Error::other)?;
        let frame = Sealed::seal(&self.key, Direction::Request, self.seq, body);
        ipc::write_frame(
            &mut self.stdin,
            &serde_json::to_vec(&frame).map_err(io::Error::other)?,
        )?;
        let bytes = ipc::read_frame(&mut self.stdout)?.ok_or_else(|| bad("signer closed"))?;
        let frame: Sealed = serde_json::from_slice(&bytes).map_err(|_| bad("bad frame"))?;
        let body = frame
            .open(&self.key, Direction::Response, self.seq)
            .ok_or_else(|| bad("frame failed authentication"))?;
        self.seq += 1;
        serde_json::from_str(body).map_err(|_| bad("bad response"))
    }

    /// Ends the session and waits for the process.
    pub fn shutdown(mut self) -> io::Result<()> {
        let _ = self.call(&Request::Shutdown);
        self.child.wait().map(|_| ())
    }
}

impl Drop for SignerClient {
    fn drop(&mut self) {
        // Never leave a signer running without its supervisor.
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
