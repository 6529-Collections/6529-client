//! Startup guards of the signer binary.

use std::process::{Command, Stdio};

fn run(args: &[&str]) -> (bool, String, String) {
    let dir = std::env::temp_dir().join(format!("client-signer-guards-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_client-signer"))
        .args(args)
        .arg("--state-dir")
        .arg(&dir)
        .stdin(Stdio::null())
        .output()
        .expect("run signer");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A production signer never borrows a wallet credential: it exits non-zero
/// at argument parsing, before any keystore is opened, so the credential is
/// never read. The target below does not need to exist.
#[test]
fn production_refuses_a_borrowed_wallet_credential_before_reading_it() {
    for args in [
        // Production is the default.
        vec!["--wallet-credential", "6529-client-test-guard-target"],
        vec![
            "--environment",
            "production",
            "--wallet-credential",
            "6529-client-test-guard-target",
        ],
        // Staging, but not the OS keystore.
        vec![
            "--environment",
            "staging",
            "--keystore",
            "memory",
            "--wallet-credential",
            "x",
        ],
    ] {
        let (ok, stdout, stderr) = run(&args);
        assert!(!ok, "{args:?} must not start");
        assert!(stdout.is_empty(), "no session was opened for {args:?}");
        assert!(
            stderr.contains("--wallet-credential is refused"),
            "{args:?}: {stderr}"
        );
    }
}
