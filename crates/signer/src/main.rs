//! `client-signer`: started and supervised by the core, spoken to over
//! stdio only. No TCP listener, ever. Diagnostics go to stderr and never
//! include keys, signatures or message contents.
//!
//! ```text
//! client-signer --state-dir <dir> [--profile <name>] [--environment production|staging]
//!               [--keystore os|memory] [--sanctions-root <keys.json>]
//!               [--wallet-credential <target>]   (staging only)
//!               [--arweave-test-network arlocal] (staging only)
//! ```
//!
//! `--arweave-test-network arlocal` takes a throwaway Arweave test key, as a
//! JWK, from `C6529_ARWEAVE_TEST_JWK` for this run only (never stored), and
//! allows it for the local emulator alone. No real Arweave key or network is
//! allowed until the owner decides who publishes and pays (P48 MG8).

use client_codec::sanctions::TrustRoot;
use client_signer::decode::{Environment, Policy};
use client_signer::keystore::{KeyStore, MemoryKeyStore};
use client_signer::server::{Signer, serve, system_clock};
use client_signer::state::StateFile;
use std::path::PathBuf;
use std::process::ExitCode;

/// The `6529.sanctions-keys.v1` root built into this release. None yet: the
/// production signing key is not created (R13 section 9). Until it is, a
/// production signer refuses every wallet signature (it never fails open)
/// and only a staging signer can sign.
const BUILT_IN_SANCTIONS_ROOT: Option<&str> = None;

struct Args {
    state_dir: PathBuf,
    profile: String,
    environment: Environment,
    memory_keystore: bool,
    sanctions_root: Option<PathBuf>,
    /// Staging only: an existing credential (hex text) as the wallet key.
    wallet_credential: Option<String>,
    /// Staging only: the Arweave test network (`arlocal`) for a throwaway
    /// key from the environment.
    arweave_test_network: Option<String>,
}

/// The only network a throwaway Arweave key may be used for.
const ARWEAVE_TEST_NETWORK: &str = "arlocal";
/// Where that key arrives, for one run.
const ARWEAVE_TEST_KEY_ENV: &str = "C6529_ARWEAVE_TEST_JWK";

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut state_dir = None;
    let mut profile = "default".to_string();
    let mut environment = Environment::Production;
    let mut memory_keystore = false;
    let mut sanctions_root = None;
    let mut wallet_credential = None;
    let mut arweave_test_network = None;
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(value()?)),
            "--profile" => profile = value()?,
            "--environment" => {
                environment = match value()?.as_str() {
                    "production" => Environment::Production,
                    "staging" => Environment::StagingOnly,
                    other => return Err(format!("unknown environment {other}")),
                }
            }
            "--keystore" => {
                memory_keystore = match value()?.as_str() {
                    "os" => false,
                    "memory" => true,
                    other => return Err(format!("unknown keystore {other}")),
                }
            }
            "--sanctions-root" => sanctions_root = Some(PathBuf::from(value()?)),
            "--wallet-credential" => wallet_credential = Some(value()?),
            "--arweave-test-network" => arweave_test_network = Some(value()?),
            "--version" => {
                println!("client-signer {}", client_signer::VERSION);
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if !profile
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        || profile.is_empty()
    {
        return Err("the profile name may use letters, digits, - and _".into());
    }
    // A production signer only ever uses keys it generated or imported
    // through its own flow: refuse a borrowed wallet credential before any
    // keystore is opened or read.
    if wallet_credential.is_some() && (environment != Environment::StagingOnly || memory_keystore) {
        return Err(
            "--wallet-credential is refused: it needs --environment staging and the OS keystore"
                .into(),
        );
    }
    if let Some(n) = &arweave_test_network
        && (n != ARWEAVE_TEST_NETWORK || environment != Environment::StagingOnly)
    {
        return Err(format!(
            "--arweave-test-network is refused: it takes only {ARWEAVE_TEST_NETWORK}, with --environment staging"
        ));
    }
    Ok(Args {
        state_dir: state_dir.ok_or("--state-dir is required")?,
        profile,
        environment,
        memory_keystore,
        sanctions_root,
        wallet_credential,
        arweave_test_network,
    })
}

fn os_keystore(profile: &str) -> Result<Box<dyn KeyStore>, String> {
    // Credential Manager, the macOS Keychain or the Linux Secret Service.
    client_signer::keystore::os_keystore(&format!("6529-client/{profile}"))
        .map_err(|e| e.to_string())
}

fn external_wallet(base: Box<dyn KeyStore>, target: &str) -> Result<Box<dyn KeyStore>, String> {
    // The credential, named exactly, in the OS credential store: Credential
    // Manager, the macOS Keychain or the Linux Secret Service.
    Ok(Box::new(client_signer::keystore::ExternalWallet {
        base,
        credentials: client_signer::keystore::os_credentials().map_err(|e| e.to_string())?,
        target: target.to_string(),
    }))
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let mut store: Box<dyn KeyStore> = if args.memory_keystore {
        Box::new(MemoryKeyStore::default())
    } else {
        os_keystore(&args.profile)?
    };
    if let Some(target) = &args.wallet_credential {
        // Never for production: a shared test wallet signs only on staging.
        if args.environment != Environment::StagingOnly || args.memory_keystore {
            return Err(
                "--wallet-credential needs --environment staging and the OS keystore".into(),
            );
        }
        store = external_wallet(store, target)?;
    }
    let built_in = match args.environment {
        Environment::Production => BUILT_IN_SANCTIONS_ROOT,
        Environment::StagingOnly => Some(client_signer::STAGING_SANCTIONS_ROOT),
    };
    let root_text = match (&args.sanctions_root, built_in) {
        (Some(path), _) => {
            if args.environment == Environment::Production {
                return Err("--sanctions-root is for development and staging; production uses the built-in root".into());
            }
            Some(std::fs::read_to_string(path).map_err(|e| format!("sanctions root: {e}"))?)
        }
        (None, Some(text)) => Some(text.to_string()),
        (None, None) => None,
    };
    let trust_root = match root_text {
        Some(t) => Some(TrustRoot::parse(&t).ok_or("the sanctions root is not a valid keys file")?),
        None => None,
    };
    let state =
        StateFile::open(&args.state_dir.join(&args.profile)).map_err(|e| format!("state: {e}"))?;
    let mut signer = Signer::new(
        store,
        state,
        Policy::new(args.environment),
        trust_root,
        system_clock(),
    )
    .map_err(|e| e.to_string())?;
    if let Some(network) = &args.arweave_test_network {
        let jwk = zeroize::Zeroizing::new(
            std::env::var(ARWEAVE_TEST_KEY_ENV)
                .map_err(|_| format!("--arweave-test-network needs {ARWEAVE_TEST_KEY_ENV}"))?,
        );
        let key = client_signer::arweave::ArweaveKey::from_jwk(&jwk).map_err(|e| e.to_string())?;
        signer.set_arweave_key(key, network);
    }
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    serve(&mut signer, stdin, stdout).map_err(|e| format!("session ended: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("client-signer: {e}");
            ExitCode::FAILURE
        }
    }
}
