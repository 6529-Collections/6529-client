//! `c6529 publish`: publishes a file content-addressed, then fetches it back
//! through the verified fetch path and compares (R17 C1 follow-up). For IPFS
//! the fetch happens only with `--gateway`.
//!
//! ```text
//! c6529 publish <file> --to ipfs [--kubo-api http://127.0.0.1:5001] [--kubo-mode add|import]
//!       [--gateway http://127.0.0.1:8080] [--pinning-service <url>] [--encrypt 1] [--private-ok 1]
//! c6529 publish <file> --to arweave --arweave <url> [--network arlocal] [--mint 1]
//!       [--content-type <mime>] [--encrypt 1]
//! ```
//!
//! - IPFS: a local Kubo node over its RPC (loopback only). A pinning service
//!   from the IPFS Pinning Service API spec is optional; its token comes from
//!   `C6529_PINNING_TOKEN` for one run. Encrypted media is pinned only with
//!   `--private-ok 1`, for a node that announces nothing (an offline node).
//! - Arweave: signed by the signer process, which takes a throwaway test key
//!   from `C6529_ARWEAVE_TEST_JWK` for arlocal only. No real network is
//!   allowed until the owner decides who publishes and pays (MG8).
//!
//! `--encrypt`, `--private-ok` and `--mint` take `1` or `0`. Any other value,
//! a repeated or unknown option or an extra argument stops publication.
//!
//! Object keys of encrypted media are never printed: the command seals,
//! publishes, fetches back and decrypts in memory, and reports the result.

use crate::Args;
use client_codec::ipc::{Request, Response};
use client_content::arweave::{ArweaveTxId, DataTx};
use client_content::arweave_publish::{ARLOCAL, ArweaveGateway, ArweaveSigner, publish_arweave};
use client_content::fetch::{ContentUri, Fetcher, Source, SourceKind};
use client_content::pin::{KuboMode, KuboRpc, Pinner, PinningServiceApi};
use client_content::publish::{
    Located, fetch_and_open, publish_ciphertext, publish_ciphertext_arweave, publish_ipfs, seal,
};
use client_content::{ContentError, VerifiedBy};
use client_core::signer_client::SignerClient;
use std::sync::Mutex;
use std::time::Instant;

const USER_AGENT: &str = concat!("6529-client/", env!("CARGO_PKG_VERSION"), " (publish)");
/// The attachment's 6529 blob id when the ciphertext is only on IPFS or
/// arlocal in this command (the reference is used in memory to decrypt, and
/// never sent).
const NO_BLOB: &str = "0x00000000000000000000000000000000";

/// Options that take a value.
const VALUES: [&str; 8] = [
    "to",
    "kubo-api",
    "kubo-mode",
    "gateway",
    "pinning-service",
    "arweave",
    "network",
    "content-type",
];
/// Options that are `1` (on) or `0` (off).
pub(super) const FLAGS: [&str; 3] = ["encrypt", "private-ok", "mint"];

/// Refuses a command line that is not fully understood. A mistyped
/// `--encrypt` must not publish the plaintext.
fn check_options(args: &Args) -> Result<(), String> {
    for (name, value) in &args.opts {
        let name = name.as_str();
        if FLAGS.contains(&name) {
            if value != "1" && value != "0" {
                return Err(format!("publish: --{name} must be 1 or 0"));
            }
        } else if !VALUES.contains(&name) {
            return Err(format!("publish: unknown option --{name}"));
        }
    }
    if let Some(extra) = args.positional.get(1) {
        return Err(format!("publish: unexpected argument {extra}"));
    }
    Ok(())
}

/// Whether a flag is on; `check_options` has refused other values.
fn flag(args: &Args, name: &str) -> bool {
    args.opts.get(name).is_some_and(|v| v == "1")
}

fn how(v: VerifiedBy) -> String {
    match v {
        VerifiedBy::Rebuilt(p) => format!("rebuilt ({})", p.kubo_flags()),
        other => format!("{other:?}"),
    }
}

pub fn publish(args: &Args) -> Result<(), String> {
    check_options(args)?;
    let file = args
        .positional
        .first()
        .ok_or("usage: c6529 publish <file> --to ipfs|arweave [options]")?;
    let bytes = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let name = std::path::Path::new(file)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());
    match args.opts.get("to").map(String::as_str) {
        Some("ipfs") => to_ipfs(args, &bytes, &name),
        Some("arweave") => to_arweave(args, &bytes),
        _ => Err("--to is ipfs or arweave".into()),
    }
}

fn to_ipfs(args: &Args, bytes: &[u8], name: &str) -> Result<(), String> {
    let api = args
        .opts
        .get("kubo-api")
        .map_or("http://127.0.0.1:5001", String::as_str);
    let mode = match args.opts.get("kubo-mode").map(String::as_str) {
        None | Some("add") => KuboMode::Add,
        Some("import") => KuboMode::DagImport,
        Some(m) => return Err(format!("unknown --kubo-mode {m} (add, import)")),
    };
    let mut kubo = KuboRpc::new(api, mode).map_err(|e| e.to_string())?;
    kubo.allow_private = flag(args, "private-ok");
    println!(
        "kubo {} at {api}",
        kubo.version().map_err(|e| e.to_string())?
    );
    let service = match args.opts.get("pinning-service") {
        Some(url) => Some(
            PinningServiceApi::new(url, std::env::var("C6529_PINNING_TOKEN").ok())
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let mut pinners: Vec<&dyn Pinner> = vec![&kubo];
    if let Some(s) = &service {
        pinners.push(s);
    }
    let mut fetcher = Fetcher::new(USER_AGENT);
    if let Some(gw) = args.opts.get("gateway") {
        let base = client_content::http::check_base(gw).map_err(|e| e.to_string())?;
        fetcher.ipfs = vec![
            Source {
                kind: SourceKind::Path,
                base: base.clone(),
            },
            Source {
                kind: SourceKind::Car,
                base,
            },
        ];
    }

    if flag(args, "encrypt") {
        let t = Instant::now();
        let sealed = seal(bytes).map_err(|e| e.to_string())?;
        let p = publish_ciphertext(&sealed, &pinners).map_err(|e| e.to_string())?;
        println!(
            "published (encrypted, 6529-e2ee-blob-v1): ciphertext {} ({} bytes, {} chunks) for {} bytes of plaintext in {} ms",
            sealed.ct.cid,
            sealed.ct.size,
            sealed.sealed.chunks.len(),
            sealed.size,
            t.elapsed().as_millis()
        );
        for r in &p.receipts {
            println!("  pinned by {} ({:?})", r.pinner, r.status);
        }
        if args.opts.contains_key("gateway") {
            let att = sealed.attachment(bytes, NO_BLOB, "application/octet-stream", name);
            let t = Instant::now();
            let pt = fetch_and_open(&att, &fetcher, Located::Ipfs).map_err(|e| e.to_string())?;
            if pt.as_bytes() != bytes {
                return Err("fetched and decrypted bytes differ from the file".into());
            }
            println!(
                "fetched back by CID, verified, decrypted and checked (ct, GCM, size, pt_sha256) in {} ms",
                t.elapsed().as_millis()
            );
        }
        return Ok(());
    }

    let p = publish_ipfs(bytes, &pinners, Some(name), false).map_err(|e| e.to_string())?;
    println!(
        "published {}\t{} bytes\tsha256 {}\t{} blocks, CAR {} bytes\tbuild {} ms, pin {} ms",
        p.media.cid,
        p.media.size,
        client_content::hex(&p.media.sha256.unwrap_or_default()),
        p.blocks,
        p.car_bytes,
        p.build_ms,
        p.pin_ms
    );
    for r in &p.receipts {
        println!("  pinned by {} ({:?}): same CID", r.pinner, r.status);
    }
    if args.opts.contains_key("gateway") {
        let uri = ContentUri::Ipfs {
            cid: p.media.cid,
            path: String::new(),
        };
        let got = fetcher.fetch(&uri).map_err(|e| e.to_string())?;
        if got.bytes.as_bytes() != bytes {
            return Err("fetched bytes differ from the file".into());
        }
        println!(
            "fetched back\t{}\t{}\t{}\tfetch {} ms, verify {} ms",
            got.source,
            got.method,
            how(got.bytes.verified_by()),
            got.fetch_ms,
            got.verify_ms
        );
    }
    Ok(())
}

/// The signer process behind the content crate's signer interface.
struct ProcessSigner {
    client: Mutex<SignerClient>,
    owner: Vec<u8>,
}

impl ProcessSigner {
    /// Starts a staging signer with a throwaway Arweave key for `network`
    /// (from `C6529_ARWEAVE_TEST_JWK`, which it inherits for this run).
    fn spawn(network: &str, state_dir: &std::path::Path) -> Result<ProcessSigner, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let signer = exe.with_file_name(if cfg!(windows) {
            "client-signer.exe"
        } else {
            "client-signer"
        });
        let args: Vec<String> = [
            "--state-dir",
            &state_dir.to_string_lossy(),
            "--environment",
            "staging",
            "--keystore",
            "memory",
            "--arweave-test-network",
            network,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut client = SignerClient::spawn(&signer, &args).map_err(|e| format!("signer: {e}"))?;
        let owner = match client
            .call(&Request::ArweaveIdentity)
            .map_err(|e| e.to_string())?
        {
            Response::ArweaveIdentity { owner, .. } => {
                client_codec::arweave::b64url_decode(&owner).ok_or("signer: bad owner")?
            }
            other => return Err(format!("signer has no Arweave key: {other:?}")),
        };
        Ok(ProcessSigner {
            client: Mutex::new(client),
            owner,
        })
    }
}

impl ArweaveSigner for ProcessSigner {
    fn owner(&self) -> Result<Vec<u8>, ContentError> {
        Ok(self.owner.clone())
    }

    fn sign(&self, network: &str, tx: &DataTx) -> Result<Vec<u8>, ContentError> {
        let mut c = self
            .client
            .lock()
            .map_err(|_| ContentError::Io("signer lock".into()))?;
        match c
            .call(&Request::SignArweave {
                network: network.into(),
                tx: tx.to_json().to_string(),
            })
            .map_err(|e| ContentError::Io(e.to_string()))?
        {
            Response::Signed {
                summary, signature, ..
            } => {
                println!("signer: {}", summary.title);
                for l in &summary.lines {
                    println!("  {l}");
                }
                client_codec::hex::decode(&signature).ok_or(ContentError::Malformed("signature"))
            }
            Response::Refused { reason, detail, .. } => Err(ContentError::Io(format!(
                "signer refused ({reason:?}): {detail}"
            ))),
            other => Err(ContentError::Io(format!("signer: {other:?}"))),
        }
    }
}

fn to_arweave(args: &Args, bytes: &[u8]) -> Result<(), String> {
    let url = args
        .opts
        .get("arweave")
        .ok_or("--arweave <gateway url> is required (for example http://127.0.0.1:1984)")?;
    let network = args.opts.get("network").map_or(ARLOCAL, String::as_str);
    let gw = ArweaveGateway::new(url).map_err(|e| e.to_string())?;
    let state = std::env::temp_dir().join(format!("c6529-publish-signer-{}", std::process::id()));
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    let result = (|| -> Result<(), String> {
        let signer = ProcessSigner::spawn(network, &state)?;
        let address = client_codec::arweave::address_of(&signer.owner);
        if flag(args, "mint") {
            gw.arlocal_mint(&address, "1000000000000000")
                .map_err(|e| e.to_string())?;
            println!("arlocal: minted test AR for {address}");
        }
        let mut fetcher = Fetcher::new(USER_AGENT);
        fetcher.arweave = vec![gw.base().to_string()];
        fetcher.arweave_owner = Some(address);
        let mime = args
            .opts
            .get("content-type")
            .map_or("application/octet-stream", String::as_str);

        if flag(args, "encrypt") {
            let sealed = seal(bytes).map_err(|e| e.to_string())?;
            let p = publish_ciphertext_arweave(&sealed, network, &signer, &gw)
                .map_err(|e| e.to_string())?;
            println!(
                "posted (encrypted) {}\t{} bytes of ciphertext",
                p.id, p.size
            );
            mine_and_wait(&gw, network, &p.id)?;
            let att = sealed.attachment(bytes, NO_BLOB, mime, "file");
            let pt = fetch_and_open(&att, &fetcher, Located::Arweave(p.id))
                .map_err(|e| e.to_string())?;
            if pt.as_bytes() != bytes {
                return Err("fetched and decrypted bytes differ from the file".into());
            }
            println!("fetched back, verified (id, RSA-PSS, data_root, ct), decrypted and checked");
            return Ok(());
        }

        let t = Instant::now();
        let p = publish_arweave(
            bytes,
            &[("Content-Type", mime)],
            network,
            &signer,
            &gw,
            false,
        )
        .map_err(|e| e.to_string())?;
        println!(
            "posted ar://{}\t{} bytes\tfee {} winston\tin {} ms",
            p.id,
            p.size,
            p.reward,
            t.elapsed().as_millis()
        );
        mine_and_wait(&gw, network, &p.id)?;
        let got = fetcher
            .fetch(&ContentUri::Arweave(p.id))
            .map_err(|e| e.to_string())?;
        if got.bytes.as_bytes() != bytes {
            return Err("fetched bytes differ from the file".into());
        }
        println!(
            "fetched back\t{}\t{}\tfetch {} ms, verify {} ms",
            got.source,
            how(got.bytes.verified_by()),
            got.fetch_ms,
            got.verify_ms
        );
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&state);
    result
}

fn mine_and_wait(gw: &ArweaveGateway, network: &str, id: &ArweaveTxId) -> Result<(), String> {
    if network == ARLOCAL {
        gw.arlocal_mine().map_err(|e| e.to_string())?;
    }
    match gw.confirmations(id).map_err(|e| e.to_string())? {
        Some(n) => println!("confirmations: {n}"),
        None => println!("pending (not yet in a block)"),
    }
    Ok(())
}
