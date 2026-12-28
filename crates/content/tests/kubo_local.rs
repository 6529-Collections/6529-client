//! Publishing to a local Kubo node and fetching back through the verified
//! fetch path, end to end.
//!
//! The test starts its own Kubo daemon: offline (no swarm, nothing
//! announced), in a fresh repository, with the RPC and gateway on loopback
//! ports chosen by the system. It needs `KUBO_BIN`, the path of a Kubo
//! (`ipfs`) binary. Without it the test prints a notice and passes, unless
//! `KUBO_REQUIRED=1`, when it fails.

use client_content::fetch::{ContentUri, Fetcher, Source, SourceKind};
use client_content::pin::{KuboMode, KuboRpc, Pinner};
use client_content::publish::publish_ipfs;
use client_content::{Cid, VerifiedBy};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn pattern(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7 + seed) % 251) as u8).collect()
}

struct Kubo {
    child: Child,
    repo: PathBuf,
    api: String,
    gateway: String,
}

impl Drop for Kubo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.repo);
    }
}

fn start_kubo(name: &str) -> Option<Kubo> {
    let required = std::env::var("KUBO_REQUIRED").as_deref() == Ok("1");
    let Ok(bin) = std::env::var("KUBO_BIN") else {
        assert!(!required, "KUBO_REQUIRED=1 but KUBO_BIN is not set");
        eprintln!("kubo test skipped: set KUBO_BIN to a Kubo (ipfs) binary");
        return None;
    };
    let repo = std::env::temp_dir().join(format!("c6529-kubo-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo);
    // The test profile: loopback addresses on system-chosen ports, no
    // bootstrap peers, no LAN discovery.
    let init = Command::new(&bin)
        .args(["init", "--profile=test", "-e"])
        .env("IPFS_PATH", &repo)
        .output()
        .expect("run kubo init");
    assert!(init.status.success(), "kubo init failed");
    let mut child = Command::new(&bin)
        .args(["daemon", "--offline"])
        .env("IPFS_PATH", &repo)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start kubo");
    let out = BufReader::new(child.stdout.take().unwrap());
    let (mut api, mut gateway) = (None, None);
    let port = |line: &str| line.rsplit('/').next().map(|p| p.trim().to_string());
    for line in out.lines() {
        let line = line.unwrap();
        if line.starts_with("RPC API server listening on /ip4/127.0.0.1/tcp/") {
            api = port(&line).map(|p| format!("http://127.0.0.1:{p}"));
        } else if line.starts_with("Gateway server listening on /ip4/127.0.0.1/tcp/") {
            gateway = port(&line).map(|p| format!("http://127.0.0.1:{p}"));
        } else if line.contains("Daemon is ready") {
            break;
        }
    }
    Some(Kubo {
        child,
        repo,
        api: api.expect("kubo RPC address"),
        gateway: gateway.expect("kubo gateway address"),
    })
}

fn fetch_back(gateway: &str, kind: SourceKind, cid: &Cid) -> client_content::fetch::Fetched {
    let mut f = Fetcher::with_timeout("6529-client tests (kubo)", Duration::from_secs(60));
    f.ipfs = vec![Source {
        kind,
        base: gateway.to_string(),
    }];
    f.fetch(&ContentUri::Ipfs {
        cid: *cid,
        path: String::new(),
    })
    .unwrap_or_else(|e| panic!("fetch {cid} via {gateway}: {e}"))
}

#[test]
fn publish_to_local_kubo_and_fetch_back_verified() {
    let Some(kubo) = start_kubo("publish") else {
        return;
    };
    let add = KuboRpc::new(&kubo.api, KuboMode::Add).unwrap();
    let import = KuboRpc::new(&kubo.api, KuboMode::DagImport).unwrap();
    eprintln!("kubo {} (offline)", add.version().unwrap());
    let started = Instant::now();
    for (i, n) in [
        0usize,
        12,
        1024 * 1024,
        1024 * 1024 + 1,
        5 * 1024 * 1024 + 7,
    ]
    .into_iter()
    .enumerate()
    {
        // Kubo adds the file itself: its CID must equal the one built here.
        let data = pattern(n, i);
        let p = publish_ipfs(&data, &[&add], Some("file"), false).unwrap();
        assert_eq!(p.receipts[0].cid, p.media.cid, "{n} bytes");

        // Back through the gateway, whole (re-chunked) and as a CAR (walked).
        let whole = fetch_back(&kubo.gateway, SourceKind::Path, &p.media.cid);
        assert_eq!(whole.bytes.as_bytes(), &data[..]);
        assert!(matches!(
            whole.bytes.verified_by(),
            VerifiedBy::RawBlock | VerifiedBy::Rebuilt(_)
        ));
        let car = fetch_back(&kubo.gateway, SourceKind::Car, &p.media.cid);
        assert_eq!(car.bytes.as_bytes(), &data[..]);
        assert_eq!(car.bytes.verified_by(), VerifiedBy::DagWalk);

        // The CAR built here imports to the same root, pinned.
        let other = pattern(n, i + 100);
        let q = publish_ipfs(&other, &[&import], None, false).unwrap();
        assert_eq!(q.receipts[0].cid, q.media.cid);
        let back = fetch_back(&kubo.gateway, SourceKind::Car, &q.media.cid);
        assert_eq!(back.bytes.as_bytes(), &other[..]);
        import.unpin(&q.media.cid).unwrap();
    }
    eprintln!(
        "5 sizes, add + import + 3 fetches each: {} ms",
        started.elapsed().as_millis()
    );
}

#[test]
fn private_content_only_on_a_node_set_to_keep_it() {
    let Some(kubo) = start_kubo("private") else {
        return;
    };
    let mut add = KuboRpc::new(&kubo.api, KuboMode::Add).unwrap();
    assert!(publish_ipfs(b"ciphertext", &[&add], None, true).is_err());
    // This node is offline: it announces nothing, so it may keep ciphertext.
    add.allow_private = true;
    let p = publish_ipfs(b"ciphertext", &[&add], None, true).unwrap();
    assert_eq!(p.media.cid, Cid::raw_of(b"ciphertext"));
}

#[test]
fn encrypted_media_round_trips_through_local_kubo() {
    use client_content::publish::{Located, fetch_and_open, publish_ciphertext, seal};
    let Some(kubo) = start_kubo("encrypted") else {
        return;
    };
    let mut node = KuboRpc::new(&kubo.api, KuboMode::Add).unwrap();
    let pt = pattern(3 * 1024 * 1024 + 5, 7);
    let sealed = seal(&pt).unwrap();
    // A node that may announce never gets ciphertext.
    assert!(publish_ciphertext(&sealed, &[&node]).is_err());
    node.allow_private = true;
    let p = publish_ciphertext(&sealed, &[&node]).unwrap();
    assert_eq!(p.receipts[0].cid, sealed.ct.cid);

    let mut f = Fetcher::with_timeout("6529-client tests (kubo)", Duration::from_secs(60));
    f.ipfs = vec![
        Source {
            kind: SourceKind::Car,
            base: kubo.gateway.clone(),
        },
        Source {
            kind: SourceKind::Path,
            base: kubo.gateway.clone(),
        },
    ];
    let att = sealed.attachment(
        &pt,
        "0x00000000000000000000000000000000",
        "video/mp4",
        "v.mp4",
    );
    let opened = fetch_and_open(&att, &f, Located::Ipfs).unwrap();
    assert_eq!(opened.as_bytes(), &pt[..]);

    // Another object's key over the same ciphertext fails to open.
    let other = seal(&pt).unwrap();
    let wrong = client_content::EncryptedMediaRef {
        k: other
            .attachment(&pt, "0x00000000000000000000000000000000", "x", "x")
            .k,
        ..att
    };
    assert!(fetch_and_open(&wrong, &f, Located::Ipfs).is_err());
}
