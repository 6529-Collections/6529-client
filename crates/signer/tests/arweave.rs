//! The signer's Arweave key: decode, allowlist, sign. Then the whole publish
//! path against arlocal, the local Arweave emulator: post, mine, fetch back
//! and verify with the readers' own verifier.
//!
//! The key is a throwaway RSA-4096 key that Node makes for each run and
//! hands over in memory; it is never written anywhere. Without Node these
//! tests print a notice and pass, unless `MLS_INTEROP_REQUIRED=1` (CI's
//! "Node is required" switch). The arlocal test also needs `ARLOCAL_URL`
//! (for example `http://127.0.0.1:1984`); without it, it passes with a
//! notice unless `ARLOCAL_REQUIRED=1`.

use client_codec::arweave::{DataTx, address_of};
use client_codec::ipc::{Refusal, Request, Response};
use client_content::arweave::{TxHeader, rsa_pss_verify, verify_header};
use client_content::arweave_publish::{ARLOCAL, ArweaveGateway, ArweaveSigner, publish_arweave};
use client_content::fetch::{ContentUri, Fetcher};
use client_content::{ContentError, ContentId, VerifiedBy};
use client_signer::arweave::ArweaveKey;
use client_signer::decode::{Environment, Policy};
use client_signer::keystore::MemoryKeyStore;
use client_signer::server::Signer;
use client_signer::state::StateFile;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// A fresh throwaway JWK from Node's RSA key generator, in memory only.
fn test_jwk() -> Option<String> {
    let required = std::env::var("MLS_INTEROP_REQUIRED").as_deref() == Ok("1");
    let script = "const {generateKeyPairSync}=require('crypto');\
        const {privateKey}=generateKeyPairSync('rsa',{modulusLength:4096,publicExponent:65537});\
        process.stdout.write(JSON.stringify(privateKey.export({format:'jwk'})));";
    match std::process::Command::new("node")
        .args(["-e", script])
        .output()
    {
        Ok(o) if o.status.success() => Some(String::from_utf8(o.stdout).unwrap()),
        other => {
            assert!(
                !required,
                "node is required to make the test key: {other:?}"
            );
            eprintln!("arweave signer tests skipped: node is not available");
            None
        }
    }
}

fn signer_with(jwk: &str) -> (Signer, Vec<u8>) {
    let mut policy = Policy::new(Environment::StagingOnly);
    policy.require_sanctions = false;
    let mut s = Signer::new(
        Box::new(MemoryKeyStore::default()),
        StateFile::in_memory(),
        policy,
        None,
        Box::new(|| 1_762_560_000_000),
    )
    .unwrap();
    let key = ArweaveKey::from_jwk(jwk).unwrap();
    let owner = key.owner().to_vec();
    s.set_arweave_key(key, ARLOCAL);
    (s, owner)
}

fn data_tx(owner: &[u8]) -> DataTx {
    DataTx {
        owner: owner.to_vec(),
        target: Vec::new(),
        quantity: "0".into(),
        reward: "65595508".into(),
        last_tx: vec![3; 48],
        tags: vec![(b"Content-Type".to_vec(), b"text/csv".to_vec())],
        data_size: "1000".into(),
        data_root: vec![4; 32],
    }
}

fn sign(s: &mut Signer, network: &str, tx: &serde_json::Value) -> Response {
    s.handle(Request::SignArweave {
        network: network.into(),
        tx: tx.to_string(),
    })
}

#[test]
fn signs_only_decoded_allowed_data_transactions() {
    let Some(jwk) = test_jwk() else { return };
    let (mut s, owner) = signer_with(&jwk);
    let tx = data_tx(&owner);
    let Response::Signed {
        summary,
        signature,
        signed,
    } = sign(&mut s, ARLOCAL, &tx.to_json())
    else {
        panic!("refused")
    };
    // The person sees what is published, by whom, for what fee.
    assert_eq!(summary.title, "Publish 1000 bytes to Arweave (arlocal)");
    assert!(
        summary
            .lines
            .contains(&format!("From {}", address_of(&owner)))
    );
    assert!(
        summary
            .lines
            .contains(&"Fee 0.000065595508 AR (65595508 winston)".to_string())
    );
    assert!(
        summary
            .lines
            .contains(&"Tag Content-Type: text/csv".to_string())
    );
    assert_eq!(signed, tx.to_json());
    // The signature verifies with the readers' RSA-PSS verifier, and the
    // whole transaction with the header verifier.
    let sig = client_codec::hex::decode(&signature).unwrap();
    assert_eq!(sig.len(), 512);
    assert!(rsa_pss_verify(&owner, &tx.signature_data(), &sig));
    let header = TxHeader::from_json(&tx.signed_json(&sig, None)).unwrap();
    verify_header(&header.id.clone(), header, Some(&address_of(&owner))).unwrap();

    let refused = |r: Response| match r {
        Response::Refused { reason, .. } => reason,
        other => panic!("signed: {other:?}"),
    };
    // Not an allowed network (mainnet is not, until the owner decides).
    assert_eq!(
        refused(sign(&mut s, "mainnet", &tx.to_json())),
        Refusal::NotAllowed
    );
    // A transfer of AR.
    let mut transfer = tx.clone();
    transfer.target = vec![9; 32];
    transfer.quantity = "1000000".into();
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &transfer.to_json())),
        Refusal::NotAllowed
    );
    // Another key's transaction.
    let mut other = tx.clone();
    other.owner = vec![0x80; 512];
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &other.to_json())),
        Refusal::Invalid
    );
    // A tag that is not text, unknown fields, a raw hash: blind signing.
    let mut binary = tx.clone();
    binary.tags = vec![(b"Blob".to_vec(), vec![0xff, 0xfe])];
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &binary.to_json())),
        Refusal::BlindSigning
    );
    let mut extra = tx.to_json();
    extra["signature_data"] = json!("AAAA");
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &extra)),
        Refusal::BlindSigning
    );
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &json!("not a tx"))),
        Refusal::BlindSigning
    );
    // Too large, too expensive, a data_root that does not fit the size.
    let mut big = tx.clone();
    big.data_size = (20 * 1024 * 1024).to_string();
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &big.to_json())),
        Refusal::NotAllowed
    );
    let mut dear = tx.clone();
    dear.reward = "5000000000000".into();
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &dear.to_json())),
        Refusal::NotAllowed
    );
    let mut rootless = tx;
    rootless.data_root = Vec::new();
    assert_eq!(
        refused(sign(&mut s, ARLOCAL, &rootless.to_json())),
        Refusal::Invalid
    );

    // A signer without an Arweave key refuses.
    let mut bare = Signer::new(
        Box::new(MemoryKeyStore::default()),
        StateFile::in_memory(),
        Policy::new(Environment::StagingOnly),
        None,
        Box::new(|| 0),
    )
    .unwrap();
    assert_eq!(
        refused(sign(&mut bare, ARLOCAL, &data_tx(&owner).to_json())),
        Refusal::NoKeys
    );
    // Keys that are not Arweave's shape are refused at load.
    assert!(ArweaveKey::from_jwk("{}").is_err());
    assert!(!format!("{:?}", ArweaveKey::from_jwk(&jwk).unwrap()).contains("\"d\""));
}

/// The in-process signer behind the content crate's signer interface.
struct InProcess {
    signer: Mutex<Signer>,
    owner: Vec<u8>,
}

impl ArweaveSigner for InProcess {
    fn owner(&self) -> Result<Vec<u8>, ContentError> {
        Ok(self.owner.clone())
    }

    fn sign(&self, network: &str, tx: &DataTx) -> Result<Vec<u8>, ContentError> {
        let mut s = self.signer.lock().unwrap();
        match sign(&mut s, network, &tx.to_json()) {
            Response::Signed { signature, .. } => {
                client_codec::hex::decode(&signature).ok_or(ContentError::Malformed("signature"))
            }
            Response::Refused { reason, detail, .. } => Err(ContentError::Io(format!(
                "signer refused ({reason:?}): {detail}"
            ))),
            other => Err(ContentError::Io(format!("signer: {other:?}"))),
        }
    }
}

fn pattern(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7 + seed) % 251) as u8).collect()
}

#[test]
fn publish_to_arlocal_mine_fetch_and_verify() {
    let required = std::env::var("ARLOCAL_REQUIRED").as_deref() == Ok("1");
    let Ok(url) = std::env::var("ARLOCAL_URL") else {
        assert!(!required, "ARLOCAL_REQUIRED=1 but ARLOCAL_URL is not set");
        eprintln!("arlocal test skipped: set ARLOCAL_URL (for example http://127.0.0.1:1984)");
        return;
    };
    let Some(jwk) = test_jwk() else { return };
    let (signer, owner) = signer_with(&jwk);
    let signer = InProcess {
        signer: Mutex::new(signer),
        owner: owner.clone(),
    };
    let gw = ArweaveGateway::new(&url).unwrap();
    // Test AR for the throwaway key (arlocal only).
    gw.arlocal_mint(&address_of(&owner), "100000000000000")
        .unwrap();

    let mut fetcher = Fetcher::new("6529-client tests (arlocal)");
    fetcher.arweave = vec![gw.base().to_string()];
    fetcher.arweave_owner = Some(address_of(&owner));
    // Sizes around Arweave's 256 KiB chunks and the 32 KiB rebalance.
    for (i, n) in [1usize, 1000, 262_144 + 1000, 600_000, 1_048_577]
        .into_iter()
        .enumerate()
    {
        let data = pattern(n, i);
        let p = publish_arweave(
            &data,
            &[
                ("Content-Type", "application/octet-stream"),
                ("App-Name", "6529-client-test"),
            ],
            ARLOCAL,
            &signer,
            &gw,
            false,
        )
        .unwrap_or_else(|e| panic!("{n} bytes: {e}"));
        gw.arlocal_mine().unwrap();
        let back = fetcher
            .fetch(&ContentUri::Arweave(p.id))
            .unwrap_or_else(|e| panic!("fetch {n} bytes: {e}"));
        assert_eq!(back.bytes.as_bytes(), &data[..], "{n} bytes");
        assert_eq!(back.bytes.verified_by(), VerifiedBy::ArweaveL1);
        assert_eq!(back.bytes.content_id(), &ContentId::Arweave(p.id));
        assert!(gw.confirmations(&p.id).unwrap().is_some(), "mined");
    }

    // Encrypted media: on arlocal only (the path works), never a real network.
    let pt = pattern(1_048_576 + 33, 9);
    let sealed = client_content::publish::seal(&pt).unwrap();
    let p = client_content::publish::publish_ciphertext_arweave(&sealed, ARLOCAL, &signer, &gw)
        .unwrap();
    gw.arlocal_mine().unwrap();
    let att = sealed.attachment(
        &pt,
        "0x00000000000000000000000000000000",
        "image/png",
        "p.png",
    );
    let opened = client_content::publish::fetch_and_open(
        &att,
        &fetcher,
        client_content::publish::Located::Arweave(p.id),
    )
    .unwrap();
    assert_eq!(opened.as_bytes(), &pt[..]);
    assert!(matches!(
        client_content::publish::publish_ciphertext_arweave(&sealed, "mainnet", &signer, &gw),
        Err(ContentError::Unsupported(_))
    ));
    assert!(matches!(
        publish_arweave(b"ciphertext", &[], "mainnet", &signer, &gw, true),
        Err(ContentError::Unsupported(_))
    ));
    // The signer refuses a network it does not allow, before anything posts.
    assert!(publish_arweave(b"x", &[], "mainnet", &signer, &gw, false).is_err());

    // A node that refuses the transaction (here: a key with no balance)
    // fails the publish; it is never reported as posted.
    let Some(unfunded_jwk) = test_jwk() else {
        return;
    };
    let (unfunded, unfunded_owner) = signer_with(&unfunded_jwk);
    let unfunded = InProcess {
        signer: Mutex::new(unfunded),
        owner: unfunded_owner,
    };
    let err = publish_arweave(&pattern(5000, 1), &[], ARLOCAL, &unfunded, &gw, false).unwrap_err();
    assert!(err.to_string().contains("POST /tx refused"), "{err}");
}

/// What the test node does with one `POST /tx`.
#[derive(Clone, Copy)]
enum OnPost {
    /// Reads the transaction, then closes without an answer.
    HangUp,
    Answer(&'static str),
}

/// A local node that answers posts in the given order (the last one repeats)
/// and records the id of each posted transaction. `mined` is what it says
/// about a transaction's status.
fn node(on_post: Vec<OnPost>, mined: bool) -> (ArweaveGateway, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let posted = Arc::new(Mutex::new(Vec::new()));
    let seen = posted.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            if reader.read_line(&mut request).is_err() || request.is_empty() {
                continue;
            }
            let mut length = 0;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).is_err() || h.trim_end().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let (status, answer) = if request.starts_with("POST /tx ") {
                let tx: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let mut ids = seen.lock().unwrap();
                ids.push(tx["id"].as_str().unwrap().to_string());
                match on_post[(ids.len() - 1).min(on_post.len() - 1)] {
                    OnPost::HangUp => continue,
                    OnPost::Answer(status) => (status, String::new()),
                }
            } else if request.starts_with("GET /price/") {
                ("200 OK", "1".to_string())
            } else if request.starts_with("GET /tx_anchor") {
                ("200 OK", client_codec::arweave::b64url_encode(&[3; 48]))
            } else if mined && request.contains("/status ") {
                ("200 OK", r#"{"number_of_confirmations":1}"#.to_string())
            } else {
                ("404 Not Found", String::new())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    (ArweaveGateway::new(&base).unwrap(), posted)
}

fn in_process(jwk: &str) -> InProcess {
    let (signer, owner) = signer_with(jwk);
    InProcess {
        signer: Mutex::new(signer),
        owner,
    }
}

#[test]
fn a_lost_answer_is_settled_with_the_same_transaction() {
    let Some(jwk) = test_jwk() else { return };
    let signer = in_process(&jwk);
    for (first, second, mined) in [
        (OnPost::HangUp, OnPost::Answer("200 OK"), false),
        (
            OnPost::HangUp,
            OnPost::Answer("208 Already Reported"),
            false,
        ),
        // Refused the second time because the first one is in a block.
        (OnPost::HangUp, OnPost::Answer("400 Bad Request"), true),
        (OnPost::HangUp, OnPost::HangUp, true),
        // The gateway gave up waiting for its node.
        (
            OnPost::Answer("504 Gateway Timeout"),
            OnPost::Answer("208 Already Reported"),
            false,
        ),
    ] {
        let (gw, posted) = node(vec![first, second], mined);
        let p = publish_arweave(b"data", &[], ARLOCAL, &signer, &gw, false).unwrap();
        let id = p.id.to_string();
        assert_eq!(*posted.lock().unwrap(), [id.clone(), id]);
    }
}

#[test]
fn an_unsettled_post_names_the_transaction() {
    let Some(jwk) = test_jwk() else { return };
    let signer = in_process(&jwk);
    for second in [OnPost::HangUp, OnPost::Answer("400 Bad Request")] {
        let (gw, posted) = node(vec![OnPost::HangUp, second], false);
        let err = publish_arweave(b"data", &[], ARLOCAL, &signer, &gw, false).unwrap_err();
        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 2, "{err}");
        assert_eq!(posted[0], posted[1]);
        assert!(err.to_string().contains(&posted[0]), "{err}");
    }
}

#[test]
fn a_refused_post_is_not_repeated() {
    let Some(jwk) = test_jwk() else { return };
    let signer = in_process(&jwk);
    let (gw, posted) = node(vec![OnPost::Answer("400 Bad Request")], false);
    let err = publish_arweave(b"data", &[], ARLOCAL, &signer, &gw, false).unwrap_err();
    assert!(err.to_string().contains("POST /tx refused"), "{err}");
    assert_eq!(posted.lock().unwrap().len(), 1);
}
