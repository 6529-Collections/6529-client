//! Pinners without a network: a mock pinner behind the `Pinner` trait, and
//! the IPFS Pinning Service API adapter against a local mock server.

use client_content::pin::{
    KuboMode, KuboRpc, PinItem, PinReceipt, PinStatus, Pinner, PinningServiceApi,
};
use client_content::publish::{prepare, publish_ipfs};
use client_content::{Cid, ContentError, DagParams};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

/// An in-memory pinner. It keeps what it is given and answers with the CID
/// it computes itself, or a wrong one when told to lie.
#[derive(Debug, Default)]
struct MockPinner {
    kept: Mutex<BTreeMap<String, usize>>,
    lie: bool,
}

impl Pinner for MockPinner {
    fn id(&self) -> String {
        "mock".into()
    }

    fn pin(&self, item: &PinItem<'_>) -> Result<PinReceipt, ContentError> {
        // The mock hashes the file itself, as an independent pinner would.
        let mut cid = client_content::build(item.file, item.params).root;
        if self.lie {
            cid = Cid::raw_of(b"something else");
        }
        self.kept
            .lock()
            .unwrap()
            .insert(cid.to_string(), item.file.len());
        client_content::pin::check_receipt(
            item,
            PinReceipt {
                pinner: self.id(),
                cid,
                status: PinStatus::Pinned,
                request_id: None,
            },
        )
    }

    fn unpin(&self, cid: &Cid) -> Result<(), ContentError> {
        self.kept.lock().unwrap().remove(&cid.to_string());
        Ok(())
    }
}

#[test]
fn publishes_to_every_pinner_and_checks_each_cid() {
    let a = MockPinner::default();
    let b = MockPinner::default();
    for n in [0, 1000, 1024 * 1024, 1024 * 1024 + 1, 3 * 1024 * 1024 + 5] {
        let data = pattern(n);
        let p = publish_ipfs(&data, &[&a, &b], Some("x"), false).unwrap();
        assert_eq!(p.receipts.len(), 2);
        assert_eq!(p.media.size, n as u64);
        assert_eq!(
            p.media.cid,
            client_content::build(&data, DagParams::R17).root
        );
        // Up to 1 MiB the CID is the sha256 (one raw block).
        if n <= 1024 * 1024 {
            assert_eq!(p.media.cid, Cid::raw_of(&data));
        }
        // The CAR built for pinners walks back to the bytes.
        let (_, car, _) = prepare(&data);
        let c = client_content::read_car(&car[..], u64::MAX).unwrap();
        let v = client_content::walk_file(&p.media.cid, &c.blocks, Default::default()).unwrap();
        assert_eq!(v.as_bytes(), &data[..]);
    }
    assert_eq!(a.kept.lock().unwrap().len(), 5);
}

#[test]
fn a_pinner_that_names_another_cid_fails_the_publish() {
    let honest = MockPinner::default();
    let liar = MockPinner {
        lie: true,
        ..Default::default()
    };
    let err = publish_ipfs(b"hello", &[&honest, &liar], None, false).unwrap_err();
    assert!(matches!(err, ContentError::HashMismatch { .. }), "{err}");
    assert!(
        publish_ipfs(b"hello", &[], None, false).is_err(),
        "no pinner"
    );
}

#[test]
fn adapters_refuse_private_content_unless_allowed_and_kubo_is_loopback_only() {
    let (media, car, _) = prepare(b"ciphertext");
    let item = PinItem {
        root: media.cid,
        file: b"ciphertext",
        car: &car,
        params: DagParams::R17,
        name: None,
        private: true,
    };
    // Port 9 (discard): nothing is sent, the refusal comes first.
    let kubo = KuboRpc::new("http://127.0.0.1:9", KuboMode::Add).unwrap();
    assert!(matches!(kubo.pin(&item), Err(ContentError::Unsupported(_))));
    let svc = PinningServiceApi::new("http://127.0.0.1:9", None).unwrap();
    assert!(matches!(svc.pin(&item), Err(ContentError::Unsupported(_))));
    assert!(KuboRpc::new("https://kubo.example", KuboMode::Add).is_err());
    assert!(KuboRpc::new("http://10.0.0.2:5001", KuboMode::Add).is_err());
}

/// A minimal Pinning Service API (v1) server: POST /pins, GET /pins/{id},
/// GET /pins?cid=, DELETE /pins/{id}. Pins go queued, then pinned.
type Pins = Arc<Mutex<BTreeMap<String, (String, u32)>>>;

struct MockService {
    base: String,
    seen_auth: Arc<Mutex<Vec<String>>>,
    /// The service's pin requests: id to (CID, status polls).
    pins: Pins,
}

fn serve_mock(lie: bool) -> MockService {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen_auth = Arc::new(Mutex::new(Vec::new()));
    let auth = seen_auth.clone();
    let pins: Pins = Arc::default();
    let state = pins.clone();
    std::thread::spawn(move || {
        let pins = state;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                let lower = h.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if lower.starts_with("authorization:") {
                    auth.lock()
                        .unwrap()
                        .push(h["authorization:".len()..].trim().to_string());
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let mut pins = pins.lock().unwrap();
            let status_of = |id: &str, cid: &str, polls: u32| {
                json!({
                    "requestid": id,
                    "status": if polls == 0 { "queued" } else { "pinned" },
                    "created": "2026-11-08T00:00:00Z",
                    "pin": { "cid": cid },
                    "delegates": [],
                })
            };
            let (code, answer): (u16, Value) = match (method, path) {
                ("POST", "/pins") => {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let mut cid = req["cid"].as_str().unwrap().to_string();
                    if lie {
                        cid = Cid::raw_of(b"other").to_string();
                    }
                    let id = format!("req-{}", pins.len() + 1);
                    pins.insert(id.clone(), (cid.clone(), 0));
                    (202, status_of(&id, &cid, 0))
                }
                ("GET", p) if p.starts_with("/pins?cid=") => {
                    let cid = p["/pins?cid=".len()..].split('&').next().unwrap_or("");
                    let results: Vec<Value> = pins
                        .iter()
                        .filter(|(_, (c, _))| c == cid)
                        .map(|(id, (c, n))| status_of(id, c, *n))
                        .collect();
                    (200, json!({ "count": results.len(), "results": results }))
                }
                ("GET", p) if p.starts_with("/pins/") => {
                    let id = &p["/pins/".len()..];
                    match pins.get_mut(id) {
                        Some((cid, n)) => {
                            *n += 1;
                            (200, status_of(id, cid, *n))
                        }
                        None => (404, json!({ "error": { "reason": "NOT_FOUND" } })),
                    }
                }
                ("DELETE", p) if p.starts_with("/pins/") => {
                    pins.remove(&p["/pins/".len()..]);
                    (202, Value::Null)
                }
                _ => (400, json!({ "error": { "reason": "BAD_REQUEST" } })),
            };
            let text = if answer.is_null() {
                String::new()
            } else {
                answer.to_string()
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
        }
    });
    MockService {
        base,
        seen_auth,
        pins,
    }
}

#[test]
fn the_pinning_service_adapter_follows_the_spec() {
    let mock = serve_mock(false);
    let mut svc =
        PinningServiceApi::new(&mock.base, Some("test-token-not-a-secret".into())).unwrap();
    svc.origins = vec!["/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWExample".into()];
    let p = publish_ipfs(&pattern(2_000_000), &[&svc], Some("tdh.csv"), false).unwrap();
    let r = &p.receipts[0];
    assert_eq!(r.status, PinStatus::Queued);
    let done = svc
        .wait(r.clone(), 5, std::time::Duration::from_millis(10))
        .unwrap();
    assert_eq!(done.status, PinStatus::Pinned);
    assert_eq!(done.cid, p.media.cid);
    svc.unpin(&p.media.cid).unwrap();
    let auth = mock.seen_auth.lock().unwrap().clone();
    assert!(auth.len() >= 4, "every request carried the token: {auth:?}");
    assert!(auth.iter().all(|a| a == "Bearer test-token-not-a-secret"));
    assert!(
        !format!("{svc:?}").contains("test-token"),
        "the token never prints"
    );

    assert!(mock.pins.lock().unwrap().is_empty(), "unpinned");

    // A service that reports another CID is refused, and the request it
    // made is deleted: no pin is left for content we will not record.
    let lying = serve_mock(true);
    let liar = PinningServiceApi::new(&lying.base, None).unwrap();
    assert!(matches!(
        publish_ipfs(b"x", &[&liar], None, false),
        Err(ContentError::HashMismatch { .. })
    ));
    assert!(
        lying.pins.lock().unwrap().is_empty(),
        "the lying pin was deleted"
    );
}

/// A mock that keeps private content (as an offline node would).
#[derive(Debug, Default)]
struct PrivatePinner(MockPinner);

impl Pinner for PrivatePinner {
    fn id(&self) -> String {
        "private-mock".into()
    }
    fn pin(&self, item: &PinItem<'_>) -> Result<PinReceipt, ContentError> {
        self.0.pin(item)
    }
    fn unpin(&self, cid: &Cid) -> Result<(), ContentError> {
        self.0.unpin(cid)
    }
}

#[test]
fn encrypted_media_publishes_only_its_ciphertext() {
    use client_content::publish::{publish_ciphertext, seal};
    let pt = pattern(2 * 1024 * 1024 + 99);
    let sealed = seal(&pt).unwrap();
    // Three AES chunks; every full one is exactly one 1 MiB raw block.
    assert_eq!(sealed.sealed.chunks.len(), 3);
    assert_eq!(sealed.ct.size, sealed.ciphertext.len() as u64);
    let built = client_content::build_with_blocks(&sealed.ciphertext, DagParams::R17);
    assert_eq!(built.root, sealed.ct.cid);
    for (chunk, (cid, block)) in sealed.sealed.chunks.iter().zip(&built.blocks) {
        assert_eq!(block, chunk, "AES chunk i is raw block i");
        assert_eq!(*cid, Cid::raw_of(chunk));
    }
    let keeper = PrivatePinner::default();
    let p = publish_ciphertext(&sealed, &[&keeper]).unwrap();
    assert_eq!(p.media.cid, sealed.ct.cid);
    // The plaintext was never handed to the pinner.
    assert!(
        !keeper
            .0
            .kept
            .lock()
            .unwrap()
            .contains_key(&client_content::build(&pt, DagParams::R17).root.to_string())
    );
    // The attachment carries ct and pt_sha256, and opens from the ciphertext.
    let att = sealed.attachment(
        &pt,
        "0x00000000000000000000000000000000",
        "image/png",
        "a.png",
    );
    assert_eq!(att.ct.as_ref(), Some(&sealed.ct));
    assert_eq!(
        att.open(sealed.ciphertext.clone()).unwrap().as_bytes(),
        &pt[..]
    );
}
