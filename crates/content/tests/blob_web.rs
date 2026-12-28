//! `6529-e2ee-blob-v1` against the web's own code, both ways.
//!
//! - Static vectors (`vectors/e2ee-blob-v1/web.json`), made by the web's
//!   `encryptMedia` and `parsePayload` (`tools/blob-interop/peer.mjs vectors`).
//!   They always run.
//! - Live: the web's `lib/e2ee/media.ts` and `payload.ts` (vendor/e2ee-web,
//!   byte for byte) run in Node and exchange real ciphertext and attachment
//!   JSON with this crate in both directions.
//!
//! The live tests need `node` 22.15 or later on PATH. Without it they print
//! a notice and pass, unless `MLS_INTEROP_REQUIRED=1` (CI sets it for every
//! web interop test), when they fail.

use client_content::blob::{self, BlobKey, PLAINTEXT_CHUNK_BYTES};
use client_content::{ContentError, EncryptedMediaRef};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64(b: &[u8]) -> String {
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, x)| a | (u32::from(*x) << (16 - 8 * i)));
        for i in 0..4 {
            s.push(if i <= c.len() {
                B64[((n >> (18 - 6 * i)) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}

fn unb64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for q in s.as_bytes().chunks(4) {
        let pad = q.iter().filter(|c| **c == b'=').count();
        let mut acc = 0u32;
        for &c in &q[..4 - pad] {
            acc = (acc << 6) | B64.iter().position(|a| *a == c).unwrap() as u32;
        }
        acc <<= 6 * pad as u32;
        out.extend_from_slice(&acc.to_be_bytes()[1..4 - pad]);
    }
    out
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/e2ee-blob-v1/web.json")).unwrap()
}

#[test]
fn rust_encrypts_byte_for_byte_as_the_web_and_opens_its_ciphertext() {
    let v = vectors();
    assert_eq!(
        v["plaintext_chunk_bytes"].as_u64(),
        Some(PLAINTEXT_CHUNK_BYTES as u64)
    );
    let key = BlobKey::from_bytes(&unb64(v["k"].as_str().unwrap())).unwrap();
    let nonce: [u8; 12] = unb64(v["n"].as_str().unwrap()).try_into().unwrap();
    for case in v["cases"].as_array().unwrap() {
        let pt = pattern(case["size"].as_u64().unwrap() as usize);
        let chunks = blob::encrypt_with(&pt, &key, &nonce).unwrap();
        let web = case["chunks"].as_array().unwrap();
        assert_eq!(chunks.len(), web.len(), "{} bytes", pt.len());
        for (mine, theirs) in chunks.iter().zip(web) {
            assert_eq!(mine.len() as u64, theirs["len"].as_u64().unwrap());
            assert_eq!(sha(mine), theirs["sha256"].as_str().unwrap());
            if let Some(full) = theirs["b64"].as_str() {
                assert_eq!(b64(mine), full);
                // A one-chunk object's web bytes open here as they are.
                if web.len() == 1 {
                    let opened = blob::decrypt(&[unb64(full)], &key, &nonce).unwrap();
                    assert_eq!(opened.as_bytes(), &pt[..]);
                }
            }
        }
        assert_eq!(
            sha(&chunks.concat()),
            case["ciphertext_sha256"].as_str().unwrap()
        );
        // The same bytes as the web's (by hash), so this opens the web's object.
        assert_eq!(
            blob::decrypt(&chunks, &key, &nonce).unwrap().as_bytes(),
            &pt[..]
        );
    }
}

#[test]
fn attachment_parsing_accepts_exactly_what_the_web_accepts() {
    for case in vectors()["attachments"].as_array().unwrap() {
        let label = case["label"].as_str().unwrap();
        let mine = EncryptedMediaRef::from_json(&case["input"]);
        match &case["web"] {
            Value::Null => assert!(mine.is_err(), "{label}: the web refuses it"),
            web => {
                let mine = mine.unwrap_or_else(|e| panic!("{label}: {e}"));
                let mut out = mine.to_json();
                // The web drops R17's fields; everything else is identical.
                for k in ["ct", "pt_sha256", "thumbhash"] {
                    out.as_object_mut().unwrap().remove(k);
                }
                assert_eq!(&out, web, "{label}");
                if label == "r17 fields" {
                    assert!(mine.ct.is_some() && mine.pt_sha256.is_some());
                    assert!(mine.thumbhash.is_some());
                }
            }
        }
    }
}

#[test]
fn r17_fields_check_ciphertext_and_plaintext() {
    let pt = pattern(PLAINTEXT_CHUNK_BYTES + 5);
    let sealed = blob::encrypt(&pt).unwrap();
    let att = EncryptedMediaRef::for_sealed(
        &sealed,
        &pt,
        &format!("0x{}", "cd".repeat(16)),
        "image/png",
        "x.png",
    );
    let ct = att.ct.clone().unwrap();
    assert_eq!(ct.size, sealed.ciphertext().len() as u64);
    // Each 1 MiB ciphertext chunk is one raw block of the ciphertext's CID.
    assert_eq!(ct.cid.codec(), client_content::cid::DAG_PB);
    let back = EncryptedMediaRef::from_json(&att.to_json()).unwrap();
    assert_eq!(back, att);
    assert_eq!(back.open(sealed.ciphertext()).unwrap().as_bytes(), &pt[..]);

    // A different object of the same size is refused by the ciphertext hash,
    // before any key is used.
    let other = blob::encrypt(&pt).unwrap();
    assert!(matches!(
        back.open(other.ciphertext()),
        Err(ContentError::HashMismatch { .. })
    ));
    // Without `ct`, the GCM tags still refuse it.
    let legacy = EncryptedMediaRef {
        ct: None,
        ..back.clone()
    };
    assert_eq!(
        legacy.open(other.ciphertext()).unwrap_err(),
        ContentError::Blob("E2EE_MEDIA_DECRYPT")
    );
    // A plaintext hash that does not match is refused after decryption.
    let wrong = EncryptedMediaRef {
        ct: None,
        pt_sha256: Some([0; 32]),
        ..back.clone()
    };
    assert_eq!(
        wrong.open(sealed.ciphertext()).unwrap_err(),
        ContentError::Blob("E2EE_MEDIA_HASH")
    );
    let short = EncryptedMediaRef {
        ct: None,
        size: 1,
        ..back
    };
    assert_eq!(
        short.open(sealed.ciphertext()).unwrap_err(),
        ContentError::Blob("E2EE_MEDIA_SIZE")
    );
}

struct Web {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Web {
    fn start() -> Option<Web> {
        let required = std::env::var("MLS_INTEROP_REQUIRED").as_deref() == Ok("1");
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let spawned = Command::new("node")
            .args(["--experimental-strip-types", "tools/blob-interop/peer.mjs"])
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) if !required => {
                eprintln!("blob interop skipped: node is not available ({e})");
                return None;
            }
            Err(e) => panic!("node is required for the blob interop tests: {e}"),
        };
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        if !line.contains("\"ready\":true") {
            let _ = child.kill();
            assert!(!required, "the web blob peer did not start: {line}");
            eprintln!(
                "blob interop skipped: the web peer did not start (Node 22.15 or later is needed)"
            );
            return None;
        }
        Some(Web {
            child,
            stdin,
            stdout,
            next: 0,
        })
    }

    fn call(&mut self, mut req: Value) -> Value {
        self.next += 1;
        req["id"] = json!(self.next);
        writeln!(self.stdin, "{req}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["ok"], json!(true), "{resp}");
        resp["result"].clone()
    }
}

impl Drop for Web {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn live_web_and_rust_open_each_others_media() {
    let Some(mut web) = Web::start() else {
        return;
    };
    let sizes = [
        0,
        1,
        PLAINTEXT_CHUNK_BYTES - 1,
        PLAINTEXT_CHUNK_BYTES,
        PLAINTEXT_CHUNK_BYTES + 1,
        2 * PLAINTEXT_CHUNK_BYTES + 1234,
    ];
    for n in sizes {
        let pt = pattern(n);

        // Web encrypts with its own random key; Rust opens it.
        let r = web.call(json!({"op": "encrypt", "pt": b64(&pt)}));
        let chunks: Vec<Vec<u8>> = r["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| unb64(c.as_str().unwrap()))
            .collect();
        let key = BlobKey::from_bytes(&unb64(r["k"].as_str().unwrap())).unwrap();
        let nonce = unb64(r["n"].as_str().unwrap());
        assert_eq!(
            blob::decrypt(&chunks, &key, &nonce).unwrap().as_bytes(),
            &pt[..],
            "web to rust, {n}"
        );

        // Rust encrypts with its own random key; the web opens it.
        let sealed = blob::encrypt(&pt).unwrap();
        let chunks_b64: Vec<String> = sealed.chunks.iter().map(|c| b64(c)).collect();
        let r = web.call(json!({
            "op": "decrypt",
            "chunks": chunks_b64,
            "k": b64(sealed.key.as_bytes()),
            "n": b64(&sealed.nonce),
        }));
        assert_eq!(unb64(r["pt"].as_str().unwrap()), pt, "rust to web, {n}");

        // The web refuses a Rust chunk with one flipped bit.
        let mut bad = sealed.chunks.clone();
        bad[0][0] ^= 1;
        let r = web.call(json!({
            "op": "decrypt",
            "chunks": bad.iter().map(|c| b64(c)).collect::<Vec<_>>(),
            "k": b64(sealed.key.as_bytes()),
            "n": b64(&sealed.nonce),
        }));
        assert_eq!(r["error"], json!("E2EE_MEDIA_DECRYPT"));
    }

    // A Rust attachment, with R17's fields, inside a web message payload:
    // the web parser accepts it and reads the same core fields.
    let pt = pattern(3000);
    let sealed = blob::encrypt(&pt).unwrap();
    let mut att = EncryptedMediaRef::for_sealed(
        &sealed,
        &pt,
        &format!("0x{}", "ef".repeat(16)),
        "image/webp",
        "photo.webp",
    );
    att.w = Some(64);
    att.h = Some(48);
    att.thumbhash = Some("1QcSHQRnh493V4dIh4eXh1h4kJUI".into());
    let payload = json!({
        "v": 1, "id": "0".repeat(32), "ts": 1, "t": "msg", "text": "hi",
        "att": [att.to_json()],
    });
    let parsed = web.call(json!({"op": "parsePayload", "json": payload.to_string()}));
    let web_att = &parsed["att"][0];
    for k in ["blob", "k", "n", "chunks", "mime", "size", "name", "w", "h"] {
        assert_eq!(web_att[k], att.to_json()[k], "{k}");
    }
    // And the web's view of it opens here, with the web-read key and nonce.
    let back = EncryptedMediaRef::from_json(web_att).unwrap();
    assert_eq!(back.open(sealed.ciphertext()).unwrap().as_bytes(), &pt[..]);
}
