//! The native device against vectors generated from the web's WebAssembly
//! builds (`tools/mls-interop/gen-vectors.mjs`), no Node needed: a web
//! device's exported state (format 6529MLS1) loads natively, joins through
//! the web-made Welcome, follows a web self-update commit, and decrypts
//! every web message.
//! - `web-to-native.json`: the web's shipped build, on 0x004F.
//! - `web-to-native-004e.json`: the multi-suite build, on 0x004E (X-Wing
//!   with AES-256-GCM and SHA-384).

use client_mls::{Device, codec};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn web_output_reads_natively() {
    for (file, suite) in [
        ("web-to-native.json", client_mls::CIPHERSUITE),
        ("web-to-native-004e.json", client_mls::CIPHERSUITE_AES256),
    ] {
        reads_natively(file, suite);
    }
}

fn reads_natively(file: &str, suite: u16) {
    let v = vectors(file);
    // Made by a module with the same facts; the shipped build predates the
    // suite list.
    let native = client_mls::module_info();
    for (k, want) in v["web_module"]["info"].as_object().unwrap() {
        assert_eq!(&native[k], want, "{file}: module fact {k}");
    }
    assert_eq!(
        v["ciphersuite"].as_u64().unwrap_or(0x004f),
        u64::from(suite)
    );
    let g = v["g"].as_str().unwrap();
    let state = codec::unb64(v["bob_state_b64"].as_str().unwrap(), "state").unwrap();
    let mut bob = Device::load(&state).expect("the web's exported state loads natively");
    let welcome = codec::unb64(v["welcome_b64"].as_str().unwrap(), "welcome").unwrap();
    bob.join_welcome(g, &welcome, None).unwrap();
    bob.accept_welcome(g).unwrap();
    let mut texts = Vec::new();
    for item in v["items_after_join"].as_array().unwrap() {
        if item["type"] == "entry" {
            let r: Value =
                serde_json::from_str(&bob.process_entry(g, &item.to_string()).unwrap()).unwrap();
            assert_eq!(r["kind"], "commit");
            assert_eq!(r["declared_ok"], true);
            bob.accept_staged(g).unwrap();
        } else {
            let m: Value =
                serde_json::from_str(&bob.decrypt_message(g, &item.to_string()).unwrap()).unwrap();
            let body = codec::unb64(m["body"].as_str().unwrap(), "body").unwrap();
            let msg: Value = serde_json::from_slice(&body).unwrap();
            texts.push(msg["text"].as_str().unwrap().to_string());
        }
    }
    let expected: Vec<String> = v["expected_texts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap().to_string())
        .collect();
    assert_eq!(texts, expected);
    let summary: Value = serde_json::from_str(&bob.group_summary(g).unwrap()).unwrap();
    assert_eq!(summary["epoch"], v["final_epoch"]);
    assert_eq!(summary["ciphersuite"], u64::from(suite));
}
