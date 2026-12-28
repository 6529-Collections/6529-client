//! Conformance with backend `specs/sanctions-list-v1` vectors (copied
//! verbatim; see tests/vectors/PROVENANCE.md).

use client_codec::cjson::{self, Mode};
use client_codec::sanctions::{
    Corrections, List, ReleaseError, TrustRoot, cid_v1_raw, extract_evm_addresses,
    normalize_evm_address, sha256, signing_bytes, verify_release,
};
use client_codec::{eth, hex};
use serde_json::Value;

fn vector(name: &str) -> String {
    let path = format!(
        "{}/tests/vectors/sanctions-list-v1/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).expect("vector file")
}

fn json(name: &str) -> Value {
    serde_json::from_str(&vector(name)).expect("vector json")
}

#[test]
fn address_normalization() {
    let v = json("address-normalization");
    for case in v["normalize"].as_array().unwrap() {
        let got = normalize_evm_address(case["input"].as_str().unwrap());
        assert_eq!(got.as_deref(), case["output"].as_str(), "{case}");
    }
    for case in v["extract"].as_array().unwrap() {
        let want: Vec<String> = case["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            extract_evm_addresses(case["text"].as_str().unwrap()),
            want,
            "{case}"
        );
    }
}

#[test]
fn canonical_json() {
    // serde_json cannot hold a lone surrogate, so that one input is checked
    // on its raw text below.
    let text = vector("canonical-json").replace("\"\\ud800\"", "\"LONE_SURROGATE\"");
    let v: Value = serde_json::from_str(&text).unwrap();
    for case in v["cases"].as_array().unwrap() {
        let got = cjson::canonical_serde(&case["input"], Mode::Strict).unwrap();
        assert_eq!(got, case["output"].as_str().unwrap());
    }
    let errors = v["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 3);
    for case in errors {
        let input = &case["input"];
        if input == &serde_json::json!(["LONE_SURROGATE"]) {
            assert_eq!(
                cjson::parse("[\"\\ud800\"]"),
                Err(cjson::Error::LoneSurrogate)
            );
        } else {
            assert!(
                cjson::canonical_serde(input, Mode::Strict).is_err(),
                "{case}"
            );
            // And from text, as a signer would receive it.
            assert!(
                cjson::canonicalize_text(&input.to_string(), Mode::Strict).is_err(),
                "{case}"
            );
        }
    }
}

#[test]
fn cid() {
    for case in json("cid")["cases"].as_array().unwrap() {
        let d = sha256(case["utf8"].as_str().unwrap().as_bytes());
        assert_eq!(hex::encode(&d), case["sha256"].as_str().unwrap());
        assert_eq!(cid_v1_raw(&d), case["cid"].as_str().unwrap());
    }
}

#[test]
fn checks() {
    let v = json("check");
    let list: List = serde_json::from_value(v["list"].clone()).unwrap();
    for c in v["is_sanctioned"].as_array().unwrap() {
        let got = list
            .is_sanctioned(c["address"].as_str().unwrap(), c["as_of"].as_str().unwrap())
            .unwrap();
        assert_eq!(got, c["expected"].as_bool().unwrap(), "{c}");
    }
    let wallets = |x: &Value| -> Vec<String> {
        x.as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap().to_string())
            .collect()
    };
    for c in v["profile_status"].as_array().unwrap() {
        let got = list
            .profile_status(&wallets(&c["wallets"]), c["as_of"].as_str().unwrap())
            .unwrap();
        assert_eq!(serde_json::to_value(got).unwrap(), c["expected"], "{c}");
    }
    for c in v["delegation"].as_array().unwrap() {
        let got = list.delegation_carries_rights(
            &wallets(&c["from"]),
            &wallets(&c["to"]),
            c["as_of"].as_str().unwrap(),
        );
        assert_eq!(got.unwrap(), c["expected"].as_bool().unwrap(), "{c}");
    }
    for c in v["corrections"].as_array().unwrap() {
        let corrections: Corrections = serde_json::from_value(c["corrections"].clone()).unwrap();
        let eff = list.effective(&corrections);
        assert_eq!(
            serde_json::to_value(eff.totals).unwrap(),
            c["expected_totals"]
        );
        for check in c["checks"].as_array().unwrap() {
            let got = eff.is_sanctioned(
                check["address"].as_str().unwrap(),
                check["as_of"].as_str().unwrap(),
            );
            assert_eq!(
                got.unwrap(),
                check["expected"].as_bool().unwrap(),
                "{check}"
            );
        }
    }
    assert!(
        list.is_sanctioned("0x1000000000000000000000000000000000000001", "2026-13-01")
            .is_err()
    );
}

/// The release vector, verified under the pinned test key.
#[test]
fn release_envelope() {
    let v = json("release");
    // The vector's test key is keccak256(seed); its address is the keyid.
    let seed = v["test_key_seed"].as_str().unwrap();
    let key = k256::ecdsa::SigningKey::from_slice(&eth::keccak256(seed.as_bytes())).unwrap();
    assert_eq!(
        eth::lower(&eth::address_of(key.verifying_key())),
        v["keys"]["roles"]["sanctions"]["keys"][0]["keyid"]
    );

    let release = v["envelope"].to_string();
    assert_eq!(
        signing_bytes(&release).unwrap(),
        v["signing_message_utf8"].as_str().unwrap()
    );
    let root = TrustRoot::parse(&v["keys"].to_string()).unwrap();
    let payload = v["payload_utf8"].as_str().unwrap().as_bytes();

    // The vector's payload is not a full list, so verification stops after
    // the three checks with "payload is not a list"; everything before it passed.
    let r = verify_release(&release, payload, &root, None, 0);
    assert_eq!(r, Err(ReleaseError::Malformed("payload is not a list")));

    // A tampered payload.
    let r = verify_release(
        &release,
        b"{\"schema\":\"6529.sanctions-list.v1\",\"test\":false}",
        &root,
        None,
        0,
    );
    assert!(matches!(r, Err(ReleaseError::PayloadMismatch(_))), "{r:?}");
    // Rollback: the same or an older sequence is refused.
    let r = verify_release(&release, payload, &root, Some(2), 0);
    assert_eq!(
        r,
        Err(ReleaseError::Rollback {
            sequence: 2,
            held: 2
        })
    );
    // Signed by a key that is not pinned.
    let mut other = v["envelope"].clone();
    other["signatures"][0]["keyid"] = v["other_signer"]["address"].clone();
    other["signatures"][0]["sig"] = v["other_signer"]["sig"].clone();
    let r = verify_release(&other.to_string(), payload, &root, None, 0);
    assert_eq!(
        r,
        Err(ReleaseError::Threshold {
            valid: 0,
            needed: 1
        })
    );
    // A changed signed field breaks the signature.
    let mut changed = v["envelope"].clone();
    changed["signed"]["sequence"] = 3.into();
    let r = verify_release(&changed.to_string(), payload, &root, None, 0);
    assert_eq!(
        r,
        Err(ReleaseError::Threshold {
            valid: 0,
            needed: 1
        })
    );
}
