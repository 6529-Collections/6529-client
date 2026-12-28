//! Arweave format-2 verification against arweave-js (the library 6529's
//! backend signs with) and synthetic large uploads.

use client_content::arweave::{
    ArweaveTxId, TxHeader, data_root, rsa_pss_verify, verify_data, verify_header,
};
use client_content::{ContentError, ContentId, VerifiedBy};
use serde_json::Value;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

fn js() -> Value {
    serde_json::from_str(include_str!("vectors/arweave/arweave-js.json")).unwrap()
}

fn large_headers() -> Vec<Value> {
    [
        include_str!("vectors/arweave/large-1.json"),
        include_str!("vectors/arweave/large-2.json"),
        include_str!("vectors/arweave/large-3.json"),
    ]
    .iter()
    .map(|s| serde_json::from_str(s).unwrap())
    .collect()
}

fn id_of(h: &Value) -> ArweaveTxId {
    ArweaveTxId::parse(h["id"].as_str().unwrap()).unwrap()
}

#[test]
fn data_root_equals_arweave_js() {
    for case in js()["data_roots"].as_array().unwrap() {
        let n = case["size"].as_u64().unwrap() as usize;
        let want = case["data_root"].as_str().unwrap();
        let got = data_root(&pattern(n));
        assert_eq!(
            ArweaveTxId::parse(want).unwrap().as_bytes(),
            &got,
            "{n} bytes"
        );
    }
}

#[test]
fn arweave_js_transactions_verify_with_any_salt_length() {
    for tx in js()["transactions"].as_array().unwrap() {
        let label = tx["label"].as_str().unwrap();
        let h = &tx["header"];
        let parsed = TxHeader::from_json(h).unwrap();
        let v = verify_header(&id_of(h), parsed, None).unwrap_or_else(|e| panic!("{label}: {e}"));
        let size = tx["data_size"].as_u64().unwrap() as usize;
        let data = verify_data(&v, pattern(size)).unwrap();
        assert_eq!(data.verified_by(), VerifiedBy::ArweaveL1);
        assert_eq!(data.content_id(), &ContentId::Arweave(id_of(h)));
        if size > 0 {
            let mut bad = pattern(size);
            bad[size / 2] ^= 1;
            assert!(
                matches!(verify_data(&v, bad), Err(ContentError::HashMismatch { .. })),
                "{label}"
            );
            assert!(matches!(
                verify_data(&v, pattern(size - 1)),
                Err(ContentError::SizeMismatch { .. })
            ));
        }
    }
}

/// Changes one field of a header and expects verification to fail.
fn tampered(h: &Value, field: &str, value: Value) -> Result<(), ContentError> {
    let mut t = h.clone();
    t[field] = value;
    let parsed = TxHeader::from_json(&t)?;
    verify_header(&id_of(h), parsed, None).map(|_| ())
}

#[test]
fn every_signed_field_is_covered() {
    let v = js();
    let h = &v["transactions"][0]["header"];
    let other = &v["transactions"][1]["header"];
    let large = &large_headers()[0];
    // A forged data_root (the attack the signature check exists for), and
    // each other signed field.
    for (field, value) in [
        ("data_root", other["last_tx"].clone()),
        ("data_root", large["data_root"].clone()),
        ("data_size", Value::from("70001")),
        ("reward", Value::from("123456788")),
        ("quantity", Value::from("1")),
        ("last_tx", other["data_root"].clone()),
        ("target", other["data_root"].clone()),
        ("tags", serde_json::json!([])),
    ] {
        assert!(
            matches!(
                tampered(h, field, value),
                Err(ContentError::BadSignature(_))
            ),
            "{field}"
        );
    }
    // Another key's signature: the id no longer matches.
    assert!(matches!(
        tampered(h, "signature", other["signature"].clone()),
        Err(ContentError::HashMismatch { .. })
    ));
    // The owner swapped for another disposable key.
    assert!(matches!(
        tampered(h, "owner", large["owner"].clone()),
        Err(ContentError::BadSignature(_))
    ));
    // Format 1 is not handled.
    assert!(matches!(
        tampered(h, "format", Value::from(1)),
        Err(ContentError::Unsupported(_))
    ));
}

#[test]
fn large_uploads_verify() {
    for h in large_headers() {
        let parsed = TxHeader::from_json(&h).unwrap();
        assert!(parsed.data_size() > 40_000_000, "a 46 MB test payload");
        let owner = parsed.owner_address();
        let v = verify_header(&id_of(&h), parsed.clone(), Some(&owner)).unwrap();
        assert_eq!(v.header().tags.len(), 1);
        // The signature binds data_root: a forged one fails.
        let mut forged = h.clone();
        forged["data_root"] = js()["data_roots"][0]["data_root"].clone();
        assert!(matches!(
            verify_header(&id_of(&h), TxHeader::from_json(&forged).unwrap(), None),
            Err(ContentError::BadSignature(_))
        ));
        // An unexpected signer is refused.
        assert!(matches!(
            verify_header(&id_of(&h), parsed, Some("not-the-uploader")),
            Err(ContentError::BadSignature(_))
        ));
    }
    // The header must be the one asked for.
    let all = large_headers();
    assert!(matches!(
        verify_header(&id_of(&all[0]), TxHeader::from_json(&all[1]).unwrap(), None),
        Err(ContentError::HashMismatch { .. })
    ));
}

#[test]
fn pss_refuses_malformed_signatures() {
    let h = TxHeader::from_json(&large_headers()[0]).unwrap();
    let msg = h.signature_data();
    assert!(rsa_pss_verify(&h.owner, &msg, &h.signature));
    let mut s = h.signature.clone();
    s[100] ^= 1;
    assert!(!rsa_pss_verify(&h.owner, &msg, &s));
    assert!(!rsa_pss_verify(&h.owner, &msg[..47], &h.signature));
    assert!(!rsa_pss_verify(&h.owner, &msg, &h.signature[1..]));
    assert!(!rsa_pss_verify(&h.owner[1..], &msg, &h.signature));
    // A signature value at or above the modulus.
    assert!(!rsa_pss_verify(&h.owner, &msg, &h.owner));
    assert!(!rsa_pss_verify(&h.owner, &msg, &[0xff; 512]));
}
