//! Synthetic signed release with one test address.

use client_codec::eth;
use client_codec::sanctions::{ReleaseError, TrustRoot, verify_release};
use client_codec::time::parse_iso_utc_ms;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/test-release-1");

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

fn test_root() -> TrustRoot {
    TrustRoot::parse(&String::from_utf8(read("keys.json")).unwrap()).unwrap()
}

#[test]
fn release_1_verifies_against_the_test_root() {
    let release = String::from_utf8(read("release.json")).unwrap();
    let payload = read("sanctions-list.v1.json");
    let now = parse_iso_utc_ms("2026-11-07T01:00:00Z").unwrap();
    let v = verify_release(&release, &payload, &test_root(), None, now).unwrap();
    assert_eq!(v.sequence, 1);
    assert_eq!(
        v.cid,
        "bafkreigfqljkxpeihxumqnm73pzeyhaejvzbci42hnupyw4h7cjfipuuqa"
    );
    assert_eq!(
        client_codec::hex::encode(&v.payload_sha256),
        "c582d2abbc883de8c8359fdbf24c1c044d7211239a3b68fc5b87f892543e9480"
    );
    assert_eq!(v.list.addresses.len(), 1);
    assert_eq!(v.list.totals.listings, 1);
    assert_eq!(v.list.sources.len(), 0);
    assert!(!v.expired);
    // Expired after 2026-11-20T06:15:00Z: still verified, reported expired.
    let later = parse_iso_utc_ms("2026-12-01T00:00:00Z").unwrap();
    assert!(
        verify_release(&release, &payload, &test_root(), None, later)
            .unwrap()
            .expired
    );
    // Check membership with one listed and one unlisted address.
    let listed = &v.list.addresses[0].address;
    assert!(v.list.is_sanctioned(listed, "2026-11-07").unwrap());
    assert!(
        !v.list
            .is_sanctioned("0x000000000000000000000000000000000000dEaD", "2026-11-07")
            .unwrap()
    );
}

#[test]
fn release_1_is_rejected_under_another_key_or_with_other_bytes() {
    let release = String::from_utf8(read("release.json")).unwrap();
    let payload = read("sanctions-list.v1.json");
    // Another key: an unrelated address.
    let wrong = TrustRoot {
        threshold: 1,
        keys: vec![eth::parse_address("0x2222222222222222222222222222222222222222").unwrap()],
    };
    assert_eq!(
        verify_release(&release, &payload, &wrong, None, 0),
        Err(ReleaseError::Threshold {
            valid: 0,
            needed: 1
        })
    );
    // One changed byte in the payload.
    let mut tampered = payload.clone();
    let i = tampered.iter().position(|b| *b == b'0').unwrap();
    tampered[i] = b'1';
    assert!(matches!(
        verify_release(&release, &tampered, &test_root(), None, 0),
        Err(ReleaseError::PayloadMismatch(_))
    ));
    // A changed sequence in the signed part breaks the signature.
    let bumped = release.replace("\"sequence\": 1", "\"sequence\": 2");
    assert_ne!(bumped, release);
    assert_eq!(
        verify_release(&bumped, &payload, &test_root(), None, 0),
        Err(ReleaseError::Threshold {
            valid: 0,
            needed: 1
        })
    );
    // Already holding release 1: no rollback to it.
    assert!(matches!(
        verify_release(&release, &payload, &test_root(), Some(1), 0),
        Err(ReleaseError::Rollback { .. })
    ));
}
