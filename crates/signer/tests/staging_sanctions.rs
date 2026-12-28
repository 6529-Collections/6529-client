//! A staging signer and a synthetic sanctions release: verified
//! against the test root before anything is signed, refused under
//! another key, refused once it is older than the maximum age, and reloaded
//! after a restart without becoming fresh again.

use client_codec::ipc::{Refusal, Request, Response};
use client_codec::sanctions::TrustRoot;
use client_codec::time::{Utc, parse_iso_utc_ms};
use client_signer::STAGING_SANCTIONS_ROOT;
use client_signer::decode::{Environment, MAX_SANCTIONS_AGE_MS, Policy};
use client_signer::keys::{DEVICE_ENTRY, WALLET_ENTRY};
use client_signer::keystore::{KeyStore, MemoryKeyStore};
use client_signer::server::Signer;
use client_signer::state::StateFile;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../codec/tests/vectors/test-release-1"
);

const STAGING_KEYID: &str = "0x0918649003d01b30a339702c8ca6df6288f191a4";
const STAGING_PUBLIC_KEY: &str = "0x04719adb9fd447539a52de1462af91564d8f70a1a9b1444c6a34b4b8057456f3eca46c2f404b54a18708d1714039dde6dd19afb092cde846c08d1d4503c389720c";

#[test]
fn the_pinned_key_is_the_published_public_key() {
    let pk = client_codec::hex::decode(STAGING_PUBLIC_KEY).unwrap();
    let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(&pk).unwrap();
    assert_eq!(
        client_codec::eth::lower(&client_codec::eth::address_of(&key)),
        STAGING_KEYID
    );
    let root = TrustRoot::parse(STAGING_SANCTIONS_ROOT).unwrap();
    assert_eq!(root.threshold, 1);
    assert_eq!(
        root.keys,
        vec![client_codec::eth::parse_address(STAGING_KEYID).unwrap()]
    );
}

const TEST_ROOT: &str = include_str!("../../codec/tests/vectors/test-release-1/keys.json");

fn release() -> (String, String) {
    (
        std::fs::read_to_string(format!("{FIXTURES}/release.json")).unwrap(),
        std::fs::read_to_string(format!("{FIXTURES}/sanctions-list.v1.json")).unwrap(),
    )
}

fn published_ms() -> i64 {
    parse_iso_utc_ms("2026-11-06T06:15:00Z").unwrap()
}

fn signer(root: &str, now: i64) -> Signer {
    signer_with(root, now, StateFile::in_memory())
}

fn signer_with(root: &str, now: i64, state: StateFile) -> Signer {
    let store = MemoryKeyStore::default();
    // Test-only secrets; never real keys.
    store.put(WALLET_ENTRY, &[0x11; 32]).unwrap();
    store.put(DEVICE_ENTRY, &[0x22; 32]).unwrap();
    Signer::new(
        Box::new(store),
        state,
        Policy::new(Environment::StagingOnly),
        Some(TrustRoot::parse(root).unwrap()),
        Box::new(move || now),
    )
    .unwrap()
}

fn login(s: &mut Signer, now: i64) -> Response {
    let Response::Identity {
        wallet: Some(wallet),
        ..
    } = s.handle(Request::Identity)
    else {
        panic!()
    };
    let message = format!(
        "6529 Authentication\nVersion: 2\nAudience: api.staging.6529.io\nDomain: localhost:4529\nClient Origin: http://localhost:4529\nSession Type: desktop\nWallet: {wallet}\nChain ID: 1\nIssued At: {}\nExpiration Time: {}\nNonce: 3b0f1c2d4e5f60718293a4b5c6d7e8f9\nAction: login\nPurpose: Sign in to 6529",
        Utc::from_unix_ms(now).iso(),
        Utc::from_unix_ms(now + 300_000).iso()
    );
    s.handle(Request::SignMessage { message })
}

fn refusal(r: Response) -> Refusal {
    match r {
        Response::Refused { reason, .. } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn nothing_is_signed_before_release_1_verifies_then_signing_works() {
    let now = published_ms() + 3_600_000;
    let mut s = signer(TEST_ROOT, now);
    assert_eq!(refusal(login(&mut s, now)), Refusal::NoSanctionsList);
    let (release, payload) = release();
    assert_eq!(
        s.handle(Request::LoadSanctions { release, payload }),
        Response::SanctionsLoaded {
            sequence: 1,
            expired: false
        }
    );
    assert!(matches!(login(&mut s, now), Response::Signed { .. }));
}

#[test]
fn another_key_is_rejected_and_nothing_is_signed() {
    let now = published_ms() + 3_600_000;
    let mut s = signer(STAGING_SANCTIONS_ROOT, now);
    let (release, payload) = release();
    assert_eq!(
        refusal(s.handle(Request::LoadSanctions { release, payload })),
        Refusal::Invalid
    );
    assert_eq!(refusal(login(&mut s, now)), Refusal::NoSanctionsList);
}

#[test]
fn an_old_release_stops_signing() {
    let now = published_ms() + MAX_SANCTIONS_AGE_MS + 60_000;
    let mut s = signer(TEST_ROOT, now);
    let (release, payload) = release();
    // It still verifies (and reports expired), but it is too old to sign under.
    assert_eq!(
        s.handle(Request::LoadSanctions { release, payload }),
        Response::SanctionsLoaded {
            sequence: 1,
            expired: true
        }
    );
    assert_eq!(refusal(login(&mut s, now)), Refusal::StaleSanctionsList);
}

#[test]
fn a_tampered_payload_is_rejected() {
    let now = published_ms() + 3_600_000;
    let mut s = signer(TEST_ROOT, now);
    let (release, payload) = release();
    let tampered = payload.replacen("0x", "0X", 1);
    assert_eq!(
        refusal(s.handle(Request::LoadSanctions {
            release,
            payload: tampered
        })),
        Refusal::Invalid
    );
    assert_eq!(refusal(login(&mut s, now)), Refusal::NoSanctionsList);
}

#[test]
fn release_1_reloads_after_a_restart_and_still_ages() {
    let dir = std::env::temp_dir().join(format!(
        "client-signer-staging-reload-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let (release, payload) = release();
    let load = |s: &mut Signer| {
        s.handle(Request::LoadSanctions {
            release: release.clone(),
            payload: payload.clone(),
        })
    };
    let first = published_ms() + 3_600_000;
    let mut s = signer_with(TEST_ROOT, first, StateFile::open(&dir).unwrap());
    assert_eq!(
        load(&mut s),
        Response::SanctionsLoaded {
            sequence: 1,
            expired: false
        }
    );
    drop(s);

    // A second run on the same data directory, a day later: the client offers
    // release 1 again, and it loads; signing works.
    let later = first + 86_400_000;
    let mut s = signer_with(TEST_ROOT, later, StateFile::open(&dir).unwrap());
    assert_eq!(
        load(&mut s),
        Response::SanctionsLoaded {
            sequence: 1,
            expired: false
        }
    );
    assert!(matches!(login(&mut s, later), Response::Signed { .. }));
    drop(s);

    // Past the maximum age, reloading the same release does not make it
    // fresh again: nothing is signed until a newer release arrives.
    let old = published_ms() + MAX_SANCTIONS_AGE_MS + 60_000;
    let mut s = signer_with(TEST_ROOT, old, StateFile::open(&dir).unwrap());
    assert_eq!(refusal(login(&mut s, old)), Refusal::StaleSanctionsList);
    assert_eq!(
        load(&mut s),
        Response::SanctionsLoaded {
            sequence: 1,
            expired: true
        }
    );
    assert_eq!(refusal(login(&mut s, old)), Refusal::StaleSanctionsList);
    let _ = std::fs::remove_dir_all(&dir);
}
