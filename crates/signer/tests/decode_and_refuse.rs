//! The signer's decoding and refusals, through its request handler.

use client_codec::ipc::{Refusal, Request, Response};
use client_codec::sanctions::{TrustRoot, cid_v1_raw, sha256};
use client_codec::time::Utc;
use client_codec::{cjson, eth, event, grant, hex};
use client_signer::decode::{Environment, Policy};
use client_signer::keys::{DEVICE_ENTRY, WALLET_ENTRY};
use client_signer::keystore::{KeyStore, MemoryKeyStore};
use client_signer::server::Signer;
use client_signer::state::StateFile;

/// 2026-11-06T23:20:00Z.
const NOW: i64 = 1_762_471_200_000 + 365 * 86_400_000;
// Test-only secrets; never real keys.
const WALLET_SECRET: [u8; 32] = [0x11; 32];
const DEVICE_SECRET: [u8; 32] = [0x22; 32];
const WAVE: &str = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";
const PARENT: &str = "b0c5d6e7-1111-4222-8333-944455556666";

fn signer(environment: Environment, root: Option<TrustRoot>) -> Signer {
    let store = MemoryKeyStore::default();
    store.put(WALLET_ENTRY, &WALLET_SECRET).unwrap();
    store.put(DEVICE_ENTRY, &DEVICE_SECRET).unwrap();
    let mut policy = Policy::new(environment);
    // Tests about decoding, not sanctions, run a staging signer without a
    // list (tests/staging_sanctions.rs checks the staging root separately).
    if root.is_none() && environment == Environment::StagingOnly {
        policy.require_sanctions = false;
    }
    Signer::new(
        Box::new(store),
        StateFile::in_memory(),
        policy,
        root,
        Box::new(|| NOW),
    )
    .unwrap()
}

/// A production signer over a state directory, as the binary runs one: what
/// it keeps there survives a restart.
fn signer_in(dir: &std::path::Path) -> Signer {
    let store = MemoryKeyStore::default();
    store.put(WALLET_ENTRY, &WALLET_SECRET).unwrap();
    store.put(DEVICE_ENTRY, &DEVICE_SECRET).unwrap();
    Signer::new(
        Box::new(store),
        StateFile::open(dir).unwrap(),
        Policy::new(Environment::Production),
        Some(sanctions_root()),
        Box::new(|| NOW),
    )
    .unwrap()
}

fn identity(s: &mut Signer) -> (String, String) {
    match s.handle(Request::Identity) {
        Response::Identity {
            wallet: Some(w),
            device_key: Some(d),
        } => (w, d),
        other => panic!("{other:?}"),
    }
}

fn refusal(r: Response) -> Refusal {
    match r {
        Response::Refused { reason, .. } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn signed(r: Response) -> (client_codec::ipc::Summary, String, serde_json::Value) {
    match r {
        Response::Signed {
            summary,
            signature,
            signed,
        } => (summary, signature, signed),
        other => panic!("expected a signature, got {other:?}"),
    }
}

fn desktop_login(wallet: &str, audience: &str, issued_ms: i64) -> String {
    format!(
        "6529 Authentication\nVersion: 2\nAudience: {audience}\nDomain: localhost:4529\nClient Origin: http://localhost:4529\nSession Type: desktop\nWallet: {wallet}\nChain ID: 1\nIssued At: {}\nExpiration Time: {}\nNonce: 3b0f1c2d4e5f60718293a4b5c6d7e8f9\nAction: login\nPurpose: Sign in to 6529",
        Utc::from_unix_ms(issued_ms).iso(),
        Utc::from_unix_ms(issued_ms + 5 * 60_000).iso()
    )
}

fn sign(s: &mut Signer, message: String) -> Response {
    s.handle(Request::SignMessage { message })
}

#[test]
fn signs_a_desktop_sign_in_for_its_own_wallet() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, _) = identity(&mut s);
    let message = desktop_login(&wallet, "api.staging.6529.io", NOW);
    let (summary, sig, _) = signed(sign(&mut s, message.clone()));
    assert!(
        summary
            .title
            .starts_with("Sign in to 6529 (api.staging.6529.io)"),
        "{summary:?}"
    );
    let recovered = eth::recover_personal(message.as_bytes(), &hex::decode(&sig).unwrap()).unwrap();
    assert_eq!(eth::checksum(&recovered), wallet);
}

#[test]
fn refuses_sign_ins_outside_the_allowlist() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, _) = identity(&mut s);
    let ok = desktop_login(&wallet, "api.staging.6529.io", NOW);
    // Production audience while only staging is allowed.
    assert_eq!(
        refusal(sign(&mut s, desktop_login(&wallet, "api.6529.io", NOW))),
        Refusal::NotAllowed
    );
    // Another wallet.
    let other = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    assert_eq!(
        refusal(sign(
            &mut s,
            desktop_login(other, "api.staging.6529.io", NOW)
        )),
        Refusal::Invalid
    );
    // Other actions than sign-in.
    assert_eq!(
        refusal(sign(
            &mut s,
            ok.replace("Action: login", "Action: create_drop")
        )),
        Refusal::NotAllowed
    );
    // A web session type, or a desktop session from a non-loopback origin.
    assert_eq!(
        refusal(sign(
            &mut s,
            ok.replace("Session Type: desktop", "Session Type: first_party_web")
        )),
        Refusal::NotAllowed
    );
    let remote = ok.replace("localhost:4529", "evil.example");
    assert_eq!(refusal(sign(&mut s, remote)), Refusal::NotAllowed);
    // Stale or not yet valid.
    assert_eq!(
        refusal(sign(
            &mut s,
            desktop_login(&wallet, "api.staging.6529.io", NOW - 3_600_000)
        )),
        Refusal::Invalid
    );
    // A trailing line the parser would not render: not decodable.
    assert_eq!(
        refusal(sign(&mut s, format!("{ok}\nRecipient: 0x00"))),
        Refusal::BlindSigning
    );
}

#[test]
fn refuses_blind_signing() {
    let mut s = signer(Environment::StagingOnly, None);
    for message in [
        "please sign this to continue".to_string(),
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        String::new(),
    ] {
        assert_eq!(refusal(sign(&mut s, message)), Refusal::BlindSigning);
    }
    let digest = Request::SignDigest {
        digest: hex::encode_0x(&[7u8; 32]),
    };
    assert_eq!(refusal(s.handle(digest)), Refusal::BlindSigning);
    let typed = Request::SignTypedData {
        typed_data: "{\"primaryType\":\"Permit\"}".into(),
    };
    assert_eq!(refusal(s.handle(typed)), Refusal::BlindSigning);
    let tx = Request::SignTransaction {
        transaction: "0x02f8".into(),
    };
    assert_eq!(refusal(s.handle(tx)), Refusal::BlindSigning);
}

fn siwe_grant(wallet: &str, domain: &str, device_key: [u8; 32]) -> String {
    let terms = grant::Terms {
        device_key,
        scopes: grant::DEFAULT_SCOPES.map(String::from).to_vec(),
        expires_at_seconds: (NOW / 1000) / 60 * 60 + 180 * 86_400,
    };
    format!(
        "{domain} wants you to sign in with your Ethereum account:\n{wallet}\n\n{}\n\nURI: https://{domain}\nVersion: 1\nChain ID: 1\nNonce: a1b2c3d4e5f60718\nIssued At: {}\nResources:\n- {}",
        grant::signin_statement(&terms),
        Utc::from_unix_ms(NOW).iso(),
        grant::device_grant_urn(&terms)
    )
}

#[test]
fn web_sign_in_grants_only_for_its_own_device_key() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, device) = identity(&mut s);
    let own = hex::decode_fixed::<32>(&device).unwrap();
    let (summary, _, _) = signed(sign(&mut s, siwe_grant(&wallet, "staging.6529.io", own)));
    assert!(
        summary
            .lines
            .iter()
            .any(|l| l.contains("posts, edits, deletes and reactions")),
        "{summary:?}"
    );
    assert_eq!(
        refusal(sign(
            &mut s,
            siwe_grant(&wallet, "staging.6529.io", [9u8; 32])
        )),
        Refusal::Invalid
    );
    assert_eq!(
        refusal(sign(&mut s, siwe_grant(&wallet, "6529.io", own))),
        Refusal::NotAllowed
    );
    assert_eq!(
        refusal(sign(&mut s, siwe_grant(&wallet, "evil.example", own))),
        Refusal::NotAllowed
    );
}

fn app_grant(s: &mut Signer, scopes: &[&str]) -> Response {
    s.handle(Request::SignAppGrant {
        scopes: scopes.iter().map(|x| x.to_string()).collect(),
        mls_device_key: None,
        mls_ciphersuites: None,
    })
}

fn combined_grant(s: &mut Signer, mls: &str) -> Response {
    combined_grant_on(s, mls, None)
}

fn combined_grant_on(s: &mut Signer, mls: &str, suites: Option<Vec<u16>>) -> Response {
    s.handle(Request::SignAppGrant {
        scopes: grant::DEFAULT_SCOPES
            .iter()
            .map(|x| x.to_string())
            .collect(),
        mls_device_key: Some(mls.to_string()),
        mls_ciphersuites: suites,
    })
}

/// D172: with a suite set the grant is version 2 on exactly that set,
/// worded with the suites; a set that is not canonical, names a suite the
/// signer does not know, or comes without a key is refused.
#[test]
fn version_2_grants_name_a_suite_set() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, _) = identity(&mut s);
    let mls = format!("0x{}", "5a".repeat(32));
    let (summary, sig, out) = signed(combined_grant_on(&mut s, &mls, Some(vec![0x004e])));
    assert!(
        summary
            .lines
            .iter()
            .any(|l| l == "Encryption suites: 0x004E (X-Wing, AES-256-GCM)")
    );
    let text = out["message"].as_str().unwrap();
    assert!(text.contains("\"ciphersuites\":[78]"));
    let parsed = grant::AppGrant::parse_message(text).unwrap();
    assert_eq!(
        (parsed.version, parsed.mls.clone()),
        (2, Some(([0x5a; 32], vec![0x004e])))
    );
    let recovered = eth::recover_prehash(&parsed.digest(), &hex::decode(&sig).unwrap()).unwrap();
    assert_eq!(eth::checksum(&recovered), wallet);
    for bad in [
        vec![],
        vec![0x004f, 0x004e],
        vec![0x004e, 0x004e],
        vec![0x0001],
    ] {
        assert_eq!(
            refusal(combined_grant_on(&mut s, &mls, Some(bad.clone()))),
            Refusal::Invalid,
            "{bad:?}"
        );
    }
    let no_key = s.handle(Request::SignAppGrant {
        scopes: vec!["post".into()],
        mls_device_key: None,
        mls_ciphersuites: Some(vec![0x004e]),
    });
    assert_eq!(refusal(no_key), Refusal::Invalid);
}

/// The combined grant (M2 enrollment): one signature for the signing key
/// and the core's MLS key, worded with both keys, and refused for a
/// malformed key or the signing key itself.
#[test]
fn combined_app_grants_name_the_encryption_key() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, device) = identity(&mut s);
    let mls = format!("0x{}", "5a".repeat(32));
    let (summary, sig, out) = signed(combined_grant(&mut s, &mls));
    assert!(
        summary
            .lines
            .iter()
            .any(|l| l.starts_with("Encrypted messages key 5a5a5a5a...5a5a5a5a"))
    );
    let parsed = grant::AppGrant::parse_message(out["message"].as_str().unwrap()).unwrap();
    assert_eq!(
        (parsed.version, parsed.mls.clone()),
        (1, Some(([0x5a; 32], vec![0x004f])))
    );
    assert!(
        parsed
            .statement()
            .contains("encrypted messages key 5a5a5a5a...5a5a5a5a")
    );
    let recovered = eth::recover_prehash(&parsed.digest(), &hex::decode(&sig).unwrap()).unwrap();
    assert_eq!(eth::checksum(&recovered), wallet);
    assert_eq!(refusal(combined_grant(&mut s, "0x1234")), Refusal::Invalid);
    assert_eq!(refusal(combined_grant(&mut s, &device)), Refusal::Invalid);
}

#[test]
fn app_grants() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, _) = identity(&mut s);
    let (summary, sig, out) = signed(app_grant(&mut s, &grant::DEFAULT_SCOPES));
    assert!(
        summary
            .lines
            .iter()
            .any(|l| l.starts_with("Turn on signed messages on this device until"))
    );
    let parsed = grant::AppGrant::parse_message(out["message"].as_str().unwrap()).unwrap();
    assert_eq!(
        hex::encode_0x(&parsed.digest()),
        out["id"].as_str().unwrap()
    );
    let recovered = eth::recover_prehash(&parsed.digest(), &hex::decode(&sig).unwrap()).unwrap();
    assert_eq!(eth::checksum(&recovered), wallet);
    assert_eq!(
        refusal(app_grant(&mut s, &["post", "vote"])),
        Refusal::NotAllowed
    );
    assert_eq!(
        refusal(app_grant(&mut s, &["react", "post"])),
        Refusal::NotAllowed
    );
    assert_eq!(refusal(app_grant(&mut s, &["edit"])), Refusal::NotAllowed);
}

fn event_req(
    auth_ref: &str,
    kind: u16,
    refs: &[&str],
    body: Option<String>,
    claimed: i64,
) -> Request {
    Request::SignEvent {
        kind,
        wave: WAVE.into(),
        auth_ref: auth_ref.into(),
        refs: refs.iter().map(|r| r.to_string()).collect(),
        anchor: 0,
        claimed_time: claimed as u64,
        body,
    }
}

fn post_body(text: &str) -> String {
    let v = serde_json::json!({
        "wave_id": WAVE, "title": null, "drop_type": "CHAT",
        "parts": [{"content": text, "media": [], "quoted_drop": null}],
        "referenced_nfts": [], "mentioned_users": [], "metadata": [],
    });
    cjson::canonical_serde(&v, cjson::Mode::Js).unwrap()
}

#[test]
fn device_events() {
    let mut s = signer(Environment::StagingOnly, None);
    let (_, device) = identity(&mut s);
    let (_, _, g) = signed(app_grant(&mut s, &["post", "delete"]));
    let grant_id = g["id"].as_str().unwrap().to_string();

    // A post, decoded to its text, signed with an increasing sequence.
    let (summary, sig, fields) =
        signed(s.handle(event_req(&grant_id, 1, &[], Some(post_body("gm é😀")), NOW)));
    assert_eq!(summary.title, format!("Post in wave {WAVE}"));
    assert_eq!(summary.lines[0], "\u{201c}gm é😀\u{201d}");
    let id = hex::decode_fixed::<32>(fields["id"].as_str().unwrap()).unwrap();
    let key = hex::decode_fixed::<32>(&device).unwrap();
    assert!(event::verify_signature(
        &key,
        &id,
        &hex::decode(&sig).unwrap()
    ));
    let rebuilt = event::Fields {
        kind: 1,
        kind_version: 1,
        wave: WAVE.into(),
        author: eth::parse_address(fields["author"].as_str().unwrap()).unwrap(),
        key_type: 2,
        device_key: key,
        auth_ref: hex::decode_fixed::<32>(&grant_id).unwrap(),
        seq: fields["seq"].as_u64().unwrap(),
        anchor: 0,
        claimed_time: NOW as u64,
        refs: vec![],
        body_hash: event::body_commitment(Some(&post_body("gm é😀"))).0,
        body_size: post_body("gm é😀").len() as u32,
    };
    assert_eq!(
        rebuilt.event_id(),
        id,
        "the event id covers exactly the requested content"
    );
    let first_seq = fields["seq"].as_u64().unwrap();
    let (_, _, second) = signed(s.handle(event_req(&grant_id, 3, &[PARENT], None, NOW)));
    assert!(second["seq"].as_u64().unwrap() > first_seq);

    // Refusals.
    let refused = |s: &mut Signer, r: Request| refusal(s.handle(r));
    let unknown = hex::encode_0x(&[5u8; 32]);
    assert_eq!(
        refused(
            &mut s,
            event_req(&unknown, 1, &[], Some(post_body("x")), NOW)
        ),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(
            &mut s,
            event_req(
                &grant_id,
                4,
                &[PARENT],
                Some("{\"on\":true,\"reaction\":\":+1:\"}".into()),
                NOW
            )
        ),
        Refusal::NotAllowed,
        "the grant has no react scope"
    );
    assert_eq!(
        refused(
            &mut s,
            event_req(&grant_id, 1, &[], Some("{ \"wave_id\": 1 }".into()), NOW)
        ),
        Refusal::Invalid,
        "not canonical"
    );
    assert_eq!(
        refused(&mut s, event_req(&grant_id, 9, &[], None, NOW)),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(
            &mut s,
            event_req(&grant_id, 3, &[PARENT], Some("{}".into()), NOW)
        ),
        Refusal::Invalid
    );
    assert_eq!(
        refused(
            &mut s,
            event_req(&grant_id, 1, &[], Some(post_body("x")), NOW - 3_600_000)
        ),
        Refusal::Invalid,
        "claimed time off the clock"
    );
    assert_eq!(
        refused(
            &mut s,
            event_req(&grant_id, 1, &["not-an-id"], Some(post_body("x")), NOW)
        ),
        Refusal::NotAllowed
    );
    let other_wave = post_body("x").replace(WAVE, PARENT);
    assert_eq!(
        refused(&mut s, event_req(&grant_id, 1, &[], Some(other_wave), NOW)),
        Refusal::Invalid
    );
    let mut anchored = event_req(&grant_id, 1, &[], Some(post_body("x")), NOW);
    if let Request::SignEvent { anchor, .. } = &mut anchored {
        *anchor = 7;
    }
    assert_eq!(refused(&mut s, anchored), Refusal::NotAllowed);
}

/// Test-only sanctions key; never real.
fn sanctions_key() -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_slice(&eth::keccak256(b"6529-sanctions-test-key-1")).unwrap()
}

fn sanctions_root() -> TrustRoot {
    let address = eth::lower(&eth::address_of(sanctions_key().verifying_key()));
    TrustRoot::parse(&format!(
        "{{\"schema\":\"6529.sanctions-keys.v1\",\"roles\":{{\"sanctions\":{{\"threshold\":1,\"keys\":[{{\"keyid\":\"{address}\",\"method\":\"eip191-secp256k1\"}}]}}}}}}"
    ))
    .unwrap()
}

/// A signed release whose list names `listed`.
fn release(sequence: u64, listed: &str) -> (String, String) {
    let payload = serde_json::json!({
        "schema": "6529.sanctions-list.v1", "builder": "6529-sanctions-builder/1", "chain_family": "evm",
        "sources": [],
        "addresses": [{"address": listed.to_lowercase(), "listings": [{
            "source": "us-ofac-sdn", "entry_id": "1", "entity": null, "programs": [], "labels": [],
            "listed_on": null, "valid_until": null}]}],
        "totals": {"addresses": 1, "listings": 1, "sources": 0}
    });
    let payload = cjson::canonical_serde(&payload, cjson::Mode::Strict).unwrap();
    let digest = sha256(payload.as_bytes());
    let signed = serde_json::json!({
        "_type": "6529.sanctions-list.release", "spec_version": "1", "sequence": sequence,
        "published_at": "2026-11-06T06:15:00Z", "expires_at": "2026-11-20T06:15:00Z",
        "payload": {"path": "sanctions-list.v1.json", "sha256": hex::encode(&digest),
                    "bytes": payload.len(), "cid": cid_v1_raw(&digest)},
        "previous": null, "policy": {"id": "6529.io/sanctions-policy", "version": "1"}
    });
    let bytes = cjson::canonical_serde(&signed, cjson::Mode::Strict).unwrap();
    let (sig, recid) =
        sanctions_key().sign_prehash_recoverable(&eth::eip191_hash(bytes.as_bytes()));
    let mut sig65 = sig.to_bytes().to_vec();
    sig65.push(27 + recid.to_byte());
    let keyid = eth::lower(&eth::address_of(sanctions_key().verifying_key()));
    let envelope = serde_json::json!({
        "signed": signed,
        "signatures": [{"keyid": keyid, "method": "eip191-secp256k1", "sig": hex::encode_0x(&sig65)}]
    });
    (envelope.to_string(), payload)
}

#[test]
fn production_never_fails_open_and_enforces_the_list() {
    // No trust root and no list: production refuses wallet signatures.
    let mut s = signer(Environment::Production, None);
    let (wallet, _) = identity(&mut s);
    let login = desktop_login(&wallet, "api.6529.io", NOW);
    assert_eq!(
        refusal(sign(&mut s, login.clone())),
        Refusal::NoSanctionsList
    );
    assert_eq!(
        refusal(app_grant(&mut s, &grant::DEFAULT_SCOPES)),
        Refusal::NoSanctionsList
    );

    // A verified list that does not name the wallet: allowed.
    let mut s = signer(Environment::Production, Some(sanctions_root()));
    let clean = release(1, "0x1000000000000000000000000000000000000001");
    assert!(matches!(
        s.handle(Request::LoadSanctions {
            release: clean.0,
            payload: clean.1
        }),
        Response::SanctionsLoaded {
            sequence: 1,
            expired: false
        }
    ));
    signed(sign(&mut s, login.clone()));

    // A newer list that names it: refused, calmly, with the appeal path.
    let listed = release(2, &wallet);
    s.handle(Request::LoadSanctions {
        release: listed.0.clone(),
        payload: listed.1.clone(),
    });
    match sign(&mut s, login.clone()) {
        Response::Refused {
            reason: Refusal::Sanctioned,
            detail,
            ..
        } => assert!(detail.contains("support@6529.io")),
        other => panic!("{other:?}"),
    }
    // Rolling back to the older clean list is refused; the block stays.
    let rollback = release(1, "0x1000000000000000000000000000000000000001");
    assert_eq!(
        refusal(s.handle(Request::LoadSanctions {
            release: rollback.0,
            payload: rollback.1
        })),
        Refusal::Invalid
    );
    assert_eq!(refusal(sign(&mut s, login)), Refusal::Sanctioned);
    // A tampered payload is refused and changes nothing.
    let tampered = listed.1.replace("us-ofac-sdn", "us-ofac-sdX");
    let r = s.handle(Request::LoadSanctions {
        release: release(3, &wallet).0,
        payload: tampered,
    });
    assert_eq!(refusal(r), Refusal::Invalid);
}

#[test]
fn the_release_already_held_reloads_after_a_restart() {
    let dir = std::env::temp_dir().join(format!(
        "client-signer-reload-{}-{}",
        std::process::id(),
        NOW
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let clean = release(1, "0x1000000000000000000000000000000000000001");
    let load = |s: &mut Signer, r: &(String, String)| {
        s.handle(Request::LoadSanctions {
            release: r.0.clone(),
            payload: r.1.clone(),
        })
    };
    let loaded_1 = Response::SanctionsLoaded {
        sequence: 1,
        expired: false,
    };
    {
        let mut s = signer_in(&dir);
        assert_eq!(load(&mut s, &clean), loaded_1);
    }

    // A restart, then the same release again (a second run on the same data
    // directory): the same sequence and the same content load as a no-op.
    let mut s = signer_in(&dir);
    let (wallet, _) = identity(&mut s);
    let login = desktop_login(&wallet, "api.6529.io", NOW);
    assert_eq!(load(&mut s, &clean), loaded_1);
    signed(sign(&mut s, login.clone()));

    // The same sequence with other content is still a rollback, and the
    // list already held stays in force.
    let other = release(1, &wallet);
    assert_eq!(refusal(load(&mut s, &other)), Refusal::Invalid);
    signed(sign(&mut s, login.clone()));

    // After another restart, the held release is still the one that loads.
    drop(s);
    let mut s = signer_in(&dir);
    assert_eq!(refusal(load(&mut s, &other)), Refusal::Invalid);
    assert_eq!(load(&mut s, &clean), loaded_1);
    signed(sign(&mut s, login));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A release whose save failed is saved by the retry, so a restart cannot
/// go back to the older one.
#[test]
fn a_release_that_could_not_be_saved_is_saved_on_retry() {
    let dir = std::env::temp_dir().join(format!(
        "client-signer-release-save-{}-{}",
        std::process::id(),
        NOW
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let load = |s: &mut Signer, r: &(String, String)| {
        s.handle(Request::LoadSanctions {
            release: r.0.clone(),
            payload: r.1.clone(),
        })
    };
    let loaded = |sequence| Response::SanctionsLoaded {
        sequence,
        expired: false,
    };
    let mut s = signer_in(&dir);
    let (wallet, _) = identity(&mut s);
    let login = desktop_login(&wallet, "api.6529.io", NOW);
    let clean = release(1, "0x1000000000000000000000000000000000000001");
    let listed = release(2, &wallet);
    assert_eq!(load(&mut s, &clean), loaded(1));

    // Saving fails: a directory where the state's temporary file goes.
    let blocked = dir.join("signer-state.json.tmp");
    std::fs::create_dir_all(&blocked).unwrap();
    assert_eq!(refusal(load(&mut s, &listed)), Refusal::Keystore);
    assert_eq!(refusal(load(&mut s, &listed)), Refusal::Keystore);
    // The newer list is in force all the same, and the older one stays out.
    assert_eq!(refusal(sign(&mut s, login.clone())), Refusal::Sanctioned);
    assert_eq!(refusal(load(&mut s, &clean)), Refusal::Invalid);

    std::fs::remove_dir_all(&blocked).unwrap();
    assert_eq!(load(&mut s, &listed), loaded(2));
    drop(s);
    let mut s = signer_in(&dir);
    identity(&mut s);
    assert_eq!(refusal(load(&mut s, &clean)), Refusal::Invalid);
    assert_eq!(refusal(sign(&mut s, login)), Refusal::Sanctioned);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A canonical body from JSON.
fn body(v: serde_json::Value) -> String {
    cjson::canonical_serde(&v, cjson::Mode::Js).unwrap()
}

#[test]
fn post_and_edit_bodies_are_decoded_in_full() {
    let mut s = signer(Environment::StagingOnly, None);
    identity(&mut s);
    let (_, _, g) = signed(app_grant(&mut s, &["post", "edit"]));
    let grant_id = g["id"].as_str().unwrap().to_string();
    let post = |b: String, refs: &[&str]| event_req(&grant_id, 1, refs, Some(b), NOW);
    let refused = |s: &mut Signer, r: Request| refusal(s.handle(r));

    // The whole text is shown, not a preview, with control characters
    // visible.
    let long = format!("{}\nend", "x".repeat(300));
    let (summary, _, _) = signed(s.handle(post(post_body(&long), &[])));
    assert!(
        summary
            .lines
            .iter()
            .any(|l| l.contains(&"x".repeat(300)) && l.contains(r"\u{a}end")),
        "{summary:?}"
    );

    // A reply names its parent in the body and in the event's refs.
    let mut reply: serde_json::Value = serde_json::from_str(&post_body("hi")).unwrap();
    reply["reply_to"] = serde_json::json!({"drop_id": PARENT, "drop_part_id": 1});
    let (summary, _, _) = signed(s.handle(post(body(reply.clone()), &[PARENT])));
    assert!(summary.lines.iter().any(|l| l.contains(PARENT)));
    assert_eq!(
        refused(&mut s, post(post_body("hi"), &[PARENT])),
        Refusal::Invalid,
        "refs without a reply"
    );
    assert_eq!(
        refused(&mut s, post(body(reply), &[])),
        Refusal::Invalid,
        "a reply without refs"
    );

    // Everything the summary would leave out is refused.
    assert_eq!(refused(&mut s, post("{}".into(), &[])), Refusal::Invalid);
    let with = |key: &str, value: serde_json::Value| {
        let mut v: serde_json::Value = serde_json::from_str(&post_body("x")).unwrap();
        v[key] = value;
        body(v)
    };
    for (key, value, reason) in [
        (
            "poll",
            serde_json::json!({"title": "?"}),
            Refusal::BlindSigning,
        ),
        (
            "collaborator_ids",
            serde_json::json!([]),
            Refusal::BlindSigning,
        ),
        ("anything", serde_json::json!(1), Refusal::BlindSigning),
        ("signature", serde_json::json!("0x00"), Refusal::Invalid),
        (
            "is_safe_signature",
            serde_json::json!(true),
            Refusal::Invalid,
        ),
        ("drop_type", serde_json::json!("WINNER"), Refusal::Invalid),
        ("parts", serde_json::json!([]), Refusal::Invalid),
        (
            "parts",
            serde_json::json!([{"content": "x", "media": [], "secret": 1}]),
            Refusal::BlindSigning,
        ),
        (
            "parts",
            serde_json::json!([{"content": "x", "media": [], "attachments": [{"attachment_id": "a"}]}]),
            Refusal::BlindSigning,
        ),
    ] {
        assert_eq!(
            refused(&mut s, post(with(key, value), &[])),
            reason,
            "{key}"
        );
    }
    let mut no_wave: serde_json::Value = serde_json::from_str(&post_body("x")).unwrap();
    no_wave.as_object_mut().unwrap().remove("wave_id");
    assert_eq!(refused(&mut s, post(body(no_wave), &[])), Refusal::Invalid);

    // Everything else that is decoded shows up in the summary.
    let mut full: serde_json::Value = serde_json::from_str(&post_body("x")).unwrap();
    full["title"] = serde_json::json!("A title");
    full["referenced_nfts"] = serde_json::json!([{"contract": "0x33fd426905f149f8376e227d0c9d3340aad17af1", "token": "1", "name": "Meme 1"}]);
    full["mentioned_users"] =
        serde_json::json!([{"mentioned_profile_id": "p1", "handle_in_content": "punk6529"}]);
    full["metadata"] = serde_json::json!([{"data_key": "k", "data_value": "v"}]);
    full["parts"] = serde_json::json!([{"content": "x", "quoted_drop": {"drop_id": PARENT, "drop_part_id": 2},
        "media": [{"url": "https://d3lqz0a4bldqgf.cloudfront.net/a.png", "mime_type": "image/png"}]}]);
    let (summary, _, _) = signed(s.handle(post(body(full), &[])));
    for needle in [
        "A title",
        "Meme 1",
        "@punk6529",
        "k = v",
        "quotes drop",
        "image/png",
    ] {
        assert!(
            summary.lines.iter().any(|l| l.contains(needle)),
            "{needle}: {summary:?}"
        );
    }

    // An edit: the update body (no wave id), with the edited drop as its
    // only reference.
    let mut edit: serde_json::Value = serde_json::from_str(&post_body("changed")).unwrap();
    let o = edit.as_object_mut().unwrap();
    o.remove("wave_id");
    o.remove("drop_type");
    let edit = body(edit);
    let edit_req = |b: String, refs: &[&str]| event_req(&grant_id, 2, refs, Some(b), NOW);
    let (summary, _, _) = signed(s.handle(edit_req(edit.clone(), &[PARENT])));
    assert!(summary.title.contains(PARENT));
    assert!(summary.lines.iter().any(|l| l.contains("changed")));
    assert_eq!(refused(&mut s, edit_req(edit, &[])), Refusal::Invalid);
    assert_eq!(
        refused(&mut s, edit_req(post_body("x"), &[PARENT])),
        Refusal::BlindSigning,
        "an edit body has no wave_id"
    );
}

#[test]
fn a_claimed_time_near_the_limit_is_refused_not_overflowed() {
    let mut s = signer(Environment::StagingOnly, None);
    identity(&mut s);
    let (_, _, g) = signed(app_grant(&mut s, &["post"]));
    let id = g["id"].as_str().unwrap();
    // event_req takes i64; -1 is u64::MAX on the wire.
    let r = event_req(id, 1, &[], Some(post_body("x")), -1);
    assert_eq!(refusal(s.handle(r)), Refusal::Invalid);
}

#[test]
fn a_plain_sign_in_shows_every_term() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, _) = identity(&mut s);
    let m = format!(
        "staging.6529.io wants you to sign in with your Ethereum account:\n{wallet}\n\nSign in to 6529 with these exact words.\n\nURI: https://staging.6529.io\nVersion: 1\nChain ID: 1\nNonce: a1b2c3d4e5f60718\nIssued At: {}\nExpiration Time: {}\nRequest ID: req-42",
        Utc::from_unix_ms(NOW).iso(),
        Utc::from_unix_ms(NOW + 300_000).iso()
    );
    let (summary, _, _) = signed(sign(&mut s, m));
    for needle in [
        "Sign in to 6529 with these exact words.",
        "Nonce: a1b2c3d4e5f60718",
        "Issued at: ",
        "Expires: ",
        "Request ID: req-42",
    ] {
        assert!(
            summary.lines.iter().any(|l| l.contains(needle)),
            "{needle}: {summary:?}"
        );
    }
}

/// A staging signer over a state directory with the given device key.
fn staging_signer_in(dir: &std::path::Path, device_secret: [u8; 32]) -> Signer {
    let store = MemoryKeyStore::default();
    store.put(WALLET_ENTRY, &WALLET_SECRET).unwrap();
    store.put(DEVICE_ENTRY, &device_secret).unwrap();
    // As in signer(): these tests are about grants, not sanctions.
    let mut policy = Policy::new(Environment::StagingOnly);
    policy.require_sanctions = false;
    Signer::new(
        Box::new(store),
        StateFile::open(dir).unwrap(),
        policy,
        None,
        Box::new(|| NOW),
    )
    .unwrap()
}

#[test]
fn a_grant_signs_only_for_the_keys_it_was_made_for() {
    let dir = std::env::temp_dir().join(format!(
        "client-signer-grant-bind-{}-{}",
        std::process::id(),
        NOW
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let id = {
        let mut s = staging_signer_in(&dir, DEVICE_SECRET);
        identity(&mut s);
        let (_, _, g) = signed(app_grant(&mut s, &["post"]));
        let id = g["id"].as_str().unwrap().to_string();
        signed(s.handle(event_req(&id, 1, &[], Some(post_body("x")), NOW)));
        id
    };
    // The device key entry is reset; the old grant stays in the state but
    // authorizes nothing for the new key.
    let mut s = staging_signer_in(&dir, [0x33; 32]);
    identity(&mut s);
    assert_eq!(
        refusal(s.handle(event_req(&id, 1, &[], Some(post_body("x")), NOW))),
        Refusal::NotAllowed
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_grant_that_could_not_be_saved_is_not_kept() {
    let dir = std::env::temp_dir().join(format!(
        "client-signer-grant-save-{}-{}",
        std::process::id(),
        NOW
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = staging_signer_in(&dir, DEVICE_SECRET);
    identity(&mut s);
    // Saving fails: a directory where the state's temporary file goes.
    std::fs::create_dir_all(dir.join("signer-state.json.tmp")).unwrap();
    assert_eq!(refusal(app_grant(&mut s, &["post"])), Refusal::Keystore);
    std::fs::remove_dir_all(dir.join("signer-state.json.tmp")).unwrap();
    // The grant id the failed request would have had signs nothing.
    let mut probe = signer(Environment::StagingOnly, None);
    identity(&mut probe);
    let (_, _, g) = signed(app_grant(&mut probe, &["post"]));
    let id = g["id"].as_str().unwrap();
    assert_eq!(
        refusal(s.handle(event_req(id, 1, &[], Some(post_body("x")), NOW))),
        Refusal::NotAllowed
    );
    // A retry saves it, and then it signs.
    let (_, _, g) = signed(app_grant(&mut s, &["post"]));
    assert_eq!(g["id"].as_str().unwrap(), id);
    signed(s.handle(event_req(id, 1, &[], Some(post_body("x")), NOW)));
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn revokes_only_a_grant_it_issued() {
    let mut s = signer(Environment::StagingOnly, None);
    let (wallet, _) = identity(&mut s);
    let unknown = format!("0x{}", "ab".repeat(32));
    assert_eq!(
        refusal(s.handle(Request::SignGrantRevocation {
            grant_id: unknown,
            seq_cutoff: 5,
            revoked_at_ms: NOW as u64,
        })),
        Refusal::NotAllowed
    );
    let (_, _, out) = signed(s.handle(Request::SignAppGrant {
        scopes: grant::DEFAULT_SCOPES.map(String::from).to_vec(),
        mls_device_key: None,
        mls_ciphersuites: None,
    }));
    let grant_id = out["id"].as_str().unwrap().to_string();
    assert_eq!(
        refusal(s.handle(Request::SignGrantRevocation {
            grant_id: grant_id.clone(),
            seq_cutoff: 5,
            revoked_at_ms: NOW as u64 + 3_600_000,
        })),
        Refusal::Invalid,
        "a revocation dated an hour ahead"
    );
    let (summary, sig, out) = signed(s.handle(Request::SignGrantRevocation {
        grant_id: grant_id.clone(),
        seq_cutoff: 5,
        revoked_at_ms: NOW as u64,
    }));
    assert_eq!(summary.title, "Revoke a device's signing grant");
    let terms = grant::Revocation {
        grant_id: hex::decode_fixed::<32>(&grant_id).unwrap(),
        seq_cutoff: 5,
        revoked_at_ms: NOW as u64,
    };
    assert_eq!(out["digest"], hex::encode_0x(&terms.digest()));
    let recovered = eth::recover_prehash(&terms.digest(), &hex::decode(&sig).unwrap()).unwrap();
    assert_eq!(eth::checksum(&recovered), wallet);
}
