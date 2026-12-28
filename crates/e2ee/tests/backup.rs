//! The encrypted history backup: the web's own vectors open natively, and
//! backups made here restore on another device, against an in-memory
//! backup service ported from the web's `fakeBackupServer.ts`. Cases from
//! the web's `backup/crypto.test.ts`, `backup/chain.test.ts` and
//! `backup/backup.integration.test.ts`.

mod support;

use client_e2ee::backup::chain::{LinkMode, link_chunk};
use client_e2ee::backup::crypto::{derive_chunk_key, open_envelope};
use client_e2ee::backup::recovery::parse_recovery_code;
use client_e2ee::backup::{BackupError, BackupManager, BackupPhase};
use client_e2ee::records::{ConversationKind, GroupStatus, MessageKind};
use client_e2ee::{Engine, EngineStatus};
use client_mls::codec::unb64;
use serde_json::Value;
use support::backup::BackupServer;
use support::*;

fn texts(e: &Engine, g: &str) -> Vec<String> {
    e.messages(g)
        .into_iter()
        .filter(|m| m.kind == MessageKind::Message && !m.undecryptable && !m.deleted)
        .map(|m| m.text)
        .collect()
}

fn ready(w: &World, keys: &StateKeyFactory, user: &User, name: &str) -> Device {
    let mut d = w.device(user, name, keys);
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    d
}

fn bytes32(hex: &str) -> [u8; 32] {
    client_codec::hex::decode_fixed::<32>(&format!("0x{hex}")).unwrap()
}

/// Made by the web's `lib/e2ee/backup` code from fixed test inputs
/// (tests/vectors/web-backup.json): the envelope, two chained chunks and a
/// recovery code must open here byte for byte.
#[test]
fn the_webs_backup_vectors_open_natively() {
    let v: Value = serde_json::from_str(include_str!("vectors/web-backup.json")).unwrap();
    let s = |k: &str| v[k].as_str().unwrap();
    let ikm = bytes32(s("input_ikm"));
    let kb = bytes32(s("input_kb"));
    assert_eq!(*parse_recovery_code(s("display")).unwrap(), ikm);
    let opened = open_envelope(s("envelope"), &ikm, s("backup_id"), s("profile_id")).unwrap();
    assert_eq!(*opened, kb);
    assert_eq!(
        open_envelope(s("envelope"), &ikm, s("backup_id"), "another-profile").unwrap_err(),
        BackupError::WrongCode
    );
    let key = derive_chunk_key(&kb, s("backup_id"));
    let c0 = unb64(s("chunk0"), "c0").unwrap();
    let c1 = unb64(s("chunk1"), "c1").unwrap();
    let (tip, json0) = link_chunk(&key, s("backup_id"), None, &c0, LinkMode::Restore)
        .unwrap()
        .unwrap();
    assert_eq!(json0.as_slice(), s("json0").as_bytes());
    let (_, json1) = link_chunk(&key, s("backup_id"), Some(tip), &c1, LinkMode::Restore)
        .unwrap()
        .unwrap();
    assert_eq!(json1.as_slice(), s("json1").as_bytes());
    // Out of order, the second chunk does not link.
    assert!(
        link_chunk(&key, s("backup_id"), None, &c1, LinkMode::Restore)
            .unwrap()
            .is_none()
    );
}

struct Scene {
    w: World,
    keys: StateKeyFactory,
    server: BackupServer,
    alice: User,
    a1: Device,
    b1: Device,
    g: String,
}

fn scene() -> Scene {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let server = BackupServer::new(w.clock.clone());
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a1 = ready(&w, &keys, &alice, "a1");
    let mut b1 = ready(&w, &keys, &bob, "b1");
    let g = a1
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    a1.engine.send(&g, "one", &[], None).unwrap();
    b1.engine.sync().unwrap();
    b1.engine.send(&g, "two", &[], None).unwrap();
    a1.engine.sync().unwrap();
    assert_eq!(texts(&a1.engine, &g), ["one", "two"]);
    Scene {
        w,
        keys,
        server,
        alice,
        a1,
        b1,
        g,
    }
}

#[test]
fn a_backup_restores_on_a_new_device_and_the_chat_resumes() {
    let mut s = scene();
    let mut m1 = BackupManager::new(Box::new(s.server.client("alice")));
    m1.refresh(&mut s.a1.engine).unwrap();
    assert_eq!(m1.snapshot().phase, BackupPhase::Off);
    let code = m1.prepare_backup(&s.a1.engine).unwrap();
    m1.confirm_backup(&mut s.a1.engine, &code).unwrap();
    assert_eq!(m1.snapshot().phase, BackupPhase::On);
    assert!(!m1.snapshot().uploading);
    // Nothing the server stores is plaintext.
    for chunk in s.server.all_chunks() {
        for needle in [&b"one"[..], b"two", b"\"text\""] {
            assert!(!chunk.windows(needle.len()).any(|w| w == needle));
        }
    }

    // A new device of alice's: the backup is "available"; restore it.
    let mut a2 = ready(&s.w, &s.keys, &s.alice, "a2");
    let mut m2 = BackupManager::new(Box::new(s.server.client("alice")));
    m2.refresh(&mut a2.engine).unwrap();
    assert_eq!(m2.snapshot().phase, BackupPhase::Available);
    let restored = m2.restore(&mut a2.engine, &code.code).unwrap();
    assert_eq!((restored.conversations, restored.messages >= 2), (1, true));
    let conv = a2.engine.conversation(&s.g).unwrap();
    assert_eq!(conv.status, GroupStatus::Restored);
    assert_eq!(texts(&a2.engine, &s.g), ["one", "two"]);
    assert!(
        a2.engine.send(&s.g, "too early", &[], None).is_err(),
        "read-only until joined"
    );

    // Alice's first device adds the new one; it joins and keeps the history.
    s.a1.wake(&s.w.ds);
    a2.engine.sync().unwrap();
    assert_eq!(
        a2.engine.conversation(&s.g).unwrap().status,
        GroupStatus::Active
    );
    a2.engine.send(&s.g, "three", &[], None).unwrap();
    s.b1.engine.sync().unwrap();
    assert_eq!(texts(&s.b1.engine, &s.g), ["one", "two", "three"]);
    assert_eq!(texts(&a2.engine, &s.g), ["one", "two", "three"]);
}

#[test]
fn wrong_and_mistyped_codes_import_nothing() {
    let mut s = scene();
    let mut m1 = BackupManager::new(Box::new(s.server.client("alice")));
    let code = m1.prepare_backup(&s.a1.engine).unwrap();
    m1.confirm_backup(&mut s.a1.engine, &code).unwrap();
    let mut a2 = ready(&s.w, &s.keys, &s.alice, "a2");
    let mut m2 = BackupManager::new(Box::new(s.server.client("alice")));
    assert_eq!(
        m2.restore(&mut a2.engine, "ABCD-EFGH").unwrap_err(),
        BackupError::CodeFormat
    );
    let other = m2.prepare_backup(&a2.engine).unwrap();
    assert_eq!(
        m2.restore(&mut a2.engine, &other.code).unwrap_err(),
        BackupError::WrongCode
    );
    assert!(a2.engine.conversations().is_empty());
    // Another profile has no backup to restore.
    let mut b2 = BackupManager::new(Box::new(s.server.client("bob")));
    assert_eq!(
        b2.restore(&mut s.b1.engine, &code.code).unwrap_err(),
        BackupError::None
    );
}

#[test]
fn incremental_runs_upload_only_what_changed() {
    let mut s = scene();
    let mut m1 = BackupManager::new(Box::new(s.server.client("alice")));
    let code = m1.prepare_backup(&s.a1.engine).unwrap();
    m1.confirm_backup(&mut s.a1.engine, &code).unwrap();
    let after_full = s.server.state.lock().unwrap().appends;
    m1.backup_now(&mut s.a1.engine).unwrap();
    assert_eq!(
        s.server.state.lock().unwrap().appends,
        after_full,
        "nothing changed"
    );
    s.a1.engine.send(&s.g, "four", &[], None).unwrap();
    m1.backup_now(&mut s.a1.engine).unwrap();
    assert_eq!(s.server.state.lock().unwrap().appends, after_full + 1);
    // A restart continues the same chain from the sealed local state.
    let mut a1 = s.w.device(&s.alice, "a1", &s.keys);
    let mut again = BackupManager::new(Box::new(s.server.client("alice")));
    a1.engine.send(&s.g, "five", &[], None).unwrap();
    again.backup_now(&mut a1.engine).unwrap();
    let mut a3 = ready(&s.w, &s.keys, &s.alice, "a3");
    BackupManager::new(Box::new(s.server.client("alice")))
        .restore(&mut a3.engine, &code.code)
        .unwrap();
    assert_eq!(texts(&a3.engine, &s.g), ["one", "two", "four", "five"]);
}

#[test]
fn a_server_that_reorders_chunks_fails_the_restore() {
    let mut s = scene();
    let mut m1 = BackupManager::new(Box::new(s.server.client("alice")));
    let code = m1.prepare_backup(&s.a1.engine).unwrap();
    m1.confirm_backup(&mut s.a1.engine, &code).unwrap();
    s.a1.engine.send(&s.g, "later", &[], None).unwrap();
    m1.backup_now(&mut s.a1.engine).unwrap();
    assert!(s.server.chunk_count("alice") >= 2);
    s.server.state.lock().unwrap().swap = Some((1, 2));
    let mut a2 = ready(&s.w, &s.keys, &s.alice, "a2");
    let r =
        BackupManager::new(Box::new(s.server.client("alice"))).restore(&mut a2.engine, &code.code);
    assert_eq!(r.unwrap_err(), BackupError::Corrupt);
    assert!(a2.engine.conversations().is_empty(), "nothing imported");
}

#[test]
fn two_devices_back_up_into_one_chain_and_turning_off_deletes_it() {
    let mut s = scene();
    let mut m1 = BackupManager::new(Box::new(s.server.client("alice")));
    let code = m1.prepare_backup(&s.a1.engine).unwrap();
    m1.confirm_backup(&mut s.a1.engine, &code).unwrap();
    // A second device restores, joins, and backs up into the same chain.
    let mut a2 = ready(&s.w, &s.keys, &s.alice, "a2");
    let mut m2 = BackupManager::new(Box::new(s.server.client("alice")));
    m2.restore(&mut a2.engine, &code.code).unwrap();
    s.a1.wake(&s.w.ds);
    a2.engine.sync().unwrap();
    a2.engine.send(&s.g, "from a2", &[], None).unwrap();
    m2.backup_now(&mut a2.engine).unwrap();
    s.a1.engine.sync().unwrap();
    s.a1.engine.send(&s.g, "from a1", &[], None).unwrap();
    m1.backup_now(&mut s.a1.engine).unwrap();
    let mut a3 = ready(&s.w, &s.keys, &s.alice, "a3");
    BackupManager::new(Box::new(s.server.client("alice")))
        .restore(&mut a3.engine, &code.code)
        .unwrap();
    let t = texts(&a3.engine, &s.g);
    for want in ["one", "two", "from a2", "from a1"] {
        assert!(t.iter().any(|x| x == want), "{want} in {t:?}");
    }
    m1.turn_off(&mut s.a1.engine).unwrap();
    assert_eq!(m1.snapshot().phase, BackupPhase::Off);
    let mut a4 = ready(&s.w, &s.keys, &s.alice, "a4");
    let r =
        BackupManager::new(Box::new(s.server.client("alice"))).restore(&mut a4.engine, &code.code);
    assert_eq!(r.unwrap_err(), BackupError::None);
    // The other writer learns its generation is gone.
    a2.engine.send(&s.g, "after off", &[], None).unwrap();
    assert_eq!(
        m2.backup_now(&mut a2.engine).unwrap_err(),
        BackupError::Replaced
    );
}
