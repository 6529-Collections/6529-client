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
use client_e2ee::records::{ConversationKind, GroupStatus, MessageKind, StoredMessage};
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

/// Two devices on one backup: a1 backed up history that a2 never had.
struct Shared {
    s: Scene,
    m1: BackupManager,
    a2: Device,
    m2: BackupManager,
    code: String,
}

fn shared() -> Shared {
    let mut s = scene();
    let mut m1 = BackupManager::new(Box::new(s.server.client("alice")));
    let code = m1.prepare_backup(&s.a1.engine).unwrap();
    m1.confirm_backup(&mut s.a1.engine, &code).unwrap();
    let mut a2 = ready(&s.w, &s.keys, &s.alice, "a2");
    let mut m2 = BackupManager::new(Box::new(s.server.client("alice")));
    m2.restore(&mut a2.engine, &code.code).unwrap();
    // After a2's restore and before a2 joins: only a1 sees these.
    s.a1.engine.send(&s.g, "only a1", &[], None).unwrap();
    let id = |s: &Scene, text: &str| {
        let all = s.a1.engine.messages(&s.g);
        all.iter().find(|m| m.text == text).unwrap().id.clone()
    };
    let one = id(&s, "one");
    s.a1.engine.edit(&s.g, &one, "one, edited").unwrap();
    s.a1.engine.send(&s.g, "taken back", &[], None).unwrap();
    m1.backup_now(&mut s.a1.engine).unwrap();
    let gone = id(&s, "taken back");
    s.a1.engine.remove(&s.g, &gone).unwrap();
    m1.backup_now(&mut s.a1.engine).unwrap();
    s.a1.wake(&s.w.ds);
    a2.engine.sync().unwrap();
    a2.engine.send(&s.g, "from a2", &[], None).unwrap();
    let has = texts(&a2.engine, &s.g);
    assert!(has.contains(&"one".into()) && !has.contains(&"only a1".into()));
    Shared {
        s,
        m1,
        a2,
        m2,
        code: code.code.to_string(),
    }
}

impl Shared {
    fn assert_complete(&self) {
        self.assert_restores(&["from a2", "one, edited", "only a1", "two"]);
    }

    /// Every message a restore on a new device gives, by id.
    fn restored(&self, name: &str) -> Vec<StoredMessage> {
        let mut d = ready(&self.s.w, &self.s.keys, &self.s.alice, name);
        BackupManager::new(Box::new(self.s.server.client("alice")))
            .restore(&mut d.engine, &self.code)
            .unwrap();
        let mut all = d.engine.messages(&self.s.g);
        all.sort_by(|a, b| a.id.cmp(&b.id));
        all
    }

    fn assert_restores(&self, want: &[&str]) {
        let mut a3 = ready(&self.s.w, &self.s.keys, &self.s.alice, "a3");
        BackupManager::new(Box::new(self.s.server.client("alice")))
            .restore(&mut a3.engine, &self.code)
            .unwrap();
        let mut t = texts(&a3.engine, &self.s.g);
        t.sort();
        assert_eq!(t, want);
    }
}

#[test]
fn a_new_chain_keeps_what_only_another_device_had() {
    let mut x = shared();
    x.s.server.report_chunk_count("alice", 1000);
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1, "compacted");
    x.assert_complete();
    // a2's own older copies do not go over the newer ones later.
    let appends = x.s.server.state.lock().unwrap().appends;
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.state.lock().unwrap().appends, appends);
    x.s.a1.engine.sync().unwrap();
    x.m1.backup_now(&mut x.s.a1.engine).unwrap();
    x.assert_complete();
}

#[test]
fn a_new_chain_whose_compaction_failed_is_finished_later() {
    let mut x = shared();
    x.s.server.report_chunk_count("alice", 1000);
    x.s.server.state.lock().unwrap().fail_compact_once = true;
    assert!(x.m2.backup_now(&mut x.a2.engine).is_err());
    assert!(x.s.server.chunk_count("alice") > 1, "the old chunks stay");
    x.assert_complete();
    // A restart in between: the saved state finishes the job.
    let mut a2 = x.s.w.device(&x.s.alice, "a2", &x.s.keys);
    let mut m2 = BackupManager::new(Box::new(x.s.server.client("alice")));
    m2.backup_now(&mut a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1);
    x.assert_complete();
}

#[test]
fn a_delayed_listing_during_a_rewrite_keeps_both_chains_for_retry() {
    let mut x = shared();
    x.s.server.report_chunk_count("alice", 1000);
    x.s.server.state.lock().unwrap().fail_compact_once = true;
    assert!(x.m2.backup_now(&mut x.a2.engine).is_err());
    let before = x.s.server.chunk_count("alice");
    x.m2 = BackupManager::new(Box::new(x.s.server.client("alice")));
    x.s.server.state.lock().unwrap().lag_once = true;
    assert_eq!(x.m2.backup_now(&mut x.a2.engine), Err(BackupError::Failed));
    assert_eq!(x.s.server.chunk_count("alice"), before);
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1);
    x.assert_complete();
}

#[test]
fn a_new_chain_keeps_a_chunk_that_arrives_during_the_upload() {
    let mut x = shared();
    // The connection drops as a2 starts the new chain.
    x.s.server.report_chunk_count("alice", 1000);
    x.s.server.state.lock().unwrap().fail_append_after = Some(1);
    assert!(x.m2.backup_now(&mut x.a2.engine).is_err());
    assert_eq!(x.s.server.state.lock().unwrap().fail_append_after, None);
    // On the retry a1's chunk lands after a2 has read the old ones.
    x.s.server.report_chunk_count("alice", 3);
    x.s.a1.engine.send(&x.s.g, "late", &[], None).unwrap();
    let all = x.s.a1.engine.messages(&x.s.g);
    let id = &all.iter().find(|m| m.text == "only a1").unwrap().id;
    x.s.a1.engine.edit(&x.s.g, id, "only a1, edited").unwrap();
    x.m1.backup_now(&mut x.s.a1.engine).unwrap();
    x.s.server.hold_newest("alice");
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1, "compacted");
    let want = ["from a2", "late", "one, edited", "only a1, edited", "two"];
    x.assert_restores(&want);
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    x.assert_restores(&want);
}

#[test]
fn a_permanently_missing_position_keeps_the_old_chain_after_a_restart() {
    let mut x = shared();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    x.s.server.consume_position("alice");
    x.a2.engine.send(&x.s.g, "more", &[], None).unwrap();
    for _ in 0..2 {
        assert_eq!(x.m2.backup_now(&mut x.a2.engine), Err(BackupError::Corrupt));
        x.m2 = BackupManager::new(Box::new(x.s.server.client("alice")));
        x.m2.refresh(&mut x.a2.engine).unwrap();
    }
    assert!(x.s.server.chunk_count("alice") > 1);
}

#[test]
fn a_server_rollback_never_moves_the_writer_backwards() {
    let mut x = shared();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    x.s.server.roll_back_tail("alice");
    let before = x.s.server.chunk_count("alice");
    x.a2.engine.send(&x.s.g, "more", &[], None).unwrap();
    for _ in 0..2 {
        assert_eq!(x.m2.backup_now(&mut x.a2.engine), Err(BackupError::Corrupt));
        assert_eq!(x.s.server.chunk_count("alice"), before);
    }
}

#[test]
fn a_compacted_listing_is_retried_on_the_new_chain() {
    let mut x = shared();
    x.s.server.report_chunk_count("alice", 1000);
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1);
    // The first writer saw the fourth chunk listed just before compaction.
    x.s.server.state.lock().unwrap().stale_seq = Some(4);
    x.s.a1.engine.send(&x.s.g, "later", &[], None).unwrap();
    assert_eq!(
        x.m1.backup_now(&mut x.s.a1.engine),
        Err(BackupError::Failed)
    );
    x.m1.backup_now(&mut x.s.a1.engine).unwrap();
    x.assert_restores(&["from a2", "later", "one, edited", "only a1", "two"]);
}

#[test]
fn a_conflict_waits_for_the_competing_append_to_be_listed() {
    let mut x = shared();
    x.s.server.hold_newest("alice");
    x.s.server.state.lock().unwrap().delay_after_conflict = true;
    assert_eq!(x.m2.backup_now(&mut x.a2.engine), Err(BackupError::Failed));
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    x.assert_complete();
}

#[test]
fn an_unexpected_append_position_does_not_skip_the_other_writers_chunk() {
    let mut x = shared();
    // The last chunk holds a deletion that only the first device saw.
    // The service accepts a second append at the wrong position instead
    // of returning a conflict. Both chunks name the same parent.
    x.s.server.hold_newest("alice");
    x.s.server.state.lock().unwrap().ignore_expected_once = true;
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1);
    x.assert_complete();
    x.a2.engine.send(&x.s.g, "later", &[], None).unwrap();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    x.assert_restores(&["from a2", "later", "one, edited", "only a1", "two"]);
}

#[test]
fn a_missing_deletion_stops_a_rewrite_until_the_device_can_read_it() {
    let mut x = shared();
    let before = x.s.server.chunk_count("alice");
    // The last chunk holds the first device's deletion. Even repeated
    // missing responses must never let a stale writer erase that change.
    x.s.server.state.lock().unwrap().swap = Some((before as u64, 9999));
    for _ in 0..3 {
        assert_eq!(x.m2.backup_now(&mut x.a2.engine), Err(BackupError::Corrupt));
        assert_eq!(x.s.server.chunk_count("alice"), before);
    }
    x.s.server.state.lock().unwrap().swap = None;
    x.s.server.report_chunk_count("alice", 1000);
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1);
    x.assert_complete();
}

#[test]
fn compaction_waits_for_a_listed_chunk_that_cannot_be_downloaded() {
    let mut x = shared();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    x.s.server.report_chunk_count("alice", 1000);
    // The second chunk has history only the first device saw. List it
    // normally but return a missing chunk when the second device asks.
    x.s.server.state.lock().unwrap().swap = Some((2, 9999));
    x.a2.engine.send(&x.s.g, "three", &[], None).unwrap();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert!(x.s.server.chunk_count("alice") > 1);
    x.s.server.state.lock().unwrap().swap = None;
    x.a2.engine.send(&x.s.g, "four", &[], None).unwrap();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1);
    x.assert_restores(&["four", "from a2", "one, edited", "only a1", "three", "two"]);
}

#[test]
fn a_download_limit_delays_a_new_chain_but_not_the_backup() {
    let mut x = shared();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    x.s.server.report_chunk_count("alice", 1000);
    let mut want: Vec<String> = ["from a2", "one, edited", "only a1", "two"]
        .map(String::from)
        .to_vec();
    let mut runs = 0;
    let mut before = 0;
    // Every run adds a chunk, so fewer than before means compacted.
    while x.s.server.chunk_count("alice") >= before {
        assert!(runs < 9, "no progress");
        before = x.s.server.chunk_count("alice");
        let news = format!("news {runs}");
        x.a2.engine.send(&x.s.g, &news, &[], None).unwrap();
        want.push(news);
        want.sort();
        // Each run reads on where the last one stopped.
        x.s.server.state.lock().unwrap().download_budget = Some(2);
        let r = x.m2.backup_now(&mut x.a2.engine);
        assert!(matches!(r, Ok(()) | Err(BackupError::RateLimited)), "{r:?}");
        x.s.server.state.lock().unwrap().download_budget = None;
        x.assert_restores(&want.iter().map(String::as_str).collect::<Vec<_>>());
        runs += 1;
    }
    assert!(runs > 1, "the limit was reached");
}

#[test]
fn a_new_chain_keeps_the_last_edit_whatever_the_clocks_say() {
    let mut x = shared();
    let all = x.s.a1.engine.messages(&x.s.g);
    let id = all
        .iter()
        .find(|m| m.text == "one, edited")
        .unwrap()
        .id
        .clone();
    x.s.w.clock.advance(60_000); // a1's clock is ahead.
    x.s.a1.engine.edit(&x.s.g, &id, "one by a1").unwrap();
    x.m1.backup_now(&mut x.s.a1.engine).unwrap();
    x.s.w.clock.advance(-50_000);
    x.a2.engine.sync().unwrap();
    x.a2.engine.edit(&x.s.g, &id, "one by a2").unwrap();
    x.s.server.report_chunk_count("alice", 1000);
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    assert_eq!(x.s.server.chunk_count("alice"), 1, "compacted");
    x.assert_restores(&["from a2", "one by a2", "only a1", "two"]);
}

#[test]
fn a_new_chain_of_several_chunks_continues_after_a_restart() {
    let mut x = shared();
    // Long messages, so that the history needs more than one chunk.
    for i in 0..100 {
        let text = format!("{i:03} {}", "x".repeat(9_990));
        x.s.a1.engine.send(&x.s.g, &text, &[], None).unwrap();
    }
    x.m1.backup_now(&mut x.s.a1.engine).unwrap();
    x.a2.engine.sync().unwrap();
    x.m2.backup_now(&mut x.a2.engine).unwrap();
    let mut want = x.restored("a3");
    x.a2.engine.send(&x.s.g, "last", &[], None).unwrap();
    want.extend(
        x.a2.engine
            .messages(&x.s.g)
            .into_iter()
            .filter(|m| m.text == "last"),
    );
    want.sort_by(|a, b| a.id.cmp(&b.id));

    // "last" goes into the old chain and one chunk into the new one, then
    // the connection drops.
    let old = x.s.server.chunk_count("alice") + 1;
    x.s.server.report_chunk_count("alice", 1000);
    x.s.server.state.lock().unwrap().fail_append_after = Some(2);
    assert!(x.m2.backup_now(&mut x.a2.engine).is_err());
    assert_eq!(x.s.server.state.lock().unwrap().fail_append_after, None);
    assert_eq!(x.s.server.chunk_count("alice"), old + 1);
    assert_eq!(x.restored("a4"), want, "nothing is missing meanwhile");

    // After a restart the device uploads only the rest.
    let before = x.s.server.state.lock().unwrap().appends as usize;
    let mut a2 = x.s.w.device(&x.s.alice, "a2", &x.s.keys);
    let mut m2 = BackupManager::new(Box::new(x.s.server.client("alice")));
    m2.backup_now(&mut a2.engine).unwrap();
    let rest = x.s.server.state.lock().unwrap().appends as usize - before;
    assert!(rest >= 1, "the new chain needs more than one chunk");
    assert_eq!(x.s.server.chunk_count("alice"), 1 + rest, "compacted");
    assert_eq!(x.restored("a5"), want);
}
