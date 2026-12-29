//! Random steps and faults on up to three devices that share one backup.
//! After every backup, a restore must give each message at least as new as
//! the devices that backed up had it.
//!
//! `E2EE_RANDOM_SEED` runs one seed. `E2EE_RANDOM_RUNS` sets how many run,
//! starting at `E2EE_RANDOM_FROM`; use `--release` for a long run.
//! A failure prints the seed and every step.

mod support;

use client_e2ee::EngineStatus;
use client_e2ee::api::{ApiError, ApiResult};
use client_e2ee::backup::BackupManager;
use client_e2ee::backup::api::*;
use client_e2ee::backup::chain::{LinkMode, link_chunk};
use client_e2ee::backup::crypto::{derive_chunk_key, open_envelope};
use client_e2ee::backup::format::{BackupHistory, decode_segment, merge_segments};
use client_e2ee::backup::recovery::parse_recovery_code;
use client_e2ee::records::{ConversationKind, GroupStatus, MessageKind, StoredMessage};
use client_mls::codec::unb64;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use support::backup::{BackupServer, FakeBackupApi};
use support::*;

const STEPS: usize = 40;
const DELETED: &str = "<deleted>";

/// SplitMix64, so a seed gives the same steps on every platform.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
}

enum Fault {
    /// The append never reaches the server.
    Fails,
    /// The append is stored, but its answer is lost.
    AnswerLost,
    /// Something else happens just before the append.
    Meanwhile(Box<dyn FnOnce() + Send>),
}

#[derive(Default)]
struct Plan {
    /// A fault for the append after this many others.
    append: Option<(usize, Fault)>,
    compact_fails: bool,
    happened: bool,
    appends: u32,
    compacts: u32,
}

type SharedPlan = Arc<Mutex<Plan>>;

/// The backup service with one planned fault.
struct Faulty {
    inner: FakeBackupApi,
    plan: SharedPlan,
}

fn offline() -> ApiError {
    ApiError::new(0, None, "offline")
}

impl E2eeBackupApi for Faulty {
    fn get_status(&self) -> ApiResult<ApiBackupStatus> {
        self.inner.get_status()
    }

    fn get_backup(&self, id: &str) -> ApiResult<ApiBackup> {
        self.inner.get_backup(id)
    }

    fn create_backup(&self, id: &str, envelope: &str, device: &str) -> ApiResult<ApiBackup> {
        self.inner.create_backup(id, envelope, device)
    }

    fn activate(&self, id: &str, device: &str) -> ApiResult<ApiBackup> {
        self.inner.activate(id, device)
    }

    fn append_chunk(
        &self,
        id: &str,
        device: &str,
        data: &str,
        expected_seq: u64,
    ) -> ApiResult<ApiBackupChunk> {
        let fault = {
            let mut p = self.plan.lock().unwrap();
            p.appends += 1;
            match p.append.take() {
                Some((0, fault)) => {
                    p.happened = true;
                    Some(fault)
                }
                Some((n, fault)) => {
                    p.append = Some((n - 1, fault));
                    None
                }
                None => None,
            }
        };
        match fault {
            Some(Fault::Fails) => return Err(offline()),
            Some(Fault::AnswerLost) => {
                self.inner.append_chunk(id, device, data, expected_seq)?;
                return Err(offline());
            }
            Some(Fault::Meanwhile(run)) => run(),
            None => {}
        }
        self.inner.append_chunk(id, device, data, expected_seq)
    }

    fn list_chunks(&self, id: &str, after: u64, limit: u32) -> ApiResult<ApiBackupChunkPage> {
        self.inner.list_chunks(id, after, limit)
    }

    fn get_chunk(&self, id: &str, seq: u64) -> ApiResult<ApiBackupChunkData> {
        self.inner.get_chunk(id, seq)
    }

    fn compact(&self, id: &str, device: &str, through: u64) -> ApiResult<ApiBackup> {
        let mut p = self.plan.lock().unwrap();
        p.compacts += 1;
        if std::mem::take(&mut p.compact_fails) {
            p.happened = true;
            return Err(offline());
        }
        self.inner.compact(id, device, through)
    }

    fn delete_all(&self) -> ApiResult<()> {
        self.inner.delete_all()
    }
}

struct Member {
    name: String,
    d: Device,
    m: BackupManager,
    plan: SharedPlan,
}

impl Member {
    fn new(name: &str, d: Device, server: &BackupServer) -> Member {
        let plan = SharedPlan::default();
        let api = Faulty {
            inner: server.client("alice"),
            plan: plan.clone(),
        };
        Member {
            name: name.into(),
            d,
            m: BackupManager::new(Box::new(api)),
            plan,
        }
    }

    fn active(&self, g: &str) -> bool {
        let c = self.d.engine.conversation(g);
        c.is_some_and(|c| c.status == GroupStatus::Active)
    }
}

/// Every text a message had, oldest first; `DELETED` comes last.
type Truth = BTreeMap<String, Vec<String>>;
/// The version of each message that a restore must reach.
type Want = BTreeMap<String, usize>;

fn version(truth: &Truth, m: &StoredMessage) -> usize {
    if m.deleted {
        return usize::MAX;
    }
    let at = truth[&m.id].iter().position(|t| *t == m.text);
    at.unwrap_or_else(|| panic!("never written: {}", m.text))
}

fn readable(ms: Vec<StoredMessage>) -> impl Iterator<Item = StoredMessage> {
    ms.into_iter()
        .filter(|m| m.kind == MessageKind::Message && !m.undecryptable && !m.pending)
}

fn note(want: &mut Want, truth: &Truth, ms: Vec<StoredMessage>) {
    for m in readable(ms) {
        let w = want.entry(m.id.clone()).or_default();
        *w = (*w).max(version(truth, &m));
    }
}

/// What a restore gives now, read straight from the server's chain.
fn restored(server: &BackupServer, code: &str) -> BackupHistory {
    let api = server.client("alice");
    let b = api.get_status().unwrap().backup.unwrap();
    let id = b.backup_id.as_str();
    let secret = parse_recovery_code(code).unwrap();
    let key = derive_chunk_key(
        &open_envelope(&b.envelope, &secret, id, "alice").unwrap(),
        id,
    );
    let (mut segments, mut tip, mut after) = (vec![], None, 0);
    loop {
        let page = api.list_chunks(id, after, 500).unwrap();
        for item in &page.items {
            after = item.seq;
            let data = unb64(&api.get_chunk(id, after).unwrap().data, "chunk").unwrap();
            let (next, json) = link_chunk(&key, id, tip, &data, LinkMode::Restore)
                .unwrap()
                .expect("the chain restores");
            tip = Some(next);
            segments.push(decode_segment(&json).unwrap());
        }
        if page.next_after_seq.is_none() {
            return merge_segments(&segments);
        }
    }
}

fn check(server: &BackupServer, code: &str, want: &Want, truth: &Truth) {
    let history = restored(server, code);
    for (id, w) in want {
        let all = &truth[id];
        let m = history.messages.iter().find(|m| m.id == *id);
        let m = m.unwrap_or_else(|| panic!("lost {all:?}"));
        assert!(
            version(truth, m) >= *w,
            "went back to {:?} of {all:?}",
            m.text
        );
    }
}

type Tally = BTreeMap<&'static str, u32>;

fn run(seed: u64, sync_first: bool, log: &mut Vec<String>, tally: &mut Tally) {
    let mut rng = Rng(seed);
    let w = World::new();
    let keys = StateKeyFactory::new();
    let server = BackupServer::new(w.clock.clone());
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let ready = |user: &User, name: &str| {
        let mut d = w.device(user, name, &keys);
        d.engine.enroll().unwrap();
        assert_eq!(d.engine.status(), EngineStatus::Ready);
        d
    };
    let mut a1 = Member::new("a1", ready(&alice, "a1"), &server);
    let mut b = ready(&bob, "b1");
    let g =
        a1.d.engine
            .create_conversation(&["bob".into()], ConversationKind::Dm, None)
            .unwrap();
    let mut truth = Truth::new();
    let mut want = Want::new();
    let mut texts = 0;
    let mut text = || {
        texts += 1;
        format!("t{texts}")
    };
    let id = a1.d.engine.send(&g, "t0", &[], None).unwrap();
    truth.insert(id, vec!["t0".into()]);
    let code = a1.m.prepare_backup(&a1.d.engine).unwrap();
    a1.m.confirm_backup(&mut a1.d.engine, &code).unwrap();
    let code = code.code.to_string();
    note(&mut want, &truth, a1.d.engine.messages(&g));
    let mut members = vec![Arc::new(Mutex::new(a1))];
    let mut made = 1;
    // The server has a chunk that it does not list yet.
    let mut held = false;

    for step in 0..STEPS {
        w.clock.advance(1000 + rng.below(5000) as i64);
        let at = rng.below(members.len());
        let mut op = rng.below(17);
        if members.len() < 2 && step >= 4 {
            op = 16;
        }
        let member = members[at].clone();
        let mut x = member.lock().unwrap();
        let name = x.name.clone();
        let mut active = x.active(&g);
        // A restored device waits until an active one adds it, so it can
        // miss what happened in between.
        if !active && rng.below(3) == 0 {
            drop(x);
            for o in &members {
                let mut o = o.lock().unwrap();
                if o.active(&g) {
                    o.d.engine.sync().unwrap();
                    o.d.wake(&w.ds);
                }
            }
            x = member.lock().unwrap();
            x.d.engine.sync().unwrap();
            active = x.active(&g);
            log.push(format!("{step}: {name} waits to be added: {active}"));
        }
        match op {
            0 | 1 if active => {
                let t = text();
                log.push(format!("{step}: {name} sends {t}"));
                let id = x.d.engine.send(&g, &t, &[], None).unwrap();
                truth.insert(id, vec![t]);
            }
            2 => {
                let t = text();
                log.push(format!("{step}: bob sends {t}"));
                b.engine.sync().unwrap();
                let id = b.engine.send(&g, &t, &[], None).unwrap();
                truth.insert(id, vec![t]);
            }
            3..=5 if active => {
                x.d.engine.sync().unwrap();
                let mine: Vec<_> = readable(x.d.engine.messages(&g))
                    .filter(|m| m.sender_profile_id.as_deref() == Some("alice"))
                    .filter(|m| !m.deleted && !truth[&m.id].iter().any(|t| t == DELETED))
                    .collect();
                if mine.is_empty() {
                    continue;
                }
                let m = &mine[rng.below(mine.len())];
                let versions = truth.get_mut(&m.id).unwrap();
                if op == 5 {
                    log.push(format!("{step}: {name} deletes {:?}", m.text));
                    x.d.engine.remove(&g, &m.id).unwrap();
                    versions.push(DELETED.into());
                } else {
                    let t = text();
                    log.push(format!("{step}: {name} edits {:?} to {t}", m.text));
                    x.d.engine.edit(&g, &m.id, &t).unwrap();
                    versions.push(t);
                }
            }
            6 | 7 => {
                log.push(format!("{step}: {name} syncs"));
                x.d.engine.sync().unwrap();
            }
            8..=12 => {
                let mut what = vec![];
                if sync_first {
                    x.d.engine.sync().unwrap();
                }
                if rng.below(2) == 0 && active {
                    let t = text();
                    what.push(format!("sends {t}"));
                    let id = x.d.engine.send(&g, &t, &[], None).unwrap();
                    truth.insert(id, vec![t]);
                }
                if rng.below(2) == 0 {
                    server.report_chunk_count("alice", 1000);
                    what.push("at the chunk limit".into());
                }
                let nth = rng.below(3);
                let mut plan = Plan::default();
                let fault = match rng.below(8) {
                    0 => {
                        plan.append = Some((nth, Fault::Fails));
                        "append fails"
                    }
                    1 => {
                        plan.append = Some((nth, Fault::AnswerLost));
                        "answer lost"
                    }
                    2 => {
                        plan.compact_fails = true;
                        "compact fails"
                    }
                    3 | 4 if members.len() > 1 => {
                        let next = at + 1 + rng.below(members.len() - 1);
                        let other = members[next % members.len()].clone();
                        let run = move || {
                            let o = &mut *other.lock().unwrap();
                            if sync_first {
                                o.d.engine.sync().unwrap();
                            }
                            o.m.backup_now(&mut o.d.engine).unwrap();
                        };
                        plan.append = Some((nth, Fault::Meanwhile(Box::new(run))));
                        "another backup meanwhile"
                    }
                    5 if !held && server.chunk_count("alice") > 1 => {
                        what.push("newest chunk held back".into());
                        server.hold_newest("alice");
                        held = true;
                        *tally.entry("held back").or_default() += 1;
                        ""
                    }
                    _ => "",
                };
                *x.plan.lock().unwrap() = plan;
                let x = &mut *x;
                let r = x.m.backup_now(&mut x.d.engine);
                let done = std::mem::take(&mut *x.plan.lock().unwrap());
                if done.happened {
                    what.push(fault.into());
                    *tally.entry(fault).or_default() += 1;
                }
                if done.compacts > 0 {
                    *tally.entry("compact").or_default() += 1;
                }
                // The held chunk lands with the next append that arrives.
                let stopped = u32::from(done.happened && fault == "append fails");
                if done.appends > stopped {
                    held = false;
                }
                log.push(format!("{step}: {name} backs up {what:?}: {r:?}"));
                match r {
                    Ok(()) => note(&mut want, &truth, x.d.engine.messages(&g)),
                    Err(e) => assert!(done.happened, "{e:?}"),
                }
                if !held {
                    check(&server, &code, &want, &truth);
                }
            }
            13 | 14 => {
                log.push(format!("{step}: {name} restarts"));
                *x = Member::new(&name, w.device(&alice, &name, &keys), &server);
                *tally.entry("restart").or_default() += 1;
            }
            15 | 16 if !held && made < 6 => {
                // With three devices the new one takes this one's place, if
                // another can still add it to the group.
                let full = members.len() == 3;
                drop(x);
                let others = members.iter().enumerate().filter(|(i, _)| *i != at);
                if full
                    && !others
                        .into_iter()
                        .any(|(_, o)| o.lock().unwrap().active(&g))
                {
                    continue;
                }
                made += 1;
                let new = format!("a{made}");
                let mut n = Member::new(&new, ready(&alice, &new), &server);
                n.m.restore(&mut n.d.engine, &code).unwrap();
                let n = Arc::new(Mutex::new(n));
                if full {
                    log.push(format!("{step}: {new} restores, {name} is gone"));
                    members[at] = n;
                } else {
                    log.push(format!("{step}: {new} restores"));
                    members.push(n);
                }
            }
            _ => {}
        }
    }
    log.push("end: all sync and back up twice".into());
    for round in 0..2 {
        for x in &members {
            let x = &mut *x.lock().unwrap();
            x.d.engine.sync().unwrap();
            x.d.wake(&w.ds);
            x.d.engine.sync().unwrap();
            if !x.active(&g) {
                continue;
            }
            let id = x.d.engine.send(&g, "end", &[], None).unwrap();
            truth.insert(id, vec!["end".into()]);
            x.m.backup_now(&mut x.d.engine).unwrap();
            note(&mut want, &truth, x.d.engine.messages(&g));
            // In the first round a device that was behind may not have had
            // its turn yet.
            if round == 1 {
                check(&server, &code, &want, &truth);
            }
        }
    }
}

fn setting(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|v| v.parse().unwrap())
}

fn run_seeds(sync_first: bool) {
    let one = setting("E2EE_RANDOM_SEED");
    let runs = setting("E2EE_RANDOM_RUNS");
    let from = one.or(setting("E2EE_RANDOM_FROM")).unwrap_or(1);
    let count = one.map_or(runs.unwrap_or(4), |_| 1);
    let mut tally = Tally::new();
    let mut failed = vec![];
    for seed in from..from.saturating_add(count) {
        let mut log = vec![];
        let r = catch_unwind(AssertUnwindSafe(|| {
            run(seed, sync_first, &mut log, &mut tally);
        }));
        if r.is_err() {
            println!("seed {seed} failed:\n{}", log.join("\n"));
            failed.push(seed);
        }
    }
    println!("{tally:?}");
    println!("{} of {count} seeds failed: {failed:?}", failed.len());
    assert!(failed.is_empty());
    if one.is_none() && runs.is_none() {
        // A fault that never happened would make this test prove nothing.
        for k in [
            "append fails",
            "answer lost",
            "compact fails",
            "another backup meanwhile",
            "held back",
            "compact",
            "restart",
        ] {
            assert!(tally.contains_key(k), "no {k}");
        }
    }
}

#[test]
fn a_restore_gives_what_synced_devices_backed_up() {
    run_seeds(true);
}

/// A device that is behind can still upload its older copy over a newer one.
/// Of seeds 1 to 72, three fail for this reason. They also failed before a
/// new chain kept the history of other devices:
///
/// - 3 and 38: a deleted message comes back.
/// - 51: an edited message goes back to its older text.
#[test]
#[ignore = "some seeds fail: a device that is behind uploads older copies"]
fn a_restore_gives_what_devices_that_may_be_behind_backed_up() {
    run_seeds(false);
}
