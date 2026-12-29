//! The service refuses a change: the device that made it must show what
//! everyone else shows.

mod support;

use client_e2ee::Engine;
use client_e2ee::records::{ConversationKind, StoredMessage};
use client_e2ee::store::{Batch, E2eeStore};
use support::*;

fn message(e: &Engine, g: &str, id: &str) -> StoredMessage {
    e.messages(g).into_iter().find(|m| m.id == id).unwrap()
}

fn world() -> (World, Device, Device, String, String) {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let mut a = w.device(&w.user("alice"), "a1", &keys);
    a.engine.enroll().unwrap();
    let mut b = w.device(&w.user("bob"), "b1", &keys);
    b.engine.enroll().unwrap();
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    let id = a.engine.send(&g, "original", &[], None).unwrap();
    a.engine.sync().unwrap();
    b.engine.sync().unwrap();
    (w, a, b, g, id)
}

fn refuse_next(w: &World) {
    w.ds.state.lock().unwrap().fail_once.insert(
        "e2ee/groups/:g/messages".into(),
        err(400, "E2EE_BAD_REQUEST"),
    );
}

#[test]
fn a_refused_edit_is_undone() {
    let (w, mut a, mut b, g, id) = world();
    refuse_next(&w);
    let _ = a.engine.edit(&g, &id, "never accepted");
    assert!(w.ds.state.lock().unwrap().fail_once.is_empty());
    a.engine.sync().unwrap();
    b.engine.sync().unwrap();
    assert_eq!(message(&b.engine, &g, &id).text, "original");
    assert_eq!(message(&a.engine, &g, &id).text, "original");
}

#[test]
fn an_edit_over_the_text_limit_fails_and_changes_nothing() {
    let (_w, mut a, mut b, g, id) = world();
    assert!(a.engine.edit(&g, &id, &"x".repeat(400_000)).is_err());
    assert_eq!(message(&a.engine, &g, &id).text, "original");
    a.engine.sync().unwrap();
    b.engine.sync().unwrap();
    assert_eq!(message(&a.engine, &g, &id).text, "original");
    assert_eq!(message(&b.engine, &g, &id).text, "original");
}

#[test]
fn a_refused_delete_is_undone() {
    let (w, mut a, mut b, g, id) = world();
    refuse_next(&w);
    let _ = a.engine.remove(&g, &id);
    a.engine.sync().unwrap();
    b.engine.sync().unwrap();
    assert!(!message(&b.engine, &g, &id).deleted);
    assert!(!message(&a.engine, &g, &id).deleted);
}

#[test]
fn a_refused_reaction_is_undone() {
    let (w, mut a, mut b, g, id) = world();
    refuse_next(&w);
    let _ = a.engine.react(&g, &id, "+1", true);
    a.engine.sync().unwrap();
    b.engine.sync().unwrap();
    assert!(message(&b.engine, &g, &id).reactions.is_empty());
    assert!(message(&a.engine, &g, &id).reactions.is_empty());
}

#[test]
fn a_refused_edit_leaves_the_changes_around_it() {
    let (w, mut a, mut b, g, id) = world();
    w.ds.state.lock().unwrap().sends_offline = true;
    a.engine.edit(&g, &id, "refused").unwrap();
    w.clock.advance(1);
    a.engine.react(&g, &id, "+1", true).unwrap();
    b.engine.sync().unwrap();
    w.ds.state.lock().unwrap().sends_offline = false;
    b.engine.react(&g, &id, "eyes", true).unwrap();
    refuse_next(&w);
    for _ in 0..2 {
        w.clock.advance(120_000);
        a.engine.sync().unwrap();
        b.engine.sync().unwrap();
    }
    let (ours, theirs) = (message(&a.engine, &g, &id), message(&b.engine, &g, &id));
    assert_eq!(theirs.text, "original");
    assert_eq!(theirs.reactions.len(), 2);
    assert_eq!(ours.text, theirs.text);
    assert_eq!(ours.reactions, theirs.reactions);
}

/// The device restarts while its change awaits an answer: the snapshot the
/// restore needs must have survived the checkpoint.
#[test]
fn a_refused_edit_after_a_restart_restores_the_accepted_edit() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut a1 = w.device(&alice, "a1", &keys);
    a1.engine.enroll().unwrap();
    let mut a2 = w.device(&alice, "a2", &keys);
    a2.engine.enroll().unwrap();
    let mut b = w.device(&w.user("bob"), "b1", &keys);
    b.engine.enroll().unwrap();
    let g = a1
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    a1.engine.sync().unwrap();
    a2.engine.sync().unwrap();
    let id = a1.engine.send(&g, "original", &[], None).unwrap();
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
    }
    // a2's edit is accepted into the log; a1 has not read it yet.
    a2.engine.edit(&g, &id, "accepted, from a2").unwrap();
    // a1 queues its own edit while the network is down, then reads the log:
    // a2's text applies under it and the snapshot is taken and persisted.
    w.ds.state.lock().unwrap().sends_offline = true;
    a1.engine.edit(&g, &id, "refused, from a1").unwrap();
    a1.engine.sync().unwrap();
    assert_eq!(message(&a1.engine, &g, &id).text, "refused, from a1");
    // a1 restarts while the change still awaits an answer.
    let path = a1.path.clone();
    drop(a1);
    let mut a1 = w.device(&alice, "a1", &keys);
    assert_eq!(message(&a1.engine, &g, &id).text, "refused, from a1");
    // The retry is terminally refused: the accepted edit must come back.
    w.ds.state.lock().unwrap().sends_offline = false;
    refuse_next(&w);
    w.clock.advance(120_000);
    a1.engine.sync().unwrap();
    assert!(w.ds.state.lock().unwrap().fail_once.is_empty());
    b.engine.sync().unwrap();
    assert_eq!(message(&b.engine, &g, &id).text, "accepted, from a2");
    assert_eq!(message(&a1.engine, &g, &id).text, "accepted, from a2");
    // Nothing pending remains in the record.
    drop(a1);
    let store = E2eeStore::open(&path, keys.key("alice")).unwrap();
    let record = store.groups().unwrap().into_iter().next().unwrap();
    assert!(record.settled.is_empty());
    assert!(record.sent_changes.is_empty());
    assert!(store.outbox().unwrap().is_empty());
}

/// A record written by a build without the `settled` field has no snapshot
/// for a change that was already queued then. If its first send after the
/// upgrade is refused, the device keeps showing its old optimism — the value
/// to restore was never recorded. A documented migration limit, not a repair
/// this test could ask for; the log's next entry for the message resolves it.
#[test]
fn a_change_queued_before_the_upgrade_keeps_its_optimism_when_refused() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut a = w.device(&alice, "a1", &keys);
    a.engine.enroll().unwrap();
    let mut b = w.device(&w.user("bob"), "b1", &keys);
    b.engine.enroll().unwrap();
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    let id = a.engine.send(&g, "original", &[], None).unwrap();
    a.engine.sync().unwrap();
    b.engine.sync().unwrap();
    // The edit is queued while the network is down, then the device stops.
    w.ds.state.lock().unwrap().sends_offline = true;
    a.engine.edit(&g, &id, "queued before the upgrade").unwrap();
    let path = a.path.clone();
    drop(a);
    // The old build wrote this record: the newer fields were not there.
    let mut store = E2eeStore::open(&path, keys.key("alice")).unwrap();
    let mut groups = store.groups().unwrap();
    for record in &mut groups {
        record.settled.clear();
        record.sent_changes.clear();
    }
    let expected_version = Some(store.state_version().unwrap());
    store
        .write_batch(&Batch {
            expected_version,
            groups,
            ..Batch::default()
        })
        .unwrap();
    drop(store);
    // The upgraded build starts, retries, and the service refuses the edit.
    let mut a = w.device(&alice, "a1", &keys);
    w.ds.state.lock().unwrap().sends_offline = false;
    refuse_next(&w);
    w.clock.advance(120_000);
    a.engine.sync().unwrap();
    assert!(w.ds.state.lock().unwrap().fail_once.is_empty());
    b.engine.sync().unwrap();
    // Everyone else shows the log's text; without a snapshot the upgraded
    // device cannot take its optimism back, and nothing queued remains.
    assert_eq!(message(&b.engine, &g, &id).text, "original");
    assert_eq!(
        message(&a.engine, &g, &id).text,
        "queued before the upgrade"
    );
    drop(a);
    let store = E2eeStore::open(&path, keys.key("alice")).unwrap();
    assert!(store.outbox().unwrap().is_empty());
}
