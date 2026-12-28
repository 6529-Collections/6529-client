//! The service refuses a change: the device that made it must show what
//! everyone else shows.

mod support;

use client_e2ee::Engine;
use client_e2ee::records::{ConversationKind, StoredMessage};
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
fn an_edit_too_large_for_the_service_is_undone() {
    let (_w, mut a, mut b, g, id) = world();
    let _ = a.engine.edit(&g, &id, &"x".repeat(400_000));
    a.engine.sync().unwrap();
    b.engine.sync().unwrap();
    assert_eq!(message(&b.engine, &g, &id).text, "original");
    assert_eq!(message(&a.engine, &g, &id).text.len(), "original".len());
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
