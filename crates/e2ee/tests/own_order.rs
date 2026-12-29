//! Two devices of one person change the same message: every device must end
//! with the state the delivery log's order gives.

mod support;

use client_e2ee::records::{ConversationKind, StoredMessage};
use client_e2ee::{Engine, EngineStatus};
use support::*;

fn ready(w: &World, keys: &StateKeyFactory, user: &User, name: &str) -> Device {
    let mut d = w.device(user, name, keys);
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    d
}

fn message(e: &Engine, g: &str, id: &str) -> StoredMessage {
    e.messages(g).into_iter().find(|m| m.id == id).unwrap()
}

/// Alice's two devices and Bob's, in one DM with one message by Alice.
fn world(keys: &StateKeyFactory) -> (World, User, Device, Device, Device, String, String) {
    let w = World::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a1 = ready(&w, keys, &alice, "a1");
    let mut a2 = ready(&w, keys, &alice, "a2");
    let mut b = ready(&w, keys, &bob, "b1");
    let g = a1
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    a1.engine.sync().unwrap();
    a2.engine.sync().unwrap();
    let id = a1.engine.send(&g, "original", &[], None).unwrap();
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
        assert_eq!(message(&d.engine, &g, &id).text, "original");
    }
    (w, alice, a1, a2, b, g, id)
}

#[test]
fn the_last_edit_in_the_log_wins_on_the_device_that_sent_it() {
    let (_w, _, mut a1, mut a2, mut b, g, id) = world(&StateKeyFactory::new());
    a2.engine.edit(&g, &id, "first, from a2").unwrap();
    // a1 has not read a2's edit yet.
    a1.engine.edit(&g, &id, "second, from a1").unwrap();
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
    }
    assert_eq!(message(&b.engine, &g, &id).text, "second, from a1");
    assert_eq!(message(&a2.engine, &g, &id).text, "second, from a1");
    assert_eq!(message(&a1.engine, &g, &id).text, "second, from a1");
}

/// a2's edit is in the log before a1's, but a1 reads it only after sending.
fn send_before_reading(keys: &StateKeyFactory) -> (World, User, Device, Device, String, String) {
    let (w, alice, mut a1, mut a2, _b, g, id) = world(keys);
    a2.engine.edit(&g, &id, "first, from a2").unwrap();
    w.ds.stale_log_once("alice");
    a1.engine.edit(&g, &id, "second, from a1").unwrap();
    assert_eq!(message(&a1.engine, &g, &id).text, "second, from a1");
    (w, alice, a1, a2, g, id)
}

#[test]
fn an_earlier_edit_read_after_sending_does_not_replace_the_later_one() {
    let (_w, _, mut a1, mut a2, g, id) = send_before_reading(&StateKeyFactory::new());
    a1.engine.sync().unwrap();
    a2.engine.sync().unwrap();
    assert_eq!(message(&a2.engine, &g, &id).text, "second, from a1");
    assert_eq!(message(&a1.engine, &g, &id).text, "second, from a1");
}

#[test]
fn a_sent_edit_keeps_its_place_in_the_log_across_a_restart() {
    let keys = StateKeyFactory::new();
    let (w, alice, a1, _a2, g, id) = send_before_reading(&keys);
    drop(a1);
    let mut a1 = w.device(&alice, "a1", &keys);
    a1.engine.sync().unwrap();
    assert_eq!(message(&a1.engine, &g, &id).text, "second, from a1");
}

#[test]
fn an_edit_whose_answer_was_lost_applies_where_the_log_has_it() {
    let (w, _, mut a1, mut a2, mut b, g, id) = world(&StateKeyFactory::new());
    a2.engine.edit(&g, &id, "first, from a2").unwrap();
    w.ds.lose_next_answer("e2ee/groups/:g/messages");
    a1.engine.edit(&g, &id, "second, from a1").unwrap();
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
        assert_eq!(message(&d.engine, &g, &id).text, "second, from a1");
    }
}

#[test]
fn unsent_edits_stay_on_top_of_what_the_log_brings() {
    let (w, _, mut a1, mut a2, mut b, g, id) = world(&StateKeyFactory::new());
    w.ds.state.lock().unwrap().sends_offline = true;
    a1.engine.edit(&g, &id, "one, from a1").unwrap();
    w.clock.advance(1);
    a1.engine.edit(&g, &id, "two, from a1").unwrap();
    w.ds.state.lock().unwrap().sends_offline = false;
    a2.engine.edit(&g, &id, "from a2").unwrap();
    for _ in 0..2 {
        for d in [&mut a1, &mut a2, &mut b] {
            d.engine.sync().unwrap();
        }
        assert_eq!(message(&a1.engine, &g, &id).text, "two, from a1");
        w.clock.advance(120_000);
    }
    assert_eq!(message(&a2.engine, &g, &id).text, "two, from a1");
    assert_eq!(message(&b.engine, &g, &id).text, "two, from a1");
}

#[test]
fn the_last_reaction_in_the_log_wins_on_the_device_that_sent_it() {
    let (_w, _, mut a1, mut a2, mut b, g, id) = world(&StateKeyFactory::new());
    a1.engine.react(&g, &id, "🔥", true).unwrap();
    a2.engine.sync().unwrap();
    a2.engine.react(&g, &id, "🔥", false).unwrap();
    // a1 has not read a2's removal yet.
    a1.engine.react(&g, &id, "🔥", true).unwrap();
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
    }
    let on = |d: &Device| message(&d.engine, &g, &id).reactions.contains_key("🔥");
    assert!(on(&b) && on(&a2));
    assert!(on(&a1));
}

/// What a reader sees of a message.
fn shown(d: &Device, g: &str, id: &str) -> impl PartialEq + std::fmt::Debug + use<> {
    let m = message(&d.engine, g, id);
    let attachments = m.attachments.len();
    (
        m.text,
        m.mentions,
        attachments,
        m.edited_at,
        m.deleted,
        m.reactions,
    )
}

#[test]
fn a_refused_edit_does_not_hide_an_earlier_accepted_one() {
    let keys = StateKeyFactory::new();
    let (w, alice, mut a1, mut a2, mut b, g, id) = world(&keys);
    a2.engine.edit(&g, &id, "accepted, from a2").unwrap();
    // a1 reads a2's edit while sending its own, which is then refused.
    w.ds.state.lock().unwrap().fail_once.insert(
        "e2ee/groups/:g/messages".into(),
        err(400, "E2EE_BAD_REQUEST"),
    );
    let _ = a1.engine.edit(&g, &id, "refused, from a1");
    assert!(w.ds.state.lock().unwrap().fail_once.is_empty());
    assert_eq!(message(&a1.engine, &g, &id).text, "accepted, from a2");
    drop(a1);
    let mut a1 = w.device(&alice, "a1", &keys);
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
        assert_eq!(message(&d.engine, &g, &id).text, "accepted, from a2");
    }
}

#[test]
fn a_delete_after_an_unread_edit_ends_the_same_everywhere() {
    let (_w, _, mut a1, mut a2, mut b, g, id) = world(&StateKeyFactory::new());
    a2.engine.edit(&g, &id, "first, from a2").unwrap();
    // a1 has not read a2's edit yet.
    a1.engine.remove(&g, &id).unwrap();
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
    }
    let m = message(&a1.engine, &g, &id);
    assert!(m.deleted && m.text.is_empty());
    assert_eq!(shown(&a1, &g, &id), shown(&b, &g, &id));
    assert_eq!(shown(&a2, &g, &id), shown(&b, &g, &id));
}

#[test]
fn reactions_from_two_people_are_listed_in_log_order() {
    let (_w, _, mut a1, mut a2, mut b, g, id) = world(&StateKeyFactory::new());
    b.engine.react(&g, &id, "🔥", true).unwrap();
    // a1 has not read bob's reaction yet.
    a1.engine.react(&g, &id, "🔥", true).unwrap();
    for d in [&mut a1, &mut a2, &mut b] {
        d.engine.sync().unwrap();
    }
    assert_eq!(message(&a2.engine, &g, &id).reactions["🔥"].len(), 2);
    assert_eq!(shown(&a1, &g, &id), shown(&a2, &g, &id));
}
