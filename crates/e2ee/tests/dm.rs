//! Direct messages against the in-memory delivery service, ported from the
//! web's `engine.dm.test.ts`: invitations found before a second DM is
//! created, the peer kept after a leave, restart, and one current session
//! on both sides when both start a DM at once.

mod support;

use client_e2ee::api::ApiError;
use client_e2ee::records::{ConversationKind, GroupStatus, MessageKind};
use client_e2ee::{Engine, EngineStatus};
use support::*;

fn settle(w: &World, devices: &mut [&mut Device]) {
    for _ in 0..40 {
        let before = w.ds.writes();
        for d in devices.iter_mut() {
            d.wake(&w.ds);
            if d.engine.status() == EngineStatus::Ready {
                d.engine.sync().unwrap();
            }
        }
        let next = devices.iter().filter_map(|d| d.engine.next_due()).min();
        if w.ds.writes() == before && next.is_none() {
            return;
        }
        if let Some(at) = next {
            let now = w.clock.now();
            if at > now {
                w.clock.advance(at - now);
            }
        }
    }
    panic!("the world did not settle");
}

fn ready(w: &World, keys: &StateKeyFactory, user: &User, name: &str) -> Device {
    let mut d = w.device(user, name, keys);
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    d
}

fn texts(e: &Engine, g: &str) -> Vec<String> {
    e.messages(g)
        .into_iter()
        .filter(|m| m.kind == MessageKind::Message && !m.deleted)
        .map(|m| m.text)
        .collect()
}

fn dm(e: &mut Engine, peer: &str) -> String {
    e.create_conversation(&[peer.to_string()], ConversationKind::Dm, None)
        .unwrap()
}

#[test]
fn an_invitation_is_found_before_a_second_dm_and_the_peer_outlives_a_leave() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let old = dm(&mut b.engine, "alice");
    // Not settled: alice has not seen bob's invitation, and finds it first.
    assert_eq!(dm(&mut a.engine, "bob"), old);
    settle(&w, &mut [&mut a, &mut b]);
    a.engine.send(&old, "keep this history", &[], None).unwrap();
    settle(&w, &mut [&mut a, &mut b]);
    b.engine.leave(&old).unwrap();
    settle(&w, &mut [&mut a, &mut b]);
    // The DM can no longer reach bob, but it is still bob's DM.
    assert_eq!(a.engine.find_dm("bob"), None);
    assert!(!a.engine.is_usable_dm(&old));
    assert_eq!(a.engine.dm_peer(&old).as_deref(), Some("bob"));
    assert_eq!(
        a.engine.conversation(&old).unwrap().dm_peer.as_deref(),
        Some("bob")
    );
    let fresh = a.engine.restart(&old).unwrap();
    assert_ne!(fresh, old);
    settle(&w, &mut [&mut a, &mut b]);
    assert_eq!(a.engine.find_dm("bob"), Some(fresh.clone()));
    assert_eq!(b.engine.find_dm("alice"), Some(fresh.clone()));
    assert_eq!(texts(&a.engine, &old), ["keep this history"]);
    assert_eq!(texts(&b.engine, &old), ["keep this history"]);
    assert_eq!(a.engine.conversations().len(), 2);
    // One list entry for the pair, the new session current.
    let threads = a.engine.conversation_threads();
    assert_eq!(threads.len(), 1);
    assert_eq!(threads[0].key, "dm:bob");
    assert_eq!(threads[0].current.g, fresh);
    assert_eq!(threads[0].sessions.len(), 2);
}

#[test]
fn dms_started_at_once_settle_on_one_session_on_both_sides() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let ga = dm(&mut a.engine, "bob");
    // Bob cannot see alice's invitation yet, so he starts his own.
    w.ds.state.lock().unwrap().fail_once.insert(
        "e2ee/devices/:key/welcomes".into(),
        ApiError::new(0, None, "offline"),
    );
    let gb = dm(&mut b.engine, "alice");
    assert_ne!(ga, gb);
    settle(&w, &mut [&mut a, &mut b]);
    for e in [&a.engine, &b.engine] {
        for g in [&ga, &gb] {
            assert_eq!(
                e.conversation(g).map(|c| c.status),
                Some(GroupStatus::Active)
            );
        }
    }
    // Both pick the same session: the web's rule, the smallest group id.
    let current = ga.clone().min(gb.clone());
    assert_eq!(a.engine.find_dm("bob"), Some(current.clone()));
    assert_eq!(b.engine.find_dm("alice"), Some(current.clone()));
    assert_eq!(dm(&mut a.engine, "bob"), current);
    // Whoever writes next writes there, and the other reads it there.
    let to = a.engine.find_dm("bob").unwrap();
    a.engine.send(&to, "one chat", &[], None).unwrap();
    b.engine.sync().unwrap();
    assert_eq!(texts(&b.engine, &current), ["one chat"]);
    for e in [&a.engine, &b.engine] {
        let threads = e.conversation_threads();
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].current.g, current);
    }
}
