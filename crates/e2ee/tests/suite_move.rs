//! D172 (plan C+): a device whose host moves to 0x004E keeps its history.
//! The device key, MLS state, outbox and backup state go; conversations and
//! messages stay, read-only (`superseded`); enrolling again takes one
//! prompt and a version-2 grant; `restart` continues each conversation on
//! the new suite once, skipping people who cannot be reached there yet.

mod support;

use client_e2ee::records::{
    ConversationKind, E2EE_CIPHERSUITE_AES128, E2EE_CIPHERSUITE_AES256, GroupStatus, MessageKind,
};
use client_e2ee::suite::Upgrade;
use client_e2ee::{Engine, EngineStatus};
use std::sync::atomic::Ordering;
use support::*;

const OLD: u16 = E2EE_CIPHERSUITE_AES128;
const NEW: u16 = E2EE_CIPHERSUITE_AES256;

fn ready_on(w: &World, keys: &StateKeyFactory, user: &User, name: &str, suite: u16) -> Device {
    let mut d = w.device_on(user, name, keys, suite);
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

fn sync_all(devices: &mut [&mut Device]) {
    for _ in 0..3 {
        for d in devices.iter_mut() {
            if d.engine.status() == EngineStatus::Ready {
                d.engine.sync().unwrap();
            }
        }
    }
}

#[test]
fn a_suite_move_keeps_history_and_restart_continues_it() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob, carol) = (w.user("alice"), w.user("bob"), w.user("carol"));
    let mut a = ready_on(&w, &keys, &alice, "a1", OLD);
    let mut b = ready_on(&w, &keys, &bob, "b1", OLD);
    let mut c = ready_on(&w, &keys, &carol, "c1", OLD);
    let dm = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    a.engine.send(&dm, "an old DM", &[], None).unwrap();
    let team = a
        .engine
        .create_conversation(
            &["bob".into(), "carol".into()],
            ConversationKind::Group,
            Some("team"),
        )
        .unwrap();
    a.engine.send(&team, "an old group", &[], None).unwrap();
    sync_all(&mut [&mut a, &mut b, &mut c]);
    assert_eq!(texts(&b.engine, &team), ["an old group"]);
    // One message never leaves: it stays in the outbox.
    w.ds.state.lock().unwrap().sends_offline = true;
    a.engine.send(&dm, "never sent", &[], None).unwrap();
    assert!(
        a.engine
            .messages(&dm)
            .iter()
            .any(|m| m.text == "never sent" && m.pending)
    );
    w.ds.state.lock().unwrap().sends_offline = false;
    a.engine.mark_read(&team).unwrap();
    let old_key = a.engine.device_key().unwrap().to_string();

    // Alice's host moves to 0x004E: the same store opens under the new suite.
    drop(a);
    let mut a = w.device_on(&alice, "a1", &keys, NEW);
    assert_eq!(a.engine.status(), EngineStatus::NeedsEnrollment);
    assert_eq!(a.engine.upgrade(), Some(Upgrade { superseded: 2 }));
    assert!(a.engine.needs_new_device().unwrap());
    for g in [&dm, &team] {
        let conv = a.engine.conversation(g).unwrap();
        assert_eq!(
            (conv.status, conv.ciphersuite),
            (GroupStatus::Superseded, OLD)
        );
    }
    assert_eq!(
        texts(&a.engine, &dm),
        ["an old DM"],
        "the unsent echo went with the outbox"
    );
    assert_eq!(texts(&a.engine, &team), ["an old group"]);
    assert_eq!(
        a.engine.conversation(&team).unwrap().unread,
        0,
        "read cursors kept"
    );

    // One prompt enrolls a new device with a version-2 grant on 0x004E.
    let calls = a.calls.load(Ordering::SeqCst);
    a.engine.enroll().unwrap();
    assert_eq!(a.engine.status(), EngineStatus::Ready);
    assert_eq!(a.calls.load(Ordering::SeqCst), calls + 1);
    assert_eq!(a.engine.upgrade(), None);
    let new_key = a.engine.device_key().unwrap().to_string();
    assert_ne!(new_key, old_key);
    let record = w.ds.state.lock().unwrap().devices[&new_key].grant.clone();
    assert_eq!(
        (record.version, record.ciphersuites.clone()),
        (2, vec![NEW])
    );
    // Superseded conversations stay read-only.
    let e = a.engine.send(&dm, "x", &[], None).unwrap_err();
    assert_eq!(e.message(), "E2EE_SUPERSEDED");
    assert_eq!(
        a.engine.rename(&team, "y").unwrap_err().message(),
        "E2EE_SUPERSEDED"
    );

    // Bob moves too; Carol stays on 0x004F for now.
    drop(b);
    let mut b = w.device_on(&bob, "b1", &keys, NEW);
    assert_eq!(b.engine.upgrade(), Some(Upgrade { superseded: 2 }));
    b.engine.enroll().unwrap();

    // The DM continues on 0x004E, once.
    let dm2 = a.engine.restart(&dm).unwrap();
    assert_ne!(dm2, dm);
    assert_eq!(a.engine.restart(&dm).unwrap(), dm2, "one successor");
    let next = a.engine.conversation(&dm2).unwrap();
    assert_eq!(
        (next.ciphersuite, next.predecessor.as_deref()),
        (NEW, Some(dm.as_str()))
    );
    assert_eq!(
        a.engine.conversation(&dm).unwrap().successor.as_deref(),
        Some(dm2.as_str())
    );
    sync_all(&mut [&mut a, &mut b]);
    assert_eq!(
        b.engine.conversation(&dm2).map(|c| c.status),
        Some(GroupStatus::Active)
    );
    assert_eq!(b.engine.find_dm("alice"), Some(dm2.clone()));
    assert_eq!(a.engine.find_dm("bob"), Some(dm2.clone()));
    a.engine.send(&dm2, "hello on 0x004E", &[], None).unwrap();
    sync_all(&mut [&mut a, &mut b]);
    assert_eq!(texts(&b.engine, &dm2), ["hello on 0x004E"]);
    // Both sessions are one thread for the pair, the new one current.
    let threads = a.engine.conversation_threads();
    let t = threads.iter().find(|t| t.key == "dm:bob").unwrap();
    assert_eq!((t.current.g.as_str(), t.sessions.len()), (dm2.as_str(), 2));

    // The group continues with the people reachable on 0x004E: Carol is
    // skipped until she moves.
    let team2 = a.engine.restart(&team).unwrap();
    let conv = a.engine.conversation(&team2).unwrap();
    assert_eq!(conv.name.as_deref(), Some("team"));
    assert!(conv.members.contains_key("bob") && !conv.members.contains_key("carol"));
    sync_all(&mut [&mut a, &mut b, &mut c]);
    assert!(c.engine.conversation(&team2).is_none());
    // Carol's own old-suite chats are untouched.
    assert_eq!(
        c.engine.conversation(&team).map(|c| c.status),
        Some(GroupStatus::Active)
    );
}

#[test]
fn a_device_already_on_the_current_suite_does_not_move() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready_on(&w, &keys, &alice, "a1", NEW);
    let _b = ready_on(&w, &keys, &bob, "b1", NEW);
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Group, Some("new"))
        .unwrap();
    assert_eq!(a.engine.conversation(&g).unwrap().ciphersuite, NEW);
    drop(a);
    let a = w.device_on(&alice, "a1", &keys, NEW);
    assert_eq!(a.engine.status(), EngineStatus::Ready);
    assert_eq!(a.engine.upgrade(), None);
    assert_eq!(
        a.engine.conversation(&g).map(|c| c.status),
        Some(GroupStatus::Active)
    );
}

#[test]
fn a_restart_during_enrollment_after_a_move_still_shows_the_kept_history() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready_on(&w, &keys, &alice, "a1", OLD);
    let _b = ready_on(&w, &keys, &bob, "b1", OLD);
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Group, Some("old"))
        .unwrap();
    a.engine.send(&g, "kept", &[], None).unwrap();
    drop(a);

    // The move, then a new device signed but not yet registered.
    let mut a = w.device_on(&alice, "a1", &keys, NEW);
    w.ds.state.lock().unwrap().fail_once.insert(
        "e2ee/devices/login-grant".into(),
        client_e2ee::api::ApiError::new(0, None, "offline"),
    );
    assert!(a.engine.enroll().is_err());
    assert!(
        !a.engine.needs_new_device().unwrap(),
        "the pending device is kept"
    );
    drop(a);

    // A restart with that pending device still shows the history.
    let mut a = w.device_on(&alice, "a1", &keys, NEW);
    assert_eq!(a.engine.status(), EngineStatus::NeedsEnrollment);
    assert_eq!(a.engine.upgrade(), Some(Upgrade { superseded: 1 }));
    assert_eq!(
        a.engine.conversation(&g).map(|c| c.status),
        Some(GroupStatus::Superseded)
    );
    assert_eq!(texts(&a.engine, &g), ["kept"]);
    // The pending device resumes without another prompt.
    assert_eq!(a.engine.enroll_without_prompt(), EngineStatus::Ready);
    assert_eq!(a.calls.load(Ordering::SeqCst), 0);
    assert_eq!(a.engine.upgrade(), None);
    assert_eq!(texts(&a.engine, &g), ["kept"]);
}
