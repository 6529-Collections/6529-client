//! Groups end to end against the in-memory delivery service: commit
//! ordering (first commit wins), required changes, sync and the Welcome
//! inbox. Ported from the web's `engine.groups`, `engine.dm`,
//! `engine.sync` and `engine.devices` tests where the flow is the same.

mod support;

use client_e2ee::records::{ConversationKind, GroupStatus, MessageKind, NoticeType};
use client_e2ee::{Engine, EngineStatus};
use support::*;

/// Syncs every engine until nothing is written and no task is due, moving
/// the clock to the next due task (the web harness's `settle`).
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

fn texts(e: &Engine, g: &str) -> Vec<String> {
    e.messages(g)
        .into_iter()
        .filter(|m| m.kind == MessageKind::Message && !m.undecryptable && !m.deleted)
        .map(|m| m.text)
        .collect()
}

fn notices(e: &Engine, g: &str) -> Vec<NoticeType> {
    e.messages(g)
        .into_iter()
        .filter_map(|m| m.notice.map(|n| n.kind))
        .collect()
}

fn ready(w: &World, keys: &StateKeyFactory, user: &User, name: &str) -> Device {
    let mut d = w.device(user, name, keys);
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    d
}

#[test]
fn a_dm_carries_messages_both_ways() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    a.engine.send(&g, "hello bob", &[], None).unwrap();
    b.engine.sync().unwrap();
    let conv = b.engine.conversation(&g).unwrap();
    assert_eq!(conv.status, GroupStatus::Active);
    assert_eq!(conv.kind, ConversationKind::Dm);
    assert_eq!(texts(&b.engine, &g), ["hello bob"]);
    assert_eq!(notices(&b.engine, &g), [NoticeType::Created]);
    let reply = b.engine.messages(&g)[1].id.clone();
    b.engine.send(&g, "hi alice", &[], Some(&reply)).unwrap();
    a.engine.sync().unwrap();
    assert_eq!(texts(&a.engine, &g), ["hello bob", "hi alice"]);
    assert_eq!(
        a.engine.conversation(&g).unwrap().safety_code,
        b.engine.conversation(&g).unwrap().safety_code
    );
    // A second DM with the same person is the same conversation.
    assert_eq!(a.engine.find_dm("bob"), Some(g.clone()));
    assert_eq!(
        b.engine
            .create_conversation(&["alice".into()], ConversationKind::Dm, None)
            .unwrap(),
        g
    );
    // Edits, reactions and deletes land on the other side.
    let id = a
        .engine
        .messages(&g)
        .iter()
        .find(|m| m.text == "hello bob")
        .unwrap()
        .id
        .clone();
    a.engine.edit(&g, &id, "hello, bob").unwrap();
    b.engine.react(&g, &id, "🔥", true).unwrap();
    b.engine.sync().unwrap();
    a.engine.sync().unwrap();
    let m = a
        .engine
        .messages(&g)
        .into_iter()
        .find(|m| m.id == id)
        .unwrap();
    assert_eq!(m.text, "hello, bob");
    assert_eq!(m.reactions["🔥"], ["bob"]);
    let seen = b
        .engine
        .messages(&g)
        .into_iter()
        .find(|m| m.id == id)
        .unwrap();
    assert_eq!(seen.text, "hello, bob");
    assert!(seen.edited_at.is_some());
    a.engine.remove(&g, &id).unwrap();
    b.engine.sync().unwrap();
    assert_eq!(texts(&b.engine, &g), ["hi alice"]);
}

#[test]
fn a_group_survives_adds_removals_renames_and_a_leave() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob, carol, dave) = (
        w.user("alice"),
        w.user("bob"),
        w.user("carol"),
        w.user("dave"),
    );
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let mut c = ready(&w, &keys, &carol, "c1");
    let mut d = ready(&w, &keys, &dave, "d1");
    let g = a
        .engine
        .create_conversation(
            &["bob".into(), "carol".into()],
            ConversationKind::Group,
            Some("Team"),
        )
        .unwrap();
    a.engine.send(&g, "one", &[], None).unwrap();
    settle(&w, &mut [&mut a, &mut b, &mut c, &mut d]);
    assert_eq!(texts(&c.engine, &g), ["one"]);
    // Add dave; he sees only what follows.
    let added = a.engine.add_members(&g, &["dave".into()]).unwrap();
    assert_eq!(added[0].status, client_e2ee::api::PolicyStatus::Ok);
    a.engine.send(&g, "two", &[], None).unwrap();
    settle(&w, &mut [&mut a, &mut b, &mut c, &mut d]);
    assert_eq!(texts(&d.engine, &g), ["two"]);
    assert_eq!(texts(&b.engine, &g), ["one", "two"]);
    // Remove carol: she is out and cannot read what follows.
    a.engine.remove_member(&g, "carol").unwrap();
    a.engine.send(&g, "three", &[], None).unwrap();
    settle(&w, &mut [&mut a, &mut b, &mut c, &mut d]);
    assert_eq!(
        c.engine.conversation(&g).unwrap().status,
        GroupStatus::Removed
    );
    assert_eq!(texts(&c.engine, &g), ["one", "two"]);
    assert_eq!(texts(&d.engine, &g), ["two", "three"]);
    // A non-admin cannot rename; the admin can, and promotes bob.
    assert!(
        b.engine
            .rename(&g, "Mine")
            .unwrap_err()
            .is_code("E2EE_NOT_ADMIN")
    );
    a.engine.rename(&g, "Team 2").unwrap();
    a.engine.set_admin(&g, "bob", true).unwrap();
    settle(&w, &mut [&mut a, &mut b, &mut d]);
    let conv = b.engine.conversation(&g).unwrap();
    assert_eq!(conv.name.as_deref(), Some("Team 2"));
    assert_eq!(conv.admins, ["alice", "bob"]);
    // Dave leaves with a proposal; a member's maintenance commits it.
    d.engine.leave(&g).unwrap();
    assert_eq!(d.engine.conversation(&g).unwrap().status, GroupStatus::Left);
    settle(&w, &mut [&mut a, &mut b, &mut d]);
    let members = a.engine.conversation(&g).unwrap().members;
    assert!(!members.contains_key("dave") && !members.contains_key("carol"));
    a.engine.send(&g, "four", &[], None).unwrap();
    settle(&w, &mut [&mut a, &mut b]);
    assert_eq!(texts(&b.engine, &g), ["one", "two", "three", "four"]);
    let seen = notices(&b.engine, &g);
    for n in [
        NoticeType::Joined,
        NoticeType::Removed,
        NoticeType::Renamed,
        NoticeType::AdminsChanged,
        NoticeType::Left,
    ] {
        assert!(seen.contains(&n), "{n:?} in {seen:?}");
    }
    // Every device agrees on the epoch and the safety code.
    let (ca, cb) = (
        a.engine.conversation(&g).unwrap(),
        b.engine.conversation(&g).unwrap(),
    );
    assert_eq!((ca.epoch, &ca.safety_code), (cb.epoch, &cb.safety_code));
}

#[test]
fn the_first_commit_for_an_epoch_wins_and_the_other_retries() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Group, None)
        .unwrap();
    settle(&w, &mut [&mut a, &mut b]);
    let epoch = a.engine.conversation(&g).unwrap().epoch;
    // Alice rotates her keys; bob's next log read races ahead of it, so his
    // own key rotation names the same epoch: refused, he catches up and
    // commits on top.
    a.engine.rotate_keys(&g).unwrap();
    w.ds.stale_log_once("bob");
    b.engine.rotate_keys(&g).unwrap();
    assert!(w.ds.state.lock().unwrap().groups.conflicts >= 1);
    settle(&w, &mut [&mut a, &mut b]);
    let (ca, cb) = (
        a.engine.conversation(&g).unwrap(),
        b.engine.conversation(&g).unwrap(),
    );
    assert_eq!(ca.epoch, epoch + 2);
    assert_eq!((ca.epoch, &ca.safety_code), (cb.epoch, &cb.safety_code));
    let commits = w.ds.state.lock().unwrap().groups.commits.clone();
    let last_two: Vec<&str> = commits.iter().rev().take(2).map(|c| c.2.as_str()).collect();
    assert_eq!(
        last_two,
        [
            b.engine.device_key().unwrap(),
            a.engine.device_key().unwrap()
        ]
    );
    // Messages still flow both ways after the race.
    a.engine.send(&g, "after", &[], None).unwrap();
    b.engine.sync().unwrap();
    assert_eq!(texts(&b.engine, &g), ["after"]);
}

#[test]
fn new_devices_join_own_at_once_others_after_the_delay() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a1 = ready(&w, &keys, &alice, "a1");
    let mut b1 = ready(&w, &keys, &bob, "b1");
    let g = a1
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Group, None)
        .unwrap();
    settle(&w, &mut [&mut a1, &mut b1]);
    // Alice's second device: her first device adds it as soon as the
    // device-added hint arrives.
    let mut a2 = ready(&w, &keys, &alice, "a2");
    a1.wake(&w.ds);
    a2.engine.sync().unwrap();
    assert_eq!(
        a2.engine.conversation(&g).unwrap().status,
        GroupStatus::Active
    );
    // Bob's second device: added by a member after the 8.4 random delay.
    let mut b2 = ready(&w, &keys, &bob, "b2");
    a1.wake(&w.ds);
    assert!(
        a1.engine.next_due().is_some(),
        "an add is scheduled, not done"
    );
    assert_eq!(a1.engine.conversation(&g).unwrap().members["bob"].len(), 1);
    settle(&w, &mut [&mut a1, &mut a2, &mut b1, &mut b2]);
    assert_eq!(
        b2.engine.conversation(&g).unwrap().status,
        GroupStatus::Active
    );
    b2.engine.send(&g, "from b2", &[], None).unwrap();
    settle(&w, &mut [&mut a1, &mut a2, &mut b1, &mut b2]);
    for d in [&a1, &a2, &b1] {
        assert_eq!(texts(&d.engine, &g), ["from b2"]);
    }
    let members = a1.engine.conversation(&g).unwrap().members;
    assert_eq!(members["alice"].len(), 2);
    assert_eq!(members["bob"].len(), 2);
}

#[test]
fn a_revoked_device_is_removed_and_reads_nothing_new() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b1 = ready(&w, &keys, &bob, "b1");
    let mut b2 = ready(&w, &keys, &bob, "b2");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Group, None)
        .unwrap();
    settle(&w, &mut [&mut a, &mut b1, &mut b2]);
    assert_eq!(a.engine.conversation(&g).unwrap().members["bob"].len(), 2);
    let b2_key = b2.engine.device_key().unwrap().to_string();
    b1.engine.revoke_device(&b2_key).unwrap();
    settle(&w, &mut [&mut a, &mut b1]);
    assert_eq!(a.engine.conversation(&g).unwrap().members["bob"].len(), 1);
    a.engine.send(&g, "secret", &[], None).unwrap();
    settle(&w, &mut [&mut a, &mut b1]);
    assert_eq!(texts(&b1.engine, &g), ["secret"]);
    // The revoked device learns it was revoked and wipes itself.
    b2.engine.sync().unwrap();
    assert_eq!(b2.engine.status(), EngineStatus::NeedsEnrollment);
}

#[test]
fn a_restart_catches_up_from_the_encrypted_store() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let g = {
        let mut b = ready(&w, &keys, &bob, "b1");
        let g = a
            .engine
            .create_conversation(&["bob".into()], ConversationKind::Dm, None)
            .unwrap();
        a.engine.send(&g, "before", &[], None).unwrap();
        b.engine.sync().unwrap();
        assert_eq!(texts(&b.engine, &g), ["before"]);
        g
    };
    // Bob's process is gone; alice keeps writing (more than a log page).
    for i in 0..205 {
        a.engine.send(&g, &format!("m{i}"), &[], None).unwrap();
    }
    a.engine.maintain(&g).unwrap();
    let mut b = w.device(&bob, "b1", &keys);
    assert_eq!(b.engine.status(), EngineStatus::Ready);
    assert_eq!(texts(&b.engine, &g), ["before"]);
    b.engine.sync().unwrap();
    let t = texts(&b.engine, &g);
    assert_eq!(t.len(), 206);
    assert_eq!(t.last().map(String::as_str), Some("m204"));
}

#[test]
fn a_new_wallets_device_waits_for_add_device() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b1 = ready(&w, &keys, &bob, "b1");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Group, None)
        .unwrap();
    settle(&w, &mut [&mut a, &mut b1]);
    // Bob links a second wallet and enrolls a device with it.
    let other = w.user("bob-second-wallet");
    w.ds.set_wallets("bob", &[bob.address(), other.address()]);
    let b2_user = User {
        profile: "bob".into(),
        key: other.key.clone(),
    };
    let mut b2 = ready(&w, &keys, &b2_user, "b2");
    let b2_key = b2.engine.device_key().unwrap().to_string();
    settle(&w, &mut [&mut a, &mut b1, &mut b2]);
    // Alice pinned bob's first wallet: the new one is listed, not added.
    let untrusted = a.engine.untrusted_devices();
    assert!(
        untrusted
            .iter()
            .any(|u| u.device_key == b2_key && u.reason == "new-wallet")
    );
    assert_eq!(a.engine.conversation(&g).unwrap().members["bob"].len(), 1);
    a.engine.trust_device(&b2_key).unwrap();
    a.engine.add_other_devices(&g).unwrap();
    settle(&w, &mut [&mut a, &mut b1, &mut b2]);
    assert_eq!(a.engine.conversation(&g).unwrap().members["bob"].len(), 2);
    assert_eq!(
        b2.engine.conversation(&g).unwrap().status,
        GroupStatus::Active
    );
}

#[test]
fn a_lost_answer_is_resolved_from_the_log() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    settle(&w, &mut [&mut a, &mut b]);
    // The message reaches the server but its answer is lost: the outbox
    // keeps it, and the log shows it sent (no duplicate).
    w.ds.lose_next_answer("e2ee/groups/:g/messages");
    a.engine.send(&g, "once", &[], None).unwrap();
    a.engine.sync().unwrap();
    let mine: Vec<_> = a
        .engine
        .messages(&g)
        .into_iter()
        .filter(|m| m.text == "once")
        .collect();
    assert_eq!(mine.len(), 1);
    assert!(!mine[0].pending && mine[0].seq > 0);
    b.engine.sync().unwrap();
    assert_eq!(texts(&b.engine, &g), ["once"]);
}

/// A send that keeps failing on the network trips the 8.3 stall rule: the
/// call returns, the conversation shows `delayed`, and the retry timer sends
/// it once the network is back. (The required-changes pass resets the
/// group's stall clock when it has nothing to commit, which used to keep
/// the loop retrying forever.)
#[test]
fn a_send_that_keeps_failing_is_delayed_then_retried() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    w.ds.state.lock().unwrap().sends_offline = true;
    let t0 = w.clock.now();
    a.engine.send(&g, "while offline", &[], None).unwrap();
    assert!(
        w.clock.now() - t0 < 60_000,
        "gave up after the stall window"
    );
    assert!(a.engine.conversation(&g).unwrap().delayed);
    assert!(
        a.engine
            .messages(&g)
            .iter()
            .any(|m| m.text == "while offline" && m.pending)
    );
    // Still offline: each scheduled retry tries once and schedules the next,
    // instead of blocking for another stall window.
    for _ in 0..2 {
        let at = a.engine.next_due().unwrap();
        w.clock.advance(at - w.clock.now());
        let t1 = w.clock.now();
        let sends = w.ds.count("e2ee/groups/:g/messages");
        a.engine.run_due().unwrap();
        assert_eq!(w.ds.count("e2ee/groups/:g/messages"), sends + 1, "one try");
        assert_eq!(w.clock.now(), t1, "the retry did not wait");
        assert!(a.engine.conversation(&g).unwrap().delayed);
        assert!(
            a.engine.next_due().unwrap() > t1,
            "the next retry is scheduled"
        );
    }
    // A commit pass while the send still fails keeps the conversation
    // delayed: the failing send owns its stall (as the web's, #4750).
    a.engine.sync().unwrap();
    assert!(a.engine.conversation(&g).unwrap().delayed);
    w.ds.state.lock().unwrap().sends_offline = false;
    let at = a.engine.next_due().unwrap();
    w.clock.advance(at - w.clock.now());
    a.engine.run_due().unwrap();
    assert!(!a.engine.conversation(&g).unwrap().delayed);
    b.engine.sync().unwrap();
    assert_eq!(texts(&b.engine, &g), ["while offline"]);
}

/// The web's "clears the delayed banner when a failing send turns out to
/// have landed" (frontend #4750): the outbox empties outside the send loop,
/// which ends the stall, and a later send starts a fresh stall clock.
#[test]
fn a_failing_send_that_landed_after_all_ends_the_stall() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    w.ds.state.lock().unwrap().sends_offline = true;
    a.engine
        .send(&g, "landed despite the error", &[], None)
        .unwrap();
    assert!(a.engine.conversation(&g).unwrap().delayed);
    w.ds.state.lock().unwrap().sends_offline = false;
    // The retry's send is stored, but its answer is lost: the send loop
    // fails once more, and only the log shows the message went out.
    w.ds.lose_next_answer("e2ee/groups/:g/messages");
    let at = a.engine.next_due().unwrap();
    w.clock.advance(at - w.clock.now());
    a.engine.run_due().unwrap();
    assert!(a.engine.conversation(&g).unwrap().delayed);
    // The next retry's commit pass finds it in the log: the outbox empties
    // outside the send loop and the stall ends.
    let at = a.engine.next_due().unwrap();
    w.clock.advance(at - w.clock.now());
    a.engine.run_due().unwrap();
    assert!(!a.engine.conversation(&g).unwrap().delayed);
    assert!(a.engine.messages(&g).iter().all(|m| !m.pending));
    b.engine.sync().unwrap();
    assert_eq!(texts(&b.engine, &g), ["landed despite the error"]);
    // A later send that fails once is retried in the loop, not delayed at
    // once by the old stall clock.
    w.ds.lose_next_answer("e2ee/groups/:g/messages");
    a.engine.send(&g, "after a blip", &[], None).unwrap();
    assert!(!a.engine.conversation(&g).unwrap().delayed);
    assert!(a.engine.messages(&g).iter().all(|m| !m.pending));
}

/// A send lands but its answer is lost. The catch-up that finds it in the
/// log fails further down the same page and is undone, so the message must
/// stay queued until a later catch-up confirms it.
#[test]
fn a_landed_send_is_confirmed_after_a_catch_up_that_failed_midway() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob, carol) = (w.user("alice"), w.user("bob"), w.user("carol"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let mut c = ready(&w, &keys, &carol, "c1");
    let g = b
        .engine
        .create_conversation(&["alice".into()], ConversationKind::Group, Some("t"))
        .unwrap();
    settle(&w, &mut [&mut a, &mut b]);
    w.ds.state.lock().unwrap().drop_after_loss = true;
    w.ds.lose_next_answer("e2ee/groups/:g/messages");
    a.engine.send(&g, "first", &[], None).unwrap();
    {
        let mut s = w.ds.state.lock().unwrap();
        assert!(s.log_offline && s.sends_offline, "the answer was lost");
        s.log_offline = false;
        s.sends_offline = false;
        let key = c.engine.device_key().unwrap().to_ascii_lowercase();
        s.lookups_offline.insert(key);
    }
    // Carol's device cannot be looked up while Alice reads the page.
    b.engine.add_members(&g, &["carol".into()]).unwrap();
    let _ = a.engine.sync();
    let _ = a.engine.send(&g, "second", &[], None);
    assert!(a.engine.messages(&g).iter().any(|m| m.pending));
    // A restart at the interrupted catch-up, while the lookup still fails:
    // the undone confirmation must not have reached the store.
    let mut a = w.device(&alice, "a1", &keys);
    assert!(
        a.engine
            .messages(&g)
            .iter()
            .any(|m| m.text == "first" && m.pending),
        "the first message is still pending on the restarted device"
    );
    w.ds.state.lock().unwrap().lookups_offline.clear();
    settle(&w, &mut [&mut a, &mut b, &mut c]);
    for d in [&a, &b] {
        let all = d.engine.messages(&g);
        assert!(all.iter().all(|m| !m.pending && !m.undecryptable));
        assert_eq!(texts(&d.engine, &g), ["first", "second"]);
    }
    // The same after a restart.
    let a = w.device(&alice, "a1", &keys);
    assert_eq!(texts(&a.engine, &g), ["first", "second"]);
    assert!(a.engine.messages(&g).iter().all(|m| !m.pending));
}

/// The companion case: a catch-up that fails midway is undone, but a
/// message confirmed by an earlier, saved catch-up must stay confirmed
/// through the rollback and a restart.
#[test]
fn a_failed_catch_up_keeps_earlier_confirmations() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob, carol) = (w.user("alice"), w.user("bob"), w.user("carol"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let mut c = ready(&w, &keys, &carol, "c1");
    let g = b
        .engine
        .create_conversation(&["alice".into()], ConversationKind::Group, Some("t"))
        .unwrap();
    settle(&w, &mut [&mut a, &mut b]);
    // The answer to the send is lost; the next catch-up finds the message
    // in the log and confirms it.
    w.ds.state.lock().unwrap().drop_after_loss = true;
    w.ds.lose_next_answer("e2ee/groups/:g/messages");
    a.engine.send(&g, "first", &[], None).unwrap();
    {
        let mut s = w.ds.state.lock().unwrap();
        assert!(s.log_offline && s.sends_offline, "the answer was lost");
        s.log_offline = false;
        s.sends_offline = false;
    }
    assert!(a.engine.messages(&g).iter().any(|m| m.pending));
    settle(&w, &mut [&mut a, &mut b]);
    assert!(a.engine.messages(&g).iter().all(|m| !m.pending));
    // A later catch-up fails midway and is undone.
    {
        let mut s = w.ds.state.lock().unwrap();
        let key = c.engine.device_key().unwrap().to_ascii_lowercase();
        s.lookups_offline.insert(key);
    }
    b.engine.add_members(&g, &["carol".into()]).unwrap();
    let _ = a.engine.sync();
    assert!(a.engine.messages(&g).iter().all(|m| !m.pending));
    // Still confirmed on a restart while the failure is present.
    {
        let a = w.device(&alice, "a1", &keys);
        assert!(a.engine.messages(&g).iter().all(|m| !m.pending));
        assert_eq!(texts(&a.engine, &g), ["first"]);
    }
    w.ds.state.lock().unwrap().lookups_offline.clear();
    settle(&w, &mut [&mut a, &mut b, &mut c]);
    for d in [&a, &b] {
        assert!(d.engine.messages(&g).iter().all(|m| !m.pending));
        assert_eq!(texts(&d.engine, &g), ["first"]);
    }
}
