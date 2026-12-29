//! Devices receive the events of a drop in different orders, and some of
//! them twice. `merge_drop` must give all of them the same state.
//!
//! The expected state comes from a second implementation that works
//! differently: it sorts the events by `(claimedTime, eventId)` and replays
//! them one by one, as if they had arrived in that order. The conversations
//! are random with fixed seeds. Times and ids are small on purpose, so that
//! many events share a claimed time.
//!
//! The inputs are valid events. Which events are valid is decided earlier,
//! in `verify` and `revocation`, and is not tested here.

use client_codec::event::Kind;
use client_codec::{Address, B32};
use client_events::merge::{DropState, Ignored, MergeEvent, Reaction, merge_drop};
use std::collections::{BTreeMap, BTreeSet};

const DROP: &str = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";

/// xorshift64: enough to vary the cases, the same on every platform.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len() as u64).rev() {
            items.swap(i as usize, self.below(i + 1) as usize);
        }
    }
}

fn person(n: u64) -> Address {
    [n as u8; 20]
}

/// A conversation about one drop. Person 1 wrote it. Now and then the post
/// is missing or there are two, somebody else tries to edit, or an event
/// names another drop.
fn conversation(r: &mut Random, most: u64) -> Vec<MergeEvent> {
    let mut ids = BTreeSet::new();
    let mut new_id = |r: &mut Random| {
        loop {
            let mut id: B32 = [0; 32];
            id[0] = r.below(4) as u8;
            id[31] = r.below(256) as u8;
            if ids.insert(id) {
                return id;
            }
        }
    };
    let clock = 2 + r.below(8);
    let mut events = Vec::new();
    // The post, or none, or a second one that must not become the original.
    let posts = match r.below(12) {
        0 => 0,
        1 => 2,
        _ => 1,
    };
    for _ in 0..posts {
        events.push(MergeEvent {
            id: new_id(r),
            kind: Kind::Post,
            author: person(1),
            claimed_time: r.below(clock),
            anchor: 0,
            refs: vec![],
            reaction: None,
        });
    }
    for _ in 0..r.below(most) {
        let kind = match r.below(12) {
            0 => Kind::Tombstone,
            1..=4 => Kind::Edit,
            _ => Kind::React,
        };
        let by_author = kind != Kind::React && !r.one_in(5);
        events.push(MergeEvent {
            id: new_id(r),
            kind,
            author: person(if by_author { 1 } else { 1 + r.below(4) }),
            claimed_time: r.below(clock),
            anchor: 0,
            refs: vec![match r.below(16) {
                0 => "another-drop".into(),
                1 => DROP.to_ascii_uppercase(),
                _ => DROP.into(),
            }],
            reaction: (kind == Kind::React).then(|| match r.below(4) {
                0 => Reaction::Off,
                1 => Reaction::On(":fire:".into()),
                _ => Reaction::On(":+1:".into()),
            }),
        });
    }
    events
}

/// Version, hidden, counted reactions and the number of stale ones.
type Shown = (Option<B32>, bool, BTreeMap<String, Vec<Address>>, usize);

fn shown(s: &DropState) -> Shown {
    (s.version, s.hidden, s.reactions.clone(), s.stale_reactions)
}

/// The second implementation: replay the events in the agreed order.
fn replay(hint: Option<Address>, events: &[MergeEvent]) -> Shown {
    let ordered: BTreeMap<(u64, B32), &MergeEvent> =
        events.iter().map(|e| ((e.claimed_time, e.id), e)).collect();
    let post = ordered.values().find(|e| e.kind == Kind::Post);
    let author = post.map(|e| e.author).or(hint);
    let (mut version, mut hidden) = (None, false);
    // Each person's reaction, and whether it is to the current text.
    let mut reactions: BTreeMap<Address, (String, bool)> = BTreeMap::new();
    for e in ordered.values() {
        let here = e.refs.first().is_some_and(|t| t.eq_ignore_ascii_case(DROP));
        let new_text = match e.kind {
            Kind::Post => post.is_some_and(|p| p.id == e.id),
            Kind::Edit => here && author == Some(e.author),
            Kind::Tombstone => {
                hidden |= here && author == Some(e.author);
                false
            }
            Kind::React => {
                match &e.reaction {
                    Some(Reaction::On(name)) if here => {
                        reactions.insert(e.author, (name.clone(), true));
                    }
                    Some(Reaction::Off) if here => {
                        reactions.remove(&e.author);
                    }
                    _ => {}
                }
                false
            }
        };
        if new_text {
            version = Some(e.id);
            for (_, current) in reactions.values_mut() {
                *current = false;
            }
        }
    }
    let stale = reactions.values().filter(|(_, current)| !current).count();
    let mut counted: BTreeMap<String, Vec<Address>> = BTreeMap::new();
    for (who, (name, current)) in reactions {
        if current {
            counted.entry(name).or_default().push(who);
        }
    }
    (version, hidden, counted, stale)
}

/// Calls `check` with every order of `items` (Heap's algorithm).
fn every_order<T: Clone>(items: &[T], check: &mut impl FnMut(&[T])) {
    fn go<T>(k: usize, items: &mut [T], check: &mut impl FnMut(&[T])) {
        if k <= 1 {
            return check(items);
        }
        for i in 0..k {
            go(k - 1, items, check);
            items.swap(if k.is_multiple_of(2) { i } else { 0 }, k - 1);
        }
    }
    go(items.len(), &mut items.to_vec(), check);
}

#[test]
fn every_order_of_a_short_conversation_gives_one_state() {
    let mut r = Random(6529);
    let (mut orders, mut edited, mut removed, mut counted) = (0, 0, 0, 0);
    for case in 0..400 {
        let events = conversation(&mut r, 6);
        let hint = r.one_in(2).then(|| person(1));
        let want = replay(hint, &events);
        let first = merge_drop(DROP, hint, &events);
        every_order(&events, &mut |order| {
            let state = merge_drop(DROP, hint, order);
            assert_eq!(state, first, "case {case}: {order:#?}");
            assert_eq!(shown(&state), want, "case {case}: {order:#?}");
            orders += 1;
        });
        edited += usize::from(want.0.is_some() && want.0 != first.root);
        removed += usize::from(want.1);
        counted += usize::from(!want.2.is_empty());
    }
    // The cases must not become trivial.
    assert!(orders > 10_000, "{orders} orders");
    assert!(edited > 50, "{edited} edited");
    assert!(removed > 25, "{removed} removed");
    assert!(counted > 50, "{counted} with reactions");
}

#[test]
fn a_long_conversation_with_repeated_events_gives_one_state() {
    let mut r = Random(1000);
    for case in 0..3_000 {
        let events = conversation(&mut r, 30);
        let hint = r.one_in(2).then(|| person(1));
        let want = replay(hint, &events);
        for _ in 0..4 {
            let mut received = events.clone();
            for e in &events {
                if r.one_in(4) {
                    received.push(e.clone());
                }
            }
            r.shuffle(&mut received);
            let state = merge_drop(DROP, hint, &received);
            // `ignored` lists every copy, so only the visible state is compared.
            assert_eq!(shown(&state), want, "case {case}: {received:#?}");
        }
    }
}

#[test]
fn the_earliest_post_names_the_author_even_against_the_hint() {
    let event = |n: u8, kind, author, claimed_time| MergeEvent {
        id: [n; 32],
        kind,
        author: person(author),
        claimed_time,
        anchor: 0,
        refs: match kind {
            Kind::Post => vec![],
            _ => vec![DROP.into()],
        },
        reaction: None,
    };
    // Person 1 posted first. Person 2 posted later, with a lower id, and then
    // edited and removed. None of that may change person 1's post.
    let events = [
        event(5, Kind::Post, 1, 10),
        event(4, Kind::Edit, 1, 30),
        event(1, Kind::Post, 2, 20),
        event(3, Kind::Edit, 2, 40),
        event(2, Kind::Tombstone, 2, 50),
    ];
    let want = DropState {
        root: Some([5; 32]),
        author: Some(person(1)),
        version: Some([4; 32]),
        ignored: vec![
            ([1; 32], Ignored::ExtraRoot),
            ([2; 32], Ignored::NotAuthor),
            ([3; 32], Ignored::NotAuthor),
        ],
        ..DropState::default()
    };
    // No hint, the right author, the later author, and somebody else.
    for hint in [None, Some(1), Some(2), Some(3)] {
        every_order(&events, &mut |order| {
            let state = merge_drop(DROP, hint.map(person), order);
            assert_eq!(state, want, "hint {hint:?}: {order:#?}");
        });
    }
}
