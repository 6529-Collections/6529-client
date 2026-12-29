//! Random edits, deletes, reactions and faults on several devices: once every
//! device has caught up, each shows what a device that never sends shows.
//!
//! `E2EE_RANDOM_SEED` runs one seed. `E2EE_RANDOM_RUNS` sets how many run,
//! starting at `E2EE_RANDOM_FROM`; use `--release` for a long run.
//! A failure prints the seed and every step.

mod support;

use client_e2ee::EngineStatus;
use client_e2ee::records::{ConversationKind, MessageKind, StoredMessage};
use support::*;

const SEND: &str = "e2ee/groups/:g/messages";
const STEPS: usize = 30;
/// The index of the device that only reads.
const READER: usize = 3;
const NAMES: [&str; 4] = ["a1", "a2", "b1", "b2"];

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

/// How often each fault took effect. `offline` counts sends the transport
/// actually answered `offline`, not how often the fault was armed.
#[derive(Debug, Default)]
struct Faults {
    refused: usize,
    lost: usize,
    stale: usize,
    offline: usize,
    restarts: usize,
}

/// Everything a person can see. The signed copies are left out: a device
/// holds none for its own changes.
fn shown(d: &Device, g: &str) -> Vec<StoredMessage> {
    let mut all = d.engine.messages(g);
    all.retain(|m| m.kind == MessageKind::Message);
    for m in &mut all {
        m.epoch = None;
        m.body = None;
        m.sig = None;
        m.latest_edit = None;
    }
    all
}

fn run(seed: u64, faults: &mut Faults) {
    println!("seed {seed}");
    let mut rng = Rng(seed);
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let users = [&alice, &alice, &bob, &bob];
    let mut devices: Vec<Device> = Vec::new();
    for (user, name) in users.iter().zip(NAMES) {
        let mut d = w.device(user, name, &keys);
        d.engine.enroll().unwrap();
        assert_eq!(d.engine.status(), EngineStatus::Ready);
        devices.push(d);
    }
    let g = devices[0]
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    for d in &mut devices {
        d.engine.sync().unwrap();
    }
    devices[0].engine.send(&g, "original", &[], None).unwrap();
    for d in &mut devices {
        d.engine.sync().unwrap();
    }

    for step in 0..STEPS {
        // Changes made in the same millisecond have no defined queue order.
        w.clock.advance(1 + rng.below(50) as i64);
        let i = rng.below(READER);
        let name = NAMES[i];
        let known: Vec<String> = devices[i]
            .engine
            .messages(&g)
            .into_iter()
            .filter(|m| m.kind == MessageKind::Message)
            .map(|m| m.id)
            .collect();
        let target = known[rng.below(known.len())].clone();
        let at = known.iter().position(|k| *k == target).unwrap();

        let fault = rng.below(10);
        let profile = devices[i].profile.clone();
        {
            let mut s = w.ds.state.lock().unwrap();
            match fault {
                0 | 1 => {
                    s.fail_once
                        .insert(SEND.into(), err(400, "E2EE_BAD_REQUEST"));
                }
                2 => {
                    s.lose_once.insert(SEND.into());
                }
                3 => {
                    s.stale_log_once.insert(profile.clone());
                }
                4 => s.sends_offline = true,
                _ => {}
            }
        }

        let e = &mut devices[i].engine;
        let (label, result) = match rng.below(12) {
            0 => (
                "send".to_string(),
                e.send(&g, &format!("message {step}"), &[], None)
                    .map(|_| ()),
            ),
            1..=4 => (
                format!("edit #{at}"),
                e.edit(&g, &target, &format!("edit {step}")),
            ),
            5 => (format!("delete #{at}"), e.remove(&g, &target)),
            6 | 7 => (format!("react #{at}"), e.react(&g, &target, "🔥", true)),
            8 => (format!("unreact #{at}"), e.react(&g, &target, "🔥", false)),
            9 => {
                faults.restarts += 1;
                drop(devices.remove(i));
                devices.insert(i, w.device(users[i], name, &keys));
                ("restart".to_string(), Ok(()))
            }
            _ => ("sync".to_string(), e.sync()),
        };
        println!("{step}: {name} {label}, fault {fault}: {result:?}");
        if let Err(e) = result {
            // Another profile's message, or one that is already deleted.
            assert_eq!(e.message(), "E2EE_NOT_SENDER");
        }

        let mut s = w.ds.state.lock().unwrap();
        match fault {
            0 | 1 => faults.refused += usize::from(s.fail_once.remove(SEND).is_none()),
            2 => faults.lost += usize::from(!s.lose_once.remove(SEND)),
            3 => faults.stale += usize::from(!s.stale_log_once.remove(&profile)),
            4 => {
                faults.offline += std::mem::take(&mut s.offline_hits);
                s.sends_offline = false;
            }
            _ => {}
        }
    }

    for _ in 0..3 {
        for d in &mut devices {
            d.engine.sync().unwrap();
            d.engine.flush(&g).unwrap();
        }
    }
    let expected = shown(&devices[READER], &g);
    assert!(expected.iter().all(|m| !m.pending));
    for i in 0..READER {
        assert_eq!(shown(&devices[i], &g), expected, "{} differs", NAMES[i]);
        // The stored record must agree too, not only the open engine.
        drop(devices.remove(i));
        devices.insert(i, w.device(users[i], NAMES[i], &keys));
        assert_eq!(
            shown(&devices[i], &g),
            expected,
            "{} differs after a restart",
            NAMES[i]
        );
    }
}

fn setting(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|v| v.parse().unwrap())
}

#[test]
fn every_device_ends_with_what_the_log_says() {
    let mut faults = Faults::default();
    if let Some(seed) = setting("E2EE_RANDOM_SEED") {
        run(seed, &mut faults);
        return;
    }
    let from = setting("E2EE_RANDOM_FROM").unwrap_or(0);
    let runs = setting("E2EE_RANDOM_RUNS").unwrap_or(4);
    for seed in from..from.saturating_add(runs) {
        run(seed, &mut faults);
    }
    println!("{faults:?}");
    // A fault that never took effect would make this test prove nothing.
    assert!(faults.refused > 0 && faults.lost > 0 && faults.stale > 0);
    assert!(faults.offline > 0 && faults.restarts > 0);
}
