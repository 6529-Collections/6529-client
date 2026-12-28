//! The web's `machine.test.ts` invariants, for this port.

use super::ladder::{DecisionRef, GatewayRef};
use super::*;

const P: RetryPolicy = DEFAULT_RETRY_POLICY;

fn go(state: &State, event: Event) -> State {
    let t = step(state, &event, &P);
    assert!(t.legal, "{} illegal in {}", event.name(), state.kind());
    t.state
}

fn gw(id: &str, op: &str) -> GatewayRef {
    GatewayRef {
        id: id.into(),
        operator: op.into(),
    }
}

fn signed_chain() -> State {
    let s = go(
        &create(Mode::Chain),
        Event::Submit {
            requires_signature: true,
        },
    );
    let s = go(
        &s,
        Event::WalletSigned {
            tx_id: Some("0xabc".into()),
        },
    );
    go(&s, Event::Send)
}

#[test]
fn server_send_path_is_sending_then_posted() {
    let s = go(
        &create(Mode::Server),
        Event::Submit {
            requires_signature: false,
        },
    );
    assert_eq!(
        s,
        State::Sending {
            mode: Mode::Server,
            attempt: 1,
            evidence: None
        }
    );
    let s = go(&s, Event::SendOk);
    assert_eq!(s.kind(), "submitted");
    assert_eq!(label_key(&s), "posted");
    assert!(s.is_terminal());
    // The echo and the response can both report acceptance.
    assert_eq!(go(&s, Event::SendOk), s);
}

#[test]
fn retries_back_off_then_need_a_manual_retry() {
    let mut s = go(
        &create(Mode::Server),
        Event::Submit {
            requires_signature: false,
        },
    );
    let mut seen = Vec::new();
    for at in [10_000, 20_000, 30_000, 40_000, 50_000] {
        s = go(
            &s,
            Event::SendError {
                retryable: true,
                at,
                error: None,
            },
        );
        let State::SendFailed {
            next_retry_at,
            attempt,
            ..
        } = &s
        else {
            panic!("{s:?}")
        };
        seen.push((*attempt, next_retry_at.map(|t| t - at)));
        s = go(&s, Event::Retry);
    }
    assert_eq!(
        seen,
        vec![
            (1, Some(1_000)),
            (2, Some(2_000)),
            (3, Some(4_000)),
            (4, Some(8_000)),
            (5, None)
        ]
    );
    // Capped at 30 s.
    assert_eq!(
        next_retry_at(
            4,
            0,
            &RetryPolicy {
                max_auto_attempts: 99,
                ..P
            }
        ),
        Some(8_000)
    );
    assert_eq!(
        next_retry_at(
            9,
            0,
            &RetryPolicy {
                max_auto_attempts: 99,
                ..P
            }
        ),
        Some(30_000)
    );
}

#[test]
fn accepts_a_send_whose_response_failed() {
    let s = go(
        &create(Mode::Server),
        Event::Submit {
            requires_signature: false,
        },
    );
    let failed = go(
        &s,
        Event::SendError {
            retryable: true,
            at: 0,
            error: Some("network".into()),
        },
    );
    assert_eq!(go(&failed, Event::SendOk).kind(), "submitted");
    let queued = go(&s, Event::Offline);
    assert_eq!(go(&queued, Event::SendOk).kind(), "submitted");
    // A late retryable error after the failure changes nothing; a fatal one fails it.
    assert_eq!(
        go(
            &failed,
            Event::SendError {
                retryable: true,
                at: 5,
                error: None
            }
        ),
        failed
    );
    assert_eq!(
        go(
            &failed,
            Event::SendError {
                retryable: false,
                at: 5,
                error: None
            }
        )
        .kind(),
        "failed"
    );
}

#[test]
fn server_mode_never_uses_chain_words_or_chain_events() {
    let s = go(
        &create(Mode::Server),
        Event::Submit {
            requires_signature: false,
        },
    );
    let t = step(
        &s,
        &Event::GatewayAck {
            gateway: gw("a", "x"),
            code: Some(0),
        },
        &P,
    );
    assert!(!t.legal);
    for k in [
        "draft",
        "sending",
        "posted",
        "send-failed",
        "rejected",
        "cancelled",
        "queued",
    ] {
        assert!(!["submitted", "committed", "finalized", "committedReported"].contains(&k));
    }
    let rejected = go(
        &s,
        Event::Rejected {
            reason: Some("moderation".into()),
        },
    );
    assert_eq!(label_key(&rejected), "rejected");
    assert!(rejected.is_terminal());
}

#[test]
fn chain_mode_climbs_the_ladder() {
    let s = signed_chain();
    let s = go(
        &s,
        Event::GatewayAck {
            gateway: gw("g1", "op1"),
            code: Some(0),
        },
    );
    assert_eq!((s.kind(), label_key(&s)), ("submitted", "submitted"));
    let s = go(
        &s,
        Event::Inclusion {
            gateway: Some(gw("g1", "op1")),
            height: 10,
            index: 2,
            code: None,
        },
    );
    assert_eq!(
        (s.kind(), label_key(&s)),
        ("committed", "committedReported")
    );
    let s = go(
        &s,
        Event::Inclusion {
            gateway: None,
            height: 10,
            index: 2,
            code: None,
        },
    );
    assert_eq!(label_key(&s), "committed");
    let s = go(
        &s,
        Event::Finality {
            height: 10,
            index: 2,
            code: 0,
        },
    );
    assert_eq!(s.kind(), "finalized");
    let s = go(
        &s,
        Event::Decision {
            decision: DecisionRef {
                decision_id: "0xd".into(),
                decision_time_ms: 1,
            },
        },
    );
    assert_eq!((s.kind(), label_key(&s)), ("in-decision", "inDecision"));
    // Every chain action is signed.
    assert!(
        !step(
            &create(Mode::Chain),
            &Event::Submit {
                requires_signature: false
            },
            &P
        )
        .legal
    );
}

#[test]
fn needs_every_gateway_to_refuse_and_a_silent_one_reopens() {
    let s = signed_chain();
    let s = go(
        &s,
        Event::GatewayAck {
            gateway: gw("g1", "op1"),
            code: Some(0x0101),
        },
    );
    let s = go(
        &s,
        Event::GatewayAck {
            gateway: gw("g2", "op2"),
            code: None,
        },
    );
    assert_eq!(s.kind(), "sending", "one silent gateway keeps it in flight");
    let s = go(
        &s,
        Event::GatewayAck {
            gateway: gw("g2", "op2"),
            code: Some(0x0201),
        },
    );
    assert_eq!(s.kind(), "rejected");
    assert!(!s.is_terminal(), "a rejection from claims alone stays open");
    let s = go(
        &s,
        Event::GatewayAck {
            gateway: gw("g3", "op3"),
            code: Some(0),
        },
    );
    assert_eq!(s.kind(), "submitted");
}

#[test]
fn a_reported_failure_stays_open_until_verified() {
    let s = go(
        &signed_chain(),
        Event::GatewayAck {
            gateway: gw("g1", "op1"),
            code: Some(0),
        },
    );
    let s = go(
        &s,
        Event::Inclusion {
            gateway: Some(gw("g1", "op1")),
            height: 3,
            index: 0,
            code: Some(7),
        },
    );
    assert_eq!(s.kind(), "failed");
    assert!(!s.is_terminal());
    let s = go(
        &s,
        Event::Finality {
            height: 3,
            index: 0,
            code: 0,
        },
    );
    assert_eq!(s.kind(), "finalized");
    let failed = go(
        &s.clone(),
        Event::Finality {
            height: 3,
            index: 0,
            code: 0,
        },
    );
    assert_eq!(failed.kind(), "finalized");
    let verified_fail = go(
        &go(
            &signed_chain(),
            Event::GatewayAck {
                gateway: gw("g1", "op1"),
                code: Some(0),
            },
        ),
        Event::Finality {
            height: 3,
            index: 0,
            code: 9,
        },
    );
    assert_eq!(verified_fail.kind(), "failed");
    assert!(verified_fail.is_terminal());
}

/// A small deterministic generator, so walks are reproducible.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % n
    }
}

fn all_events(r: &mut Lcg) -> Vec<Event> {
    let g = ["g1", "g2", "g3"][r.next(3)];
    let op = ["o1", "o2"][r.next(2)];
    let code = [0u32, 0x0101, 7][r.next(3)];
    vec![
        Event::Submit {
            requires_signature: r.next(2) == 0,
        },
        Event::WalletSigned {
            tx_id: Some("0x1".into()),
        },
        Event::WalletRejected,
        Event::Send,
        Event::Offline,
        Event::SendOk,
        Event::SendError {
            retryable: r.next(2) == 0,
            at: 1,
            error: None,
        },
        Event::Retry,
        Event::Cancel,
        Event::Rejected { reason: None },
        Event::Timeout { at: 2 },
        Event::GatewayAck {
            gateway: gw(g, op),
            code: if r.next(3) == 0 { None } else { Some(code) },
        },
        Event::Inclusion {
            gateway: if r.next(2) == 0 {
                None
            } else {
                Some(gw(g, op))
            },
            height: 5,
            index: r.next(2) as u32,
            code: Some(code),
        },
        Event::Finality {
            height: 5,
            index: 0,
            code,
        },
        Event::Decision {
            decision: DecisionRef {
                decision_id: "0xd".into(),
                decision_time_ms: 1,
            },
        },
        Event::Expired {
            gateway: Some(gw(g, op)),
        },
        Event::Replaced { gateway: None },
        Event::Reduced { amount: 3 },
    ]
}

#[test]
fn random_walks_keep_mode_terminals_and_stage_order() {
    let mut r = Lcg(6529);
    let mut kinds = std::collections::BTreeSet::new();
    for walk in 0..3000 {
        let mode = if walk % 2 == 0 {
            Mode::Server
        } else {
            Mode::Chain
        };
        let mut s = create(mode);
        let mut accepted_rank: Option<u8> = None;
        for _ in 0..30 {
            let events = all_events(&mut r);
            let e = &events[r.next(events.len())];
            let t = step(&s, e, &P);
            assert_eq!(t.state.mode(), mode, "the mode never changes");
            if s.is_terminal() {
                assert_eq!(t.state, s, "terminal states are stable ({})", e.name());
            }
            if !t.legal {
                assert_eq!(t.state, s, "an illegal event leaves the state as it was");
            }
            let n = &t.state;
            if let Some(c) = n.chain() {
                if let Some(prev) = accepted_rank
                    && !n.is_outcome()
                {
                    assert!(c.status.label.rank() >= prev, "stages never move backwards");
                }
                if !n.is_outcome() {
                    accepted_rank = Some(c.status.label.rank());
                }
            }
            kinds.insert(n.kind());
            s = t.state;
        }
    }
    for k in [
        "sending",
        "submitted",
        "committed",
        "finalized",
        "rejected",
        "failed",
        "cancelled",
        "send-failed",
    ] {
        assert!(kinds.contains(k), "{k} reached");
    }
}

#[test]
fn wire_names_match_the_web() {
    let s = State::SendFailed {
        mode: Mode::Server,
        attempt: 1,
        evidence: None,
        retryable: true,
        next_retry_at: Some(5),
        error: None,
    };
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["kind"], "send-failed");
    assert_eq!(v["mode"], "server");
    let e = serde_json::to_value(Event::SendOk).unwrap();
    assert_eq!(e["type"], "SEND_OK");
    let e = serde_json::to_value(Event::WalletSigned { tx_id: None }).unwrap();
    assert_eq!(e["type"], "WALLET_SIGNED");
}
