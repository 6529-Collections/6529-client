//! The life of one user action (a post, a reaction, a vote) as an explicit
//! state machine: a port of the web's `lib/action-lifecycle` with the same
//! state names, event names, transition table and invariants, so the
//! desktop and the web behave alike.
//!
//! - Server mode: 6529.io's API acceptance is the end state (`submitted`,
//!   shown as "Posted"). No chain words.
//! - Chain mode: the status ladder ([`ladder`]).
//!
//! Invariants (each is a test below, as in the web's `machine.test.ts`):
//! the mode never changes; chain stages never move backwards; terminal
//! states are stable; an outcome derived from gateway claims alone stays
//! open; `SEND_OK` is accepted from `queued` and `send-failed` too; retries
//! start after 1 s and double to 30 s, and after 5 attempts only a manual
//! retry is offered. The reducer never reads a clock.

pub mod ladder;

use ladder::{ChainStatus, DecisionRef, Evidence, GatewayRef, Label, LadderEvent, Overlay};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Server,
    Chain,
}

/// Chain evidence and the ladder status derived from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProgress {
    pub evidence: Evidence,
    pub status: ChainStatus,
}

pub fn chain_progress(evidence: Evidence) -> ChainProgress {
    let status = ladder::derive(&evidence);
    ChainProgress { evidence, status }
}

/// The states, tagged by `kind` exactly as the web names them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum State {
    Draft {
        mode: Mode,
    },
    AwaitingSignature {
        mode: Mode,
    },
    Signed {
        mode: Mode,
        attempt: u32,
        evidence: Option<Evidence>,
    },
    Queued {
        mode: Mode,
        attempt: u32,
        evidence: Option<Evidence>,
    },
    Sending {
        mode: Mode,
        attempt: u32,
        evidence: Option<Evidence>,
    },
    Submitted {
        mode: Mode,
        attempt: u32,
        chain: Option<ChainProgress>,
    },
    Committed {
        mode: Mode,
        attempt: u32,
        chain: ChainProgress,
    },
    Finalized {
        mode: Mode,
        attempt: u32,
        chain: ChainProgress,
    },
    InDecision {
        mode: Mode,
        attempt: u32,
        chain: ChainProgress,
    },
    Reduced {
        mode: Mode,
        attempt: u32,
        chain: ChainProgress,
    },
    SignatureRejected {
        mode: Mode,
        reason: SignatureRejection,
    },
    SendFailed {
        mode: Mode,
        attempt: u32,
        evidence: Option<Evidence>,
        retryable: bool,
        next_retry_at: Option<i64>,
        error: Option<String>,
    },
    Rejected {
        mode: Mode,
        reason: Option<String>,
        chain: Option<ChainProgress>,
    },
    Failed {
        mode: Mode,
        reason: Option<String>,
        chain: Option<ChainProgress>,
    },
    Expired {
        mode: Mode,
        chain: Option<ChainProgress>,
    },
    Replaced {
        mode: Mode,
        chain: ChainProgress,
    },
    Cancelled {
        mode: Mode,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureRejection {
    Wallet,
    Timeout,
}

/// The events, tagged by `type` exactly as the web names them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Event {
    Submit {
        requires_signature: bool,
    },
    WalletSigned {
        tx_id: Option<String>,
    },
    WalletRejected,
    Send,
    Offline,
    SendOk,
    SendError {
        retryable: bool,
        at: i64,
        error: Option<String>,
    },
    Retry,
    Cancel,
    Rejected {
        reason: Option<String>,
    },
    Timeout {
        at: i64,
    },
    GatewayAck {
        gateway: GatewayRef,
        code: Option<u32>,
    },
    Inclusion {
        gateway: Option<GatewayRef>,
        height: u64,
        index: u32,
        code: Option<u32>,
    },
    Finality {
        height: u64,
        index: u32,
        code: u32,
    },
    Decision {
        decision: DecisionRef,
    },
    Expired {
        gateway: Option<GatewayRef>,
    },
    Replaced {
        gateway: Option<GatewayRef>,
    },
    Reduced {
        amount: u128,
    },
}

impl Event {
    /// The web's event name.
    pub fn name(&self) -> &'static str {
        match self {
            Event::Submit { .. } => "SUBMIT",
            Event::WalletSigned { .. } => "WALLET_SIGNED",
            Event::WalletRejected => "WALLET_REJECTED",
            Event::Send => "SEND",
            Event::Offline => "OFFLINE",
            Event::SendOk => "SEND_OK",
            Event::SendError { .. } => "SEND_ERROR",
            Event::Retry => "RETRY",
            Event::Cancel => "CANCEL",
            Event::Rejected { .. } => "REJECTED",
            Event::Timeout { .. } => "TIMEOUT",
            Event::GatewayAck { .. } => "GATEWAY_ACK",
            Event::Inclusion { .. } => "INCLUSION",
            Event::Finality { .. } => "FINALITY",
            Event::Decision { .. } => "DECISION",
            Event::Expired { .. } => "EXPIRED",
            Event::Replaced { .. } => "REPLACED",
            Event::Reduced { .. } => "REDUCED",
        }
    }

    fn ladder_event(&self) -> Option<LadderEvent> {
        use ladder::DropReason;
        let drop = |gateway: &Option<GatewayRef>, reason| match gateway {
            Some(g) => LadderEvent::DropClaim {
                gateway: g.clone(),
                reason,
            },
            None => LadderEvent::DropVerified { reason },
        };
        Some(match self {
            Event::GatewayAck {
                gateway,
                code: Some(code),
            } => LadderEvent::SubmitAnswer {
                gateway: gateway.clone(),
                code: *code,
            },
            Event::GatewayAck {
                gateway,
                code: None,
            } => LadderEvent::SubmitSilent {
                gateway: gateway.clone(),
            },
            Event::Inclusion {
                gateway: None,
                height,
                index,
                ..
            } => LadderEvent::InclusionVerified {
                height: *height,
                index: *index,
            },
            Event::Inclusion {
                gateway: Some(g),
                height,
                index,
                code,
            } => LadderEvent::InclusionClaim {
                gateway: g.clone(),
                height: *height,
                index: *index,
                code: code.unwrap_or(0),
            },
            Event::Finality {
                height,
                index,
                code,
            } => LadderEvent::ResultVerified {
                height: *height,
                index: *index,
                code: *code,
            },
            Event::Decision { decision } => LadderEvent::DecisionVerified {
                decision: decision.clone(),
            },
            Event::Expired { gateway } => drop(gateway, DropReason::Expired),
            Event::Replaced { gateway } => drop(gateway, DropReason::Replaced),
            Event::Reduced { amount } => LadderEvent::Reduced { amount: *amount },
            _ => return None,
        })
    }
}

/// Automatic retry schedule for retryable send failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    pub base_delay_ms: i64,
    pub factor: i64,
    pub max_delay_ms: i64,
    pub max_auto_attempts: u32,
}

pub const DEFAULT_RETRY_POLICY: RetryPolicy = RetryPolicy {
    base_delay_ms: 1_000,
    factor: 2,
    max_delay_ms: 30_000,
    max_auto_attempts: 5,
};

/// Epoch ms of the next automatic retry after `attempt` failed at `at`.
pub fn next_retry_at(attempt: u32, at: i64, policy: &RetryPolicy) -> Option<i64> {
    if attempt >= policy.max_auto_attempts {
        return None;
    }
    let exp = attempt.saturating_sub(1).min(30);
    let delay = policy
        .base_delay_ms
        .saturating_mul(policy.factor.saturating_pow(exp));
    Some(at + delay.min(policy.max_delay_ms))
}

pub fn create(mode: Mode) -> State {
    State::Draft { mode }
}

impl State {
    pub fn mode(&self) -> Mode {
        match self {
            State::Draft { mode }
            | State::AwaitingSignature { mode }
            | State::Signed { mode, .. }
            | State::Queued { mode, .. }
            | State::Sending { mode, .. }
            | State::Submitted { mode, .. }
            | State::Committed { mode, .. }
            | State::Finalized { mode, .. }
            | State::InDecision { mode, .. }
            | State::Reduced { mode, .. }
            | State::SignatureRejected { mode, .. }
            | State::SendFailed { mode, .. }
            | State::Rejected { mode, .. }
            | State::Failed { mode, .. }
            | State::Expired { mode, .. }
            | State::Replaced { mode, .. }
            | State::Cancelled { mode } => *mode,
        }
    }

    /// The web's `kind` string.
    pub fn kind(&self) -> &'static str {
        match self {
            State::Draft { .. } => "draft",
            State::AwaitingSignature { .. } => "awaiting-signature",
            State::Signed { .. } => "signed",
            State::Queued { .. } => "queued",
            State::Sending { .. } => "sending",
            State::Submitted { .. } => "submitted",
            State::Committed { .. } => "committed",
            State::Finalized { .. } => "finalized",
            State::InDecision { .. } => "in-decision",
            State::Reduced { .. } => "reduced",
            State::SignatureRejected { .. } => "signature-rejected",
            State::SendFailed { .. } => "send-failed",
            State::Rejected { .. } => "rejected",
            State::Failed { .. } => "failed",
            State::Expired { .. } => "expired",
            State::Replaced { .. } => "replaced",
            State::Cancelled { .. } => "cancelled",
        }
    }

    fn chain(&self) -> Option<&ChainProgress> {
        match self {
            State::Submitted { chain, .. }
            | State::Rejected { chain, .. }
            | State::Failed { chain, .. }
            | State::Expired { chain, .. } => chain.as_ref(),
            State::Committed { chain, .. }
            | State::Finalized { chain, .. }
            | State::InDecision { chain, .. }
            | State::Reduced { chain, .. }
            | State::Replaced { chain, .. } => Some(chain),
            _ => None,
        }
    }

    fn pre_acceptance(&self) -> Option<(Mode, u32, Option<Evidence>)> {
        match self {
            State::Signed {
                mode,
                attempt,
                evidence,
            }
            | State::Queued {
                mode,
                attempt,
                evidence,
            }
            | State::Sending {
                mode,
                attempt,
                evidence,
            }
            | State::SendFailed {
                mode,
                attempt,
                evidence,
                ..
            } => Some((*mode, *attempt, evidence.clone())),
            _ => None,
        }
    }

    fn is_outcome(&self) -> bool {
        matches!(
            self,
            State::Rejected { .. }
                | State::Failed { .. }
                | State::Expired { .. }
                | State::Replaced { .. }
                | State::Cancelled { .. }
        )
    }

    /// An outcome derived from gateway claims alone stays open to evidence.
    fn is_open_outcome(&self) -> bool {
        self.is_outcome()
            && self.mode() == Mode::Chain
            && self.chain().is_some_and(|c| {
                !c.status.verified
                    && c.status
                        .overlay
                        .is_some_and(|o| overlay_kind(o) == self.kind())
            })
    }

    /// True when no event can change the state. Server `submitted` is terminal.
    pub fn is_terminal(&self) -> bool {
        if let State::Submitted { mode, .. } = self {
            return *mode == Mode::Server;
        }
        self.is_outcome() && !self.is_open_outcome()
    }

    fn stage_rank(&self) -> u8 {
        match self.chain() {
            Some(c) => c.status.label.rank(),
            None if matches!(self, State::Submitted { .. }) => Label::Submitted.rank(),
            None => Label::Signed.rank(),
        }
    }

    fn evidence(&self) -> Option<Evidence> {
        match self.pre_acceptance() {
            Some((_, _, e)) => e,
            None => self.chain().map(|c| c.evidence.clone()),
        }
    }
}

fn overlay_kind(o: Overlay) -> &'static str {
    match o {
        Overlay::Rejected => "rejected",
        Overlay::Failed => "failed",
        Overlay::Expired => "expired",
        Overlay::Replaced => "replaced",
        Overlay::Reduced => "reduced",
    }
}

/// The result of one transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    pub state: State,
    /// False when the event does not apply; `state` is then the input.
    pub legal: bool,
}

fn send_failed(
    mode: Mode,
    attempt: u32,
    evidence: Option<Evidence>,
    at: i64,
    error: Option<String>,
    p: &RetryPolicy,
) -> State {
    State::SendFailed {
        mode,
        attempt,
        evidence,
        retryable: true,
        next_retry_at: next_retry_at(attempt, at, p),
        error,
    }
}

/// The client-event table (`TRANSITIONS` in the web's machine.ts).
fn client_step(state: &State, event: &Event, p: &RetryPolicy) -> Option<State> {
    let chain_of_pre = |e: &Option<Evidence>| e.clone().map(chain_progress);
    match (state, event) {
        (State::Draft { mode }, Event::Submit { requires_signature }) => {
            if *requires_signature {
                Some(State::AwaitingSignature { mode: *mode })
            } else if *mode == Mode::Chain {
                None // every chain action is signed
            } else {
                Some(State::Sending {
                    mode: *mode,
                    attempt: 1,
                    evidence: None,
                })
            }
        }
        (State::AwaitingSignature { mode }, Event::WalletSigned { tx_id }) => match (mode, tx_id) {
            (Mode::Server, _) => Some(State::Signed {
                mode: *mode,
                attempt: 0,
                evidence: None,
            }),
            (Mode::Chain, Some(tx)) => Some(State::Signed {
                mode: *mode,
                attempt: 0,
                evidence: Some(ladder::initial_evidence(tx)),
            }),
            (Mode::Chain, None) => None,
        },
        (State::AwaitingSignature { mode }, Event::WalletRejected) => {
            Some(State::SignatureRejected {
                mode: *mode,
                reason: SignatureRejection::Wallet,
            })
        }
        (State::AwaitingSignature { mode }, Event::Timeout { .. }) => {
            Some(State::SignatureRejected {
                mode: *mode,
                reason: SignatureRejection::Timeout,
            })
        }
        (State::SignatureRejected { mode, .. }, Event::Retry) => {
            Some(State::AwaitingSignature { mode: *mode })
        }
        (
            State::Draft { mode }
            | State::AwaitingSignature { mode }
            | State::Signed { mode, .. }
            | State::Queued { mode, .. }
            | State::SendFailed { mode, .. }
            | State::SignatureRejected { mode, .. },
            Event::Cancel,
        ) => Some(State::Cancelled { mode: *mode }),
        // A server-mode echo or response can both report acceptance.
        (
            State::Submitted {
                mode: Mode::Server, ..
            },
            Event::SendOk,
        ) => Some(state.clone()),
        _ => {
            let (mode, attempt, evidence) = state.pre_acceptance()?;
            let kind = state.kind();
            match event {
                Event::Send if matches!(kind, "signed" | "queued") => Some(State::Sending {
                    mode,
                    attempt: attempt + 1,
                    evidence,
                }),
                Event::Retry if kind == "send-failed" => Some(State::Sending {
                    mode,
                    attempt: attempt + 1,
                    evidence,
                }),
                Event::Offline if kind == "queued" => Some(state.clone()),
                Event::Offline => Some(State::Queued {
                    mode,
                    attempt,
                    evidence,
                }),
                Event::Timeout { at } if kind == "sending" => Some(send_failed(
                    mode,
                    attempt,
                    evidence,
                    *at,
                    Some("timeout".into()),
                    p,
                )),
                Event::Timeout { .. } if kind == "queued" => Some(State::Expired {
                    mode,
                    chain: chain_of_pre(&evidence),
                }),
                // A request can reach the server after its response failed.
                Event::SendOk if kind != "signed" && mode == Mode::Server => {
                    Some(State::Submitted {
                        mode,
                        attempt,
                        chain: None,
                    })
                }
                Event::Rejected { reason }
                    if matches!(kind, "sending" | "send-failed") && mode == Mode::Server =>
                {
                    Some(State::Rejected {
                        mode,
                        reason: reason.clone(),
                        chain: None,
                    })
                }
                Event::SendError {
                    retryable,
                    at,
                    error,
                } if kind == "sending" => Some(if *retryable {
                    send_failed(mode, attempt, evidence, *at, error.clone(), p)
                } else {
                    State::Failed {
                        mode,
                        reason: error.clone(),
                        chain: chain_of_pre(&evidence),
                    }
                }),
                // A late answer to the request that already failed.
                Event::SendError {
                    retryable, error, ..
                } if kind == "send-failed" => Some(if *retryable {
                    state.clone()
                } else {
                    State::Failed {
                        mode,
                        reason: error.clone(),
                        chain: chain_of_pre(&evidence),
                    }
                }),
                _ => None,
            }
        }
    }
}

/// The state the ladder's derived status puts a chain action in.
fn chain_state(state: &State, progress: ChainProgress) -> Option<State> {
    let status = progress.status.clone();
    let mode = Mode::Chain;
    if ladder::is_final_overlay(status.overlay) {
        return Some(match status.overlay? {
            Overlay::Rejected => State::Rejected {
                mode,
                reason: None,
                chain: Some(progress),
            },
            Overlay::Failed => State::Failed {
                mode,
                reason: None,
                chain: Some(progress),
            },
            Overlay::Expired => State::Expired {
                mode,
                chain: Some(progress),
            },
            Overlay::Replaced => State::Replaced {
                mode,
                chain: progress,
            },
            Overlay::Reduced => return None,
        });
    }
    if status.label.rank() < state.stage_rank() {
        return None; // chain stages only move forward
    }
    let attempt = match state {
        State::Signed { attempt, .. }
        | State::Queued { attempt, .. }
        | State::Sending { attempt, .. }
        | State::SendFailed { attempt, .. }
        | State::Submitted { attempt, .. }
        | State::Committed { attempt, .. }
        | State::Finalized { attempt, .. }
        | State::InDecision { attempt, .. }
        | State::Reduced { attempt, .. } => *attempt,
        _ => 1,
    };
    if status.label == Label::Signed {
        if let Some((m, a, _)) = state.pre_acceptance() {
            let evidence = Some(progress.evidence);
            return Some(match state {
                State::Signed { .. } => State::Signed {
                    mode: m,
                    attempt: a,
                    evidence,
                },
                State::Queued { .. } => State::Queued {
                    mode: m,
                    attempt: a,
                    evidence,
                },
                State::Sending { .. } => State::Sending {
                    mode: m,
                    attempt: a,
                    evidence,
                },
                State::SendFailed {
                    retryable,
                    next_retry_at,
                    error,
                    ..
                } => State::SendFailed {
                    mode: m,
                    attempt: a,
                    evidence,
                    retryable: *retryable,
                    next_retry_at: *next_retry_at,
                    error: error.clone(),
                },
                _ => return None,
            });
        }
        // Another gateway's answer outweighed the refusals: in flight again.
        return matches!(state, State::Rejected { .. }).then(|| State::Sending {
            mode,
            attempt,
            evidence: Some(progress.evidence),
        });
    }
    if status.overlay == Some(Overlay::Reduced) {
        return Some(State::Reduced {
            mode,
            attempt,
            chain: progress,
        });
    }
    Some(match status.label {
        Label::Submitted => State::Submitted {
            mode,
            attempt,
            chain: Some(progress),
        },
        Label::Committed => State::Committed {
            mode,
            attempt,
            chain: progress,
        },
        Label::Finalized => State::Finalized {
            mode,
            attempt,
            chain: progress,
        },
        Label::InDecision => State::InDecision {
            mode,
            attempt,
            chain: progress,
        },
        Label::Signed => return None,
    })
}

/// Pure transition. Illegal events return the input state with `legal: false`.
pub fn step(state: &State, event: &Event, policy: &RetryPolicy) -> Transition {
    if let Some(ladder_event) = event.ladder_event() {
        if state.mode() != Mode::Chain {
            return Transition {
                state: state.clone(),
                legal: false,
            };
        }
        if state.is_terminal() {
            // Late gateway answers after the outcome is settled are expected.
            return Transition {
                state: state.clone(),
                legal: true,
            };
        }
        let next = state
            .evidence()
            .and_then(|e| chain_state(state, chain_progress(ladder::apply(&e, &ladder_event))));
        return match next {
            Some(s) => Transition {
                state: s,
                legal: true,
            },
            None => Transition {
                state: state.clone(),
                legal: false,
            },
        };
    }
    match client_step(state, event, policy) {
        Some(s) => Transition {
            state: s,
            legal: true,
        },
        None => Transition {
            state: state.clone(),
            legal: false,
        },
    }
}

/// The label key for a state (`labels.ts`): server mode never uses chain
/// words; its accepted state reads "posted".
pub fn label_key(state: &State) -> &'static str {
    match state {
        State::Submitted { chain: None, .. } => "posted",
        State::Submitted { chain: Some(c), .. }
        | State::Committed { chain: c, .. }
        | State::Finalized { chain: c, .. }
        | State::InDecision { chain: c, .. }
        | State::Reduced { chain: c, .. }
        | State::Replaced { chain: c, .. } => chain_copy_key(&c.status),
        State::Rejected { chain, .. }
        | State::Failed { chain, .. }
        | State::Expired { chain, .. } => match chain {
            Some(c)
                if c.status
                    .overlay
                    .is_some_and(|o| overlay_kind(o) == state.kind()) =>
            {
                chain_copy_key(&c.status)
            }
            _ => state.kind(),
        },
        _ => state.kind(),
    }
}

fn chain_copy_key(s: &ChainStatus) -> &'static str {
    if let Some(o) = s.overlay {
        return overlay_kind(o);
    }
    match s.label {
        Label::Committed if s.verified => "committed",
        Label::Committed => "committedReported",
        Label::InDecision => "inDecision",
        Label::Signed => "signed",
        Label::Submitted => "submitted",
        Label::Finalized => "finalized",
    }
}

#[cfg(test)]
mod tests;
