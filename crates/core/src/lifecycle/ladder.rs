//! The status ladder for chain actions, a pure function of evidence. A
//! port of the web's `lib/chain/status-ladder.ts` (P41 section 5.3, P30
//! section 10.4) with the same labels, overlays and rules:
//!
//! `signed -> submitted -> committed -> finalized -> in-decision`, with the
//! overlays `rejected`, `failed`, `expired`, `replaced`, `reduced`.
//!
//! Evidence only accumulates, so labels never move backwards. Every status
//! is a claim until verified (GW5).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CHAIN_STATUS_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Label {
    Signed,
    Submitted,
    Committed,
    Finalized,
    InDecision,
}

impl Label {
    /// `CHAIN_LABEL_RANK`: a stage never moves to a lower rank.
    pub fn rank(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Overlay {
    Rejected,
    Failed,
    Expired,
    Replaced,
    Reduced,
}

/// Overlays after which nothing further can change the transaction's fate.
pub fn is_final_overlay(o: Option<Overlay>) -> bool {
    matches!(
        o,
        Some(Overlay::Rejected | Overlay::Failed | Overlay::Expired | Overlay::Replaced)
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DropReason {
    Expired,
    Replaced,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GatewayRef {
    pub id: String,
    /// Operator identity; GW4 counts distinct operators, not endpoints.
    pub operator: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inclusion {
    pub height: u64,
    pub index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRef {
    pub decision_id: String,
    pub decision_time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainStatus {
    pub v: u32,
    pub tx_id: String,
    pub label: Label,
    pub overlay: Option<Overlay>,
    pub verified: bool,
    pub reported_by: usize,
    pub inclusion: Option<Inclusion>,
    pub result_code: Option<u32>,
    pub decision: Option<DecisionRef>,
    pub conflict: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionEvidence {
    pub operator: String,
    /// None: the gateway did not answer.
    pub code: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionClaim {
    pub operator: String,
    pub height: u64,
    pub index: u32,
    pub code: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropClaim {
    pub operator: String,
    pub reason: DropReason,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub tx_id: String,
    pub submissions: BTreeMap<String, SubmissionEvidence>,
    pub inclusion_claims: BTreeMap<String, InclusionClaim>,
    pub drop_claims: BTreeMap<String, DropClaim>,
    pub verified_inclusion: Option<Inclusion>,
    pub verified_result: Option<(Inclusion, u32)>,
    pub verified_decision: Option<DecisionRef>,
    pub verified_drop: Option<DropReason>,
    pub reduced_to: Option<u128>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum LadderEvent {
    SubmitAnswer {
        gateway: GatewayRef,
        code: u32,
    },
    SubmitSilent {
        gateway: GatewayRef,
    },
    InclusionClaim {
        gateway: GatewayRef,
        height: u64,
        index: u32,
        code: u32,
    },
    DropClaim {
        gateway: GatewayRef,
        reason: DropReason,
    },
    InclusionVerified {
        height: u64,
        index: u32,
    },
    ResultVerified {
        height: u64,
        index: u32,
        code: u32,
    },
    DecisionVerified {
        decision: DecisionRef,
    },
    DropVerified {
        reason: DropReason,
    },
    Reduced {
        amount: u128,
    },
}

/// P40: a gateway refusal is a code in 0x0100..=0x03ff.
pub fn is_refusal_code(code: u32) -> bool {
    (0x0100..=0x03ff).contains(&code)
}

pub fn initial_evidence(tx_id: &str) -> Evidence {
    Evidence {
        tx_id: tx_id.into(),
        submissions: BTreeMap::new(),
        inclusion_claims: BTreeMap::new(),
        drop_claims: BTreeMap::new(),
        verified_inclusion: None,
        verified_result: None,
        verified_decision: None,
        verified_drop: None,
        reduced_to: None,
    }
}

fn with_submission(mut e: Evidence, gateway: &GatewayRef, code: Option<u32>) -> Evidence {
    if let Some(previous) = e.submissions.get(&gateway.id) {
        // An answer is never overwritten by a later silence; a code 0 stays.
        if (code.is_none() && previous.code.is_some()) || previous.code == Some(0) {
            return e;
        }
    }
    e.submissions.insert(
        gateway.id.clone(),
        SubmissionEvidence {
            operator: gateway.operator.clone(),
            code,
        },
    );
    e
}

/// Folds one observation into the evidence. Pure.
pub fn apply(e: &Evidence, event: &LadderEvent) -> Evidence {
    let mut e = e.clone();
    match event {
        LadderEvent::SubmitAnswer { gateway, code } => {
            return with_submission(e, gateway, Some(*code));
        }
        LadderEvent::SubmitSilent { gateway } => return with_submission(e, gateway, None),
        LadderEvent::InclusionClaim {
            gateway,
            height,
            index,
            code,
        } => {
            e.inclusion_claims.insert(
                gateway.id.clone(),
                InclusionClaim {
                    operator: gateway.operator.clone(),
                    height: *height,
                    index: *index,
                    code: *code,
                },
            );
        }
        LadderEvent::DropClaim { gateway, reason } => {
            e.drop_claims.insert(
                gateway.id.clone(),
                DropClaim {
                    operator: gateway.operator.clone(),
                    reason: *reason,
                },
            );
        }
        LadderEvent::InclusionVerified { height, index } => {
            e.verified_inclusion = Some(Inclusion {
                height: *height,
                index: *index,
            });
        }
        LadderEvent::ResultVerified {
            height,
            index,
            code,
        } => {
            let inc = Inclusion {
                height: *height,
                index: *index,
            };
            e.verified_inclusion = e.verified_inclusion.or(Some(inc));
            e.verified_result = Some((inc, *code));
        }
        LadderEvent::DecisionVerified { decision } => e.verified_decision = Some(decision.clone()),
        LadderEvent::DropVerified { reason } => e.verified_drop = Some(*reason),
        LadderEvent::Reduced { amount } => e.reduced_to = Some(*amount),
    }
    e
}

struct ClaimGroup {
    inclusion: Inclusion,
    code: u32,
    operators: usize,
}

fn distinct<'a>(ops: impl Iterator<Item = &'a str>) -> usize {
    ops.collect::<BTreeSet<_>>().len()
}

fn inclusion_groups(e: &Evidence) -> Vec<ClaimGroup> {
    let mut groups: Vec<(Inclusion, u32, Vec<&str>)> = Vec::new();
    for c in e.inclusion_claims.values() {
        let inc = Inclusion {
            height: c.height,
            index: c.index,
        };
        match groups
            .iter_mut()
            .find(|(i, code, _)| *i == inc && *code == c.code)
        {
            Some(g) => g.2.push(&c.operator),
            None => groups.push((inc, c.code, vec![&c.operator])),
        }
    }
    let mut out: Vec<ClaimGroup> = groups
        .into_iter()
        .map(|(inclusion, code, ops)| ClaimGroup {
            inclusion,
            code,
            operators: distinct(ops.into_iter()),
        })
        .collect();
    // Stable: the first-seen group wins ties, as Array.prototype.sort does.
    out.sort_by_key(|g| std::cmp::Reverse(g.operators));
    out
}

fn positive_label(e: &Evidence, claimed: bool) -> Label {
    if let Some((_, 0)) = e.verified_result {
        return if e.verified_decision.is_none() {
            Label::Finalized
        } else {
            Label::InDecision
        };
    }
    if e.verified_inclusion.is_some() || claimed {
        return Label::Committed;
    }
    if e.submissions.values().any(|s| s.code == Some(0)) {
        Label::Submitted
    } else {
        Label::Signed
    }
}

fn is_rejected(e: &Evidence, label: Label) -> bool {
    label == Label::Signed
        && !e.submissions.is_empty()
        && e.submissions
            .values()
            .all(|s| s.code.is_some_and(is_refusal_code))
}

fn base(
    e: &Evidence,
    label: Label,
    overlay: Option<Overlay>,
    verified: bool,
    reported_by: usize,
) -> ChainStatus {
    ChainStatus {
        v: CHAIN_STATUS_VERSION,
        tx_id: e.tx_id.clone(),
        label,
        overlay,
        verified,
        reported_by,
        inclusion: None,
        result_code: None,
        decision: None,
        conflict: false,
    }
}

fn with_reduction(mut s: ChainStatus, e: &Evidence) -> ChainStatus {
    if s.overlay.is_none() && e.reduced_to.is_some() {
        s.overlay = Some(Overlay::Reduced);
    }
    s
}

/// The one status a user sees for this evidence (P41 section 5.3).
pub fn derive(e: &Evidence) -> ChainStatus {
    if let Some((inc, code)) = e.verified_result {
        let ok = code == 0;
        let mut s = base(
            e,
            positive_label(e, true),
            if ok { None } else { Some(Overlay::Failed) },
            true,
            0,
        );
        s.inclusion = Some(inc);
        s.result_code = Some(code);
        s.decision = if ok {
            e.verified_decision.clone()
        } else {
            None
        };
        return with_reduction(s, e);
    }
    if let Some(reason) = e.verified_drop {
        let overlay = match reason {
            DropReason::Expired => Overlay::Expired,
            DropReason::Replaced => Overlay::Replaced,
        };
        return with_reduction(base(e, positive_label(e, false), Some(overlay), true, 0), e);
    }
    let groups = inclusion_groups(e);
    let top = groups.first();
    let label = positive_label(e, top.is_some());
    if top.is_some() || e.verified_inclusion.is_some() {
        let failed_claim = top.is_some_and(|t| t.code != 0);
        let mut s = base(
            e,
            label,
            if failed_claim {
                Some(Overlay::Failed)
            } else {
                None
            },
            e.verified_inclusion.is_some() && !failed_claim,
            top.map_or(0, |t| t.operators),
        );
        s.inclusion = e.verified_inclusion.or(top.map(|t| t.inclusion));
        s.result_code = top.map(|t| t.code);
        s.conflict = groups.len() > 1;
        return with_reduction(s, e);
    }
    if !e.drop_claims.is_empty() {
        let replaced: Vec<&DropClaim> = e
            .drop_claims
            .values()
            .filter(|c| c.reason == DropReason::Replaced)
            .collect();
        let (overlay, ops) = if replaced.is_empty() {
            (
                Overlay::Expired,
                distinct(e.drop_claims.values().map(|c| c.operator.as_str())),
            )
        } else {
            (
                Overlay::Replaced,
                distinct(replaced.iter().map(|c| c.operator.as_str())),
            )
        };
        return base(e, label, Some(overlay), false, ops);
    }
    let reported = if label == Label::Submitted {
        distinct(
            e.submissions
                .values()
                .filter(|s| s.code == Some(0))
                .map(|s| s.operator.as_str()),
        )
    } else {
        0
    };
    with_reduction(
        base(
            e,
            label,
            if is_rejected(e, label) {
                Some(Overlay::Rejected)
            } else {
                None
            },
            false,
            reported,
        ),
        e,
    )
}
