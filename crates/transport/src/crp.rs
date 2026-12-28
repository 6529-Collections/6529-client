//! CRP v1, the client-relay protocol (R16 section 11), as JSON text frames
//! over a WebSocket: `{"t": <type>, ...}`. Relays use the same frames to
//! talk to each other. Version 1 of these shapes; `HELLO` names the version
//! and the network, and a relay refuses any other.
//!
//! Every event travels as its exact signed fields and canonical body (the
//! shape `GET /drops/{id}/signed-events` serves), **together with the grant
//! proof its `authRef` names**, so anyone can check it with `client-events`
//! without asking 6529.io. Verification never depends on how a frame was
//! serialized: the event id is recomputed from the fields and the body is
//! hashed as given.

use client_events::revocation::SignedRevocation;
use client_events::verify::{GrantProof, SignedEvent};
use serde::{Deserialize, Serialize};

/// The protocol version this build speaks.
pub const VERSION: u32 = 1;
/// The largest frame either side accepts.
pub const MAX_FRAME_BYTES: usize = 128 * 1024;
/// The most events one `HIST` or `FETCH` answer carries.
pub const MAX_PAGE: u16 = 500;
/// The most event bytes (serialized items) one answer carries, and the most
/// one event may take: headroom under [`MAX_FRAME_BYTES`]. A relay refuses
/// a larger event (bodies by hash come with v2), and ends a `HIST` or
/// `FETCH` answer early rather than send a frame clients would drop.
pub const MAX_ITEMS_BYTES: usize = 96 * 1024;

/// The serialized size of an item, as it counts against [`MAX_ITEMS_BYTES`].
pub fn item_bytes(item: &Item) -> usize {
    serde_json::to_string(item).map_or(usize::MAX, |s| s.len())
}

/// Keeps the items that fit in [`MAX_ITEMS_BYTES`], oldest first (`newest`
/// false) or newest first (`newest` true, for a page of the newest events);
/// returns whether any were left out.
pub fn fit(items: &mut Vec<Item>, newest: bool) -> bool {
    let mut budget = MAX_ITEMS_BYTES;
    let mut keep = 0;
    let order: Vec<usize> = if newest {
        (0..items.len()).rev().collect()
    } else {
        (0..items.len()).collect()
    };
    for &i in &order {
        let n = item_bytes(&items[i]);
        if n > budget {
            break;
        }
        budget -= n;
        keep += 1;
    }
    // Never return nothing for a non-empty page: forward paging must
    // advance even past an item larger than the budget (ingest refuses
    // those, but a store may hold older ones).
    if keep == 0 && !items.is_empty() {
        keep = 1;
    }
    let cut = keep < items.len();
    if newest {
        items.drain(..items.len() - keep);
    } else {
        items.truncate(keep);
    }
    cut
}
/// A subscription that names every wave the relay carries (relay peering).
pub const ALL_WAVES: &str = "*";

/// Who opened the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Relay,
}

/// Where a subscription resumes in one wave's log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveCursor {
    pub wave: String,
    pub log_epoch: u64,
    pub rseq: u64,
}

/// An event with the proof of its grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub rseq: u64,
    pub event: SignedEvent,
    pub grant: GrantProof,
}

/// A relay's receipt for an event. Unsigned in v1: a relay signing key is a
/// follow-up (only the signer process holds keys in this repository).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAck {
    pub relay_id: String,
    pub event_id: String,
    pub received_at: u64,
}

/// The outcome of a `PUB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AckStatus {
    Accepted,
    Duplicate,
    Rejected,
}

/// Client (or peer relay) to relay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum ClientFrame {
    #[serde(rename = "HELLO")]
    Hello { v: u32, net: String, role: Role },
    /// Live events of `waves` (or [`ALL_WAVES`]). Each named cursor replays
    /// what follows it; with `from_start`, waves without a cursor replay
    /// from their beginning.
    #[serde(rename = "SUB")]
    Sub {
        sid: u64,
        waves: Vec<String>,
        #[serde(default)]
        since: Vec<WaveCursor>,
        #[serde(default)]
        from_start: bool,
    },
    #[serde(rename = "UNSUB")]
    Unsub { sid: u64 },
    #[serde(rename = "PUB")]
    Pub {
        rid: u64,
        event: Box<SignedEvent>,
        grant: Box<GrantProof>,
    },
    /// A page of one wave's log after `after` (an rseq), or its newest
    /// events without it.
    #[serde(rename = "HIST")]
    Hist {
        rid: u64,
        wave: String,
        after: Option<u64>,
        limit: u16,
    },
    #[serde(rename = "FETCH")]
    Fetch { rid: u64, ids: Vec<String> },
    /// The `(t, eventId)` of a wave's events in a time window: the input
    /// to reconciliation until Negentropy replaces it.
    #[serde(rename = "IDS")]
    Ids {
        rid: u64,
        wave: String,
        from_ms: u64,
        to_ms: u64,
    },
    /// A wallet's revocation of a device grant, with the grant it names.
    /// Answered with `ACK` (its `event_id` is the grant id).
    #[serde(rename = "PUB_REV")]
    PubRev {
        rid: u64,
        revocation: SignedRevocation,
        grant: Box<GrantProof>,
    },
    #[serde(rename = "PING")]
    Ping,
}

/// Relay to client (or peer relay).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum RelayFrame {
    #[serde(rename = "WELCOME")]
    Welcome {
        v: u32,
        relay_id: String,
        log_epoch: u64,
        net: String,
    },
    #[serde(rename = "EV")]
    Ev {
        sid: u64,
        wave: String,
        log_epoch: u64,
        #[serde(flatten)]
        item: Box<Item>,
        receipts: Vec<HostAck>,
    },
    /// The replay of one wave for a subscription is done.
    #[serde(rename = "EOSE")]
    Eose { sid: u64, wave: String, rseq: u64 },
    /// The cursor is from another log epoch or too old to replay: page
    /// through `HIST` instead.
    #[serde(rename = "RESYNC")]
    Resync { sid: u64, wave: String },
    #[serde(rename = "ACK")]
    Ack {
        rid: u64,
        event_id: String,
        status: AckStatus,
        reason: Option<String>,
        host_ack: Option<HostAck>,
    },
    #[serde(rename = "RES")]
    Res {
        rid: u64,
        log_epoch: u64,
        items: Vec<Item>,
        more: bool,
    },
    #[serde(rename = "IDS_RES")]
    IdsRes { rid: u64, ids: Vec<(u64, String)> },
    #[serde(rename = "ERR")]
    Err { rid: Option<u64>, reason: String },
    /// A revocation the relay holds: sent after `WELCOME` for every one
    /// held, and to every connection when a new one arrives.
    #[serde(rename = "REV")]
    Rev {
        revocation: SignedRevocation,
        grant: Box<GrantProof>,
    },
    #[serde(rename = "PONG")]
    Pong,
    #[serde(rename = "NOTICE")]
    Notice { msg: String },
}

/// The network tag both sides must share, so staging and production never
/// mix: `"6529-interim-<environment>"`.
pub fn net(environment: &str) -> String {
    format!("6529-interim-{environment}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_with_a_type_tag() {
        let f = ClientFrame::Sub {
            sid: 1,
            waves: vec!["w".into()],
            since: vec![WaveCursor {
                wave: "w".into(),
                log_epoch: 7,
                rseq: 3,
            }],
            from_start: false,
        };
        let text = serde_json::to_string(&f).unwrap();
        assert!(text.starts_with(r#"{"t":"SUB""#), "{text}");
        assert_eq!(serde_json::from_str::<ClientFrame>(&text).unwrap(), f);
        let minimal: ClientFrame =
            serde_json::from_str(r#"{"t":"SUB","sid":2,"waves":["*"]}"#).unwrap();
        assert!(
            matches!(minimal, ClientFrame::Sub { since, from_start: false, .. } if since.is_empty())
        );
        assert!(serde_json::from_str::<RelayFrame>(r#"{"t":"BOGUS"}"#).is_err());
        let ack = RelayFrame::Ack {
            rid: 9,
            event_id: "0x01".into(),
            status: AckStatus::Rejected,
            reason: Some("Ed25519 signature".into()),
            host_ack: None,
        };
        let text = serde_json::to_string(&ack).unwrap();
        assert!(text.contains(r#""status":"rejected""#), "{text}");
        assert_eq!(net("staging"), "6529-interim-staging");
    }
}
