//! Contract section 6 receiver rules applied to the local timeline (the
//! web's `lib/e2ee/engine/messages.ts`): messages, edits, deletes and
//! reactions. The caller loads the target into `rt.messages` first.

use crate::engine::GroupRuntime;
use crate::payload::{Payload, PayloadBody};
use crate::records::{MessageKind, SignedVersion, StoredGroup, StoredMessage};
use std::collections::BTreeMap;

/// Where a payload came from.
#[derive(Clone, Debug)]
pub struct PayloadMeta {
    pub g: String,
    pub seq: u64,
    pub server_ts: i64,
    pub sender_profile_id: Option<String>,
    pub sender_device_key: Option<String>,
    pub sig_ok: bool,
    pub epoch: Option<u64>,
    pub body: Option<String>,
    pub sig: Option<String>,
    pub pending: bool,
}

pub fn undecryptable_id(seq: u64) -> String {
    format!("undecryptable-{seq}")
}

/// The entry shown for a message this device could not decrypt.
pub fn placeholder_message(g: &str, seq: u64, server_ts: i64, epoch: u64) -> StoredMessage {
    StoredMessage {
        id: undecryptable_id(seq),
        g: g.into(),
        seq,
        kind: MessageKind::Message,
        sender_profile_id: None,
        sender_device_key: None,
        ts: server_ts,
        server_ts,
        text: String::new(),
        mentions: vec![],
        reply: None,
        attachments: vec![],
        edited_at: None,
        deleted: false,
        reactions: BTreeMap::new(),
        sig_ok: false,
        undecryptable: true,
        pending: false,
        notice: None,
        epoch: Some(epoch),
        body: None,
        sig: None,
        latest_edit: None,
        imported: None,
    }
}

fn signed_version(meta: &PayloadMeta) -> Option<SignedVersion> {
    Some(SignedVersion {
        epoch: meta.epoch?,
        body: meta.body.clone()?,
        sig: meta.sig.clone()?,
        sender_device_key: meta.sender_device_key.clone()?,
    })
}

/// Edit and delete only by a device of the original sender's profile.
fn same_author(target: &StoredMessage, meta: &PayloadMeta) -> bool {
    target.kind == MessageKind::Message
        && !target.undecryptable
        && target.sender_profile_id.is_some()
        && target.sender_profile_id == meta.sender_profile_id
}

fn apply_reaction(target: &mut StoredMessage, reaction: &str, profile: &str, on: bool) -> bool {
    let current = target.reactions.get(reaction).cloned().unwrap_or_default();
    let has = current.iter().any(|p| p == profile);
    if on == has {
        return false;
    }
    let next: Vec<String> = if on {
        current.into_iter().chain([profile.to_string()]).collect()
    } else {
        current.into_iter().filter(|p| p != profile).collect()
    };
    if next.is_empty() {
        target.reactions.remove(reaction);
    } else {
        target.reactions.insert(reaction.to_string(), next);
    }
    true
}

/// Applies a payload to the timeline; returns whether anything changed.
/// Payloads failing the sender-signature check only render as messages
/// (flagged) and never edit, delete or react.
pub fn apply_payload(rt: &mut GroupRuntime, payload: &Payload, meta: &PayloadMeta) -> bool {
    match &payload.body {
        PayloadBody::Msg {
            text,
            mentions,
            reply,
            att,
            imp,
        } => {
            let existing = rt.messages.get(&payload.id);
            if existing.is_some_and(|e| !e.pending) {
                return false;
            }
            let m = StoredMessage {
                id: payload.id.clone(),
                g: meta.g.clone(),
                seq: meta.seq,
                kind: MessageKind::Message,
                sender_profile_id: meta.sender_profile_id.clone(),
                sender_device_key: meta.sender_device_key.clone(),
                ts: payload.ts,
                server_ts: meta.server_ts,
                text: text.clone(),
                mentions: mentions.clone(),
                reply: reply.clone(),
                attachments: att.clone(),
                edited_at: existing.and_then(|e| e.edited_at),
                deleted: existing.is_some_and(|e| e.deleted),
                reactions: existing.map(|e| e.reactions.clone()).unwrap_or_default(),
                sig_ok: meta.sig_ok,
                undecryptable: false,
                pending: meta.pending,
                notice: None,
                epoch: meta.epoch,
                body: meta.body.clone(),
                sig: meta.sig.clone(),
                latest_edit: existing.and_then(|e| e.latest_edit.clone()),
                imported: imp.clone(),
            };
            rt.put_message(m);
            true
        }
        _ if !meta.sig_ok => false,
        body => {
            let Some(target) = rt.messages.get_mut(payload.target()) else {
                return false;
            };
            if target.kind != MessageKind::Message {
                return false;
            }
            let changed = match body {
                PayloadBody::Edit { text, mentions, .. } => {
                    if !same_author(target, meta) || target.deleted {
                        return false;
                    }
                    target.text = text.clone();
                    target.mentions = mentions.clone();
                    target.edited_at = Some(payload.ts);
                    target.latest_edit = Some(signed_version(meta));
                    true
                }
                PayloadBody::Del { .. } => {
                    if !same_author(target, meta) || target.deleted {
                        return false;
                    }
                    target.deleted = true;
                    target.text.clear();
                    target.attachments.clear();
                    target.mentions.clear();
                    target.latest_edit = Some(None);
                    true
                }
                PayloadBody::React { r, .. } | PayloadBody::Unreact { r, .. } => {
                    let on = matches!(body, PayloadBody::React { .. });
                    match &meta.sender_profile_id {
                        Some(p) => apply_reaction(target, r, p, on),
                        None => false,
                    }
                }
                PayloadBody::Msg { .. } => false,
            };
            if changed {
                let id = target.id.clone();
                rt.dirty.insert(id);
            }
            changed
        }
    }
}

/// Applies a change this device made (it cannot decrypt its own messages).
pub fn apply_own(rt: &mut GroupRuntime, payload: &Payload, profile: &str, device_key: &str) {
    let meta = PayloadMeta {
        g: rt.record.g.clone(),
        seq: 0,
        server_ts: payload.ts,
        sender_profile_id: Some(profile.to_string()),
        sender_device_key: Some(device_key.to_string()),
        sig_ok: true,
        epoch: None,
        body: None,
        sig: None,
        pending: true,
    };
    apply_payload(rt, payload, &meta);
}

/// Runs `change` on `target` as the log has it, then puts this device's own
/// changes that the log has not reached back on top, in the order they are
/// sent. The caller loads `target` first.
pub fn at_log(
    rt: &mut GroupRuntime,
    target: &str,
    profile: &str,
    device_key: &str,
    change: impl FnOnce(&mut GroupRuntime),
) {
    if let Some(m) = rt.record.settled.remove(target) {
        rt.put_message(m);
    }
    change(rt);
    let mut queued: Vec<_> = rt.outbox.values().collect();
    queued.sort_by_key(|o| (o.created_at, &o.id));
    let ahead: Vec<Payload> = rt
        .record
        .sent_changes
        .values()
        .chain(queued.into_iter().map(|o| &o.payload))
        .filter(|p| p.t() != "msg" && p.target() == target)
        .cloned()
        .collect();
    if ahead.is_empty() {
        return;
    }
    if let Some(m) = rt.messages.get(target).cloned() {
        rt.record.settled.insert(target.to_string(), m);
    }
    for payload in &ahead {
        apply_own(rt, payload, profile, device_key);
    }
}

/// The messages this device's own changes are ahead of, with only the changes
/// the service accepted: queued ones may still be refused.
pub fn accepted(
    record: &StoredGroup,
    profile: &str,
    device_key: &str,
) -> BTreeMap<String, StoredMessage> {
    if record.settled.is_empty() {
        return BTreeMap::new();
    }
    let mut rt = GroupRuntime::new(record.clone());
    rt.messages = std::mem::take(&mut rt.record.settled);
    for payload in record.sent_changes.values() {
        apply_own(&mut rt, payload, profile, device_key);
    }
    rt.messages
}

/// The log is not read any further: accepted changes stay, queued ones are
/// undone, and no earlier copy of a message is kept.
pub fn settle_all(rt: &mut GroupRuntime, profile: &str, device_key: &str) {
    for m in accepted(&rt.record, profile, device_key).into_values() {
        rt.put_message(m);
    }
    rt.record.sent_changes.clear();
    rt.record.settled.clear();
}

#[cfg(test)]
mod tests {
    //! Receiver rules from the web's `__tests__/lib/e2ee/messages.test.ts`.
    use super::*;
    use crate::records::{ConversationKind, GroupMetadata, GroupStatus, StoredGroup};

    const A: &str = "00000000000000000000000000000001";
    const B: &str = "00000000000000000000000000000002";

    fn rt() -> GroupRuntime {
        GroupRuntime::new(StoredGroup {
            g: "0x00".into(),
            status: GroupStatus::Active,
            metadata: GroupMetadata {
                v: 1,
                g: "0x00".into(),
                kind: ConversationKind::Group,
                name: None,
                admins: vec![],
                created_by: "alice".into(),
                history: "from_join".into(),
            },
            cursor: 0,
            epoch: 0,
            epoch_fp: String::new(),
            epoch_fps: BTreeMap::new(),
            commit_key: String::new(),
            members: vec![],
            split_view: false,
            invalid_reason: None,
            delayed: false,
            leaving: vec![],
            bad_grants: vec![],
            activity: BTreeMap::new(),
            last_self_update_at: 0,
            self_update_requested: false,
            roster_check_needed: false,
            sent_seqs: vec![],
            sent_changes: BTreeMap::new(),
            settled: BTreeMap::new(),
            read_seq: 0,
            created_at: 0,
            joined_at: 0,
            updated_at: 0,
            pending_commit: None,
            ciphersuite: 0x004f,
            successor: None,
            predecessor: None,
        })
    }

    fn meta(sender: &str, sig_ok: bool, seq: u64) -> PayloadMeta {
        PayloadMeta {
            g: "0x00".into(),
            seq,
            server_ts: seq as i64,
            sender_profile_id: Some(sender.into()),
            sender_device_key: Some(format!("0x{sender}")),
            sig_ok,
            epoch: Some(1),
            body: Some("Ym9keQ==".into()),
            sig: Some("0xsig".into()),
            pending: false,
        }
    }

    fn msg(id: &str, text: &str) -> Payload {
        Payload {
            id: id.into(),
            ts: 1,
            body: PayloadBody::Msg {
                text: text.into(),
                mentions: vec![],
                reply: None,
                att: vec![],
                imp: None,
            },
        }
    }

    fn targeted(id: &str, body: PayloadBody) -> Payload {
        Payload {
            id: id.into(),
            ts: 9,
            body,
        }
    }

    #[test]
    fn only_the_author_edits_or_deletes_and_never_after_a_delete() {
        let mut r = rt();
        assert!(apply_payload(
            &mut r,
            &msg(A, "hi"),
            &meta("alice", true, 1)
        ));
        let edit = |t: &str| {
            targeted(
                B,
                PayloadBody::Edit {
                    target: A.into(),
                    text: t.into(),
                    mentions: vec![],
                },
            )
        };
        assert!(!apply_payload(
            &mut r,
            &edit("by bob"),
            &meta("bob", true, 2)
        ));
        assert!(!apply_payload(
            &mut r,
            &edit("unsigned"),
            &meta("alice", false, 2)
        ));
        assert!(apply_payload(
            &mut r,
            &edit("edited"),
            &meta("alice", true, 2)
        ));
        assert_eq!(r.messages[A].text, "edited");
        assert_eq!(r.messages[A].edited_at, Some(9));
        assert!(r.messages[A].latest_edit.as_ref().unwrap().is_some());
        let del = targeted(B, PayloadBody::Del { target: A.into() });
        assert!(apply_payload(&mut r, &del, &meta("alice", true, 3)));
        assert!(r.messages[A].deleted && r.messages[A].text.is_empty());
        assert!(!apply_payload(
            &mut r,
            &edit("again"),
            &meta("alice", true, 4)
        ));
    }

    #[test]
    fn reactions_toggle_per_person_and_a_message_is_never_replaced() {
        let mut r = rt();
        apply_payload(&mut r, &msg(A, "hi"), &meta("alice", true, 1));
        let react = |on: bool| {
            let b = if on {
                PayloadBody::React {
                    target: A.into(),
                    r: "🔥".into(),
                }
            } else {
                PayloadBody::Unreact {
                    target: A.into(),
                    r: "🔥".into(),
                }
            };
            targeted(B, b)
        };
        assert!(apply_payload(&mut r, &react(true), &meta("bob", true, 2)));
        assert!(!apply_payload(&mut r, &react(true), &meta("bob", true, 3)));
        assert_eq!(r.messages[A].reactions["🔥"], ["bob"]);
        assert!(apply_payload(&mut r, &react(false), &meta("bob", true, 4)));
        assert!(r.messages[A].reactions.is_empty());
        assert!(!apply_payload(
            &mut r,
            &msg(A, "replay"),
            &meta("mallory", true, 5)
        ));
        assert_eq!(r.messages[A].text, "hi");
    }

    #[test]
    fn a_placeholder_marks_what_could_not_be_read() {
        let p = placeholder_message("0x00", 7, 70, 2);
        assert_eq!(p.id, "undecryptable-7");
        assert!(p.undecryptable && !p.sig_ok);
    }
}
