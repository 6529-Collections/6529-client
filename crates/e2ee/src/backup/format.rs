//! The plaintext of a backup segment (history backup v2, the JSON inside one
//! chunk; the web's `lib/e2ee/backup/format.ts`): what is needed to show past
//! history, and never MLS state, ratchets or the device's keys. Records use
//! the web's field names, so a backup made here restores on the web and the
//! other way round.

use super::BackupError;
use crate::records::{GroupMetadata, StoredMember, StoredMessage};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// A conversation as the backup keeps it (`BackupGroupRecord`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupGroup {
    pub g: String,
    pub metadata: GroupMetadata,
    pub members: Vec<StoredMember>,
    pub epoch: u64,
    pub epoch_fp: String,
    pub created_at: i64,
    pub joined_at: i64,
    pub updated_at: i64,
}

/// What the engine hands the backup (copies, never live state). Messages
/// are stored messages without `pending`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupHistory {
    pub groups: Vec<BackupGroup>,
    pub messages: Vec<StoredMessage>,
}

pub fn message_key(g: &str, id: &str) -> String {
    format!("{}|{id}", g.to_ascii_lowercase())
}

/// A message as the backup writes it: the stored record without `pending`.
pub fn message_json(m: &StoredMessage) -> Value {
    let mut v = serde_json::to_value(m).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("pending");
    }
    v
}

/// Detects records changed since the last upload (local only; the web uses
/// a 53-bit string hash for the same purpose).
pub fn fingerprint(v: &Value) -> String {
    let d = Sha256::digest(v.to_string().as_bytes());
    d[..12].iter().map(|b| format!("{b:02x}")).collect()
}

/// One encoded segment and the records it carries.
#[derive(Clone, Debug)]
pub struct EncodedSegment {
    pub json: Vec<u8>,
    pub groups: Vec<BackupGroup>,
    pub messages: Vec<StoredMessage>,
}

/// Records waiting for a segment, with their JSON.
type Groups = Vec<(BackupGroup, Value)>;
type Messages = Vec<(StoredMessage, Value)>;

/// Greedy packing of records into segments of at most `max_bytes` JSON.
pub fn pack_segments(
    history: &BackupHistory,
    max_bytes: usize,
    at: i64,
) -> Result<Vec<EncodedSegment>, BackupError> {
    let base = json!({ "v": 2, "at": at, "groups": [], "messages": [] })
        .to_string()
        .len();
    let mut out = Vec::new();
    let mut groups: Groups = vec![];
    let mut messages: Messages = vec![];
    let mut size = base;
    let flush = |groups: &mut Groups, messages: &mut Messages, out: &mut Vec<EncodedSegment>| {
        if groups.is_empty() && messages.is_empty() {
            return;
        }
        let g: Vec<Value> = groups.iter().map(|x| x.1.clone()).collect();
        let m: Vec<Value> = messages.iter().map(|x| x.1.clone()).collect();
        out.push(EncodedSegment {
            json: json!({ "v": 2, "at": at, "groups": g, "messages": m })
                .to_string()
                .into_bytes(),
            groups: groups.drain(..).map(|x| x.0).collect(),
            messages: messages.drain(..).map(|x| x.0).collect(),
        });
    };
    for g in &history.groups {
        let v = serde_json::to_value(g).map_err(|_| BackupError::Corrupt)?;
        let bytes = v.to_string().len();
        if base + bytes > max_bytes {
            return Err(BackupError::SegmentTooLarge);
        }
        if size + bytes + 1 > max_bytes {
            flush(&mut groups, &mut messages, &mut out);
            size = base;
        }
        groups.push((g.clone(), v));
        size += bytes + 1;
    }
    for m in &history.messages {
        let v = message_json(m);
        let bytes = v.to_string().len();
        if base + bytes > max_bytes {
            return Err(BackupError::SegmentTooLarge);
        }
        if size + bytes + 1 > max_bytes {
            flush(&mut groups, &mut messages, &mut out);
            size = base;
        }
        messages.push((m.clone(), v));
        size += bytes + 1;
    }
    flush(&mut groups, &mut messages, &mut out);
    Ok(out)
}

/// One decrypted segment; malformed records are dropped, as on the web.
#[derive(Clone, Debug, Default)]
pub struct Segment {
    pub at: i64,
    pub groups: Vec<BackupGroup>,
    pub messages: Vec<StoredMessage>,
}

pub fn decode_segment(json: &[u8]) -> Result<Segment, BackupError> {
    let v: Value = serde_json::from_slice(json).map_err(|_| BackupError::Corrupt)?;
    if v.get("v").and_then(Value::as_u64) != Some(2) {
        return Err(BackupError::Corrupt);
    }
    let (Some(groups), Some(messages)) = (
        v.get("groups").and_then(Value::as_array),
        v.get("messages").and_then(Value::as_array),
    ) else {
        return Err(BackupError::Corrupt);
    };
    Ok(Segment {
        at: v.get("at").and_then(Value::as_i64).unwrap_or(0),
        groups: groups
            .iter()
            .filter_map(|g| serde_json::from_value::<BackupGroup>(g.clone()).ok())
            .filter(|g| g.metadata.g.eq_ignore_ascii_case(&g.g))
            .collect(),
        messages: messages
            .iter()
            .filter_map(|m| serde_json::from_value::<StoredMessage>(m.clone()).ok())
            .map(|mut m| {
                m.pending = false;
                m
            })
            .collect(),
    })
}

/// Deletion, decryption and the first edit each move a message forward.
/// Compare these before chain order because a device can upload a stale
/// copy after another device has backed up the change.
pub(super) fn message_stage(m: &StoredMessage) -> (bool, bool, bool) {
    (m.deleted, !m.undecryptable, m.edited_at.is_some())
}

/// Later segments win between copies at the same stage. Use the verified
/// chain order, never the sender's clock.
pub fn merge_segments(segments: &[Segment]) -> BackupHistory {
    let mut groups: BTreeMap<String, BackupGroup> = BTreeMap::new();
    let mut messages: BTreeMap<String, StoredMessage> = BTreeMap::new();
    for s in segments {
        for g in &s.groups {
            groups.insert(g.g.to_ascii_lowercase(), g.clone());
        }
        for m in &s.messages {
            let key = message_key(&m.g, &m.id);
            if messages
                .get(&key)
                .is_none_or(|old| message_stage(m) >= message_stage(old))
            {
                messages.insert(key, m.clone());
            }
        }
    }
    BackupHistory {
        groups: groups.into_values().collect(),
        messages: messages.into_values().collect(),
    }
}
