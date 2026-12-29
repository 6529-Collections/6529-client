//! What a new chain holds: what a restore of the server's chain gives now,
//! with this device's changes since its last upload over it. Chain order
//! decides between versions, as in a restore, and never a sender's clock.

use super::chain::ChainTip;
use super::format::message_stage;
use super::format::{BackupGroup, BackupHistory, Segment, fingerprint, message_json, message_key};
use crate::records::{NoticeType, StoredMessage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) fn group_key(g: &BackupGroup) -> String {
    g.g.to_ascii_lowercase()
}

pub(super) fn group_print(g: &BackupGroup) -> String {
    fingerprint(&serde_json::to_value(g).unwrap_or_default())
}

pub(super) fn message_print(m: &StoredMessage) -> String {
    fingerprint(&message_json(m))
}

/// Prints of a device's own copies, by conversation and by message.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Prints {
    pub groups: BTreeMap<String, String>,
    pub messages: BTreeMap<String, String>,
}

impl Prints {
    pub fn of(h: &BackupHistory) -> Prints {
        Prints {
            groups: h
                .groups
                .iter()
                .map(|g| (group_key(g), group_print(g)))
                .collect(),
            messages: h
                .messages
                .iter()
                .map(|m| (message_key(&m.g, &m.id), message_print(m)))
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.messages.is_empty()
    }
}

/// The server's chain as read so far: the winning version of each record and
/// the seq of the chunk it came in. Kept in memory while a new chain is
/// written, so a later look reads only the chunks after `read_to`.
pub(super) struct ServerCopy {
    pub backup_id: String,
    pub read_to: u64,
    pub tip: Option<ChainTip>,
    groups: BTreeMap<String, (u64, BackupGroup)>,
    messages: BTreeMap<String, (u64, StoredMessage)>,
}

impl ServerCopy {
    pub fn new(backup_id: &str) -> ServerCopy {
        ServerCopy {
            backup_id: backup_id.to_string(),
            read_to: 0,
            tip: None,
            groups: BTreeMap::new(),
            messages: BTreeMap::new(),
        }
    }

    pub fn add(&mut self, seq: u64, segment: Segment) {
        for g in segment.groups {
            self.groups.insert(group_key(&g), (seq, g));
        }
        for m in segment.messages {
            let key = message_key(&m.g, &m.id);
            if self
                .messages
                .get(&key)
                .is_none_or(|(_, old)| message_stage(&m) >= message_stage(old))
            {
                self.messages.insert(key, (seq, m));
            }
        }
    }

    /// What the chain after `through` still lacks. `known` are the prints of
    /// the last uploads before the new chain, `prints` those of the copies
    /// the new chain accounts for; copies it already covers are added.
    pub fn missing(
        &self,
        own: &BackupHistory,
        through: u64,
        known: &Prints,
        prints: &mut Prints,
    ) -> BackupHistory {
        let own_groups: BTreeMap<_, _> = own.groups.iter().map(|g| (group_key(g), g)).collect();
        let own_messages: BTreeMap<_, _> = own
            .messages
            .iter()
            .map(|m| (message_key(&m.g, &m.id), m))
            .collect();
        // Consecutive key changes collapse into one notice: the earlier ones
        // this device uploaded and no longer has stay out.
        let collapsed = |key: &str, m: &StoredMessage| {
            m.notice
                .as_ref()
                .is_some_and(|n| n.kind == NoticeType::SafetyCodeChanged)
                && known.messages.contains_key(key)
                && own_groups.contains_key(&m.g.to_ascii_lowercase())
        };
        BackupHistory {
            groups: missing(
                &self.groups,
                &own_groups,
                through,
                &known.groups,
                &mut prints.groups,
                group_print,
                |g| g.epoch,
                |_, _| false,
            ),
            messages: missing(
                &self.messages,
                &own_messages,
                through,
                &known.messages,
                &mut prints.messages,
                message_print,
                // Changes that are never undone, so no clock is needed.
                message_stage,
                collapsed,
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn missing<T: Clone, R: Ord>(
    server: &BTreeMap<String, (u64, T)>,
    own: &BTreeMap<String, &T>,
    through: u64,
    known: &BTreeMap<String, String>,
    prints: &mut BTreeMap<String, String>,
    print: impl Fn(&T) -> String,
    stage: impl Fn(&T) -> R,
    collapsed: impl Fn(&str, &T) -> bool,
) -> Vec<T> {
    let mut out = Vec::new();
    for (key, o) in own {
        let Some((seq, s)) = server.get(key) else {
            out.push((*o).clone());
            continue;
        };
        let p = print(o);
        let same = print(s) == p;
        let uploaded = prints.get(key).or_else(|| known.get(key)) == Some(&p);
        let theirs = same
            || match stage(o).cmp(&stage(s)) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Equal => uploaded,
            };
        if !theirs {
            out.push((*o).clone());
        } else if *seq > through {
            prints.insert(key.clone(), p);
        } else {
            out.push(s.clone());
        }
    }
    for (key, (seq, s)) in server {
        if *seq <= through && !own.contains_key(key) && !collapsed(key, s) {
            out.push(s.clone());
        }
    }
    out
}
