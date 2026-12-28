//! Direct messages (the web's `lib/e2ee/dm-conversations.ts` and its DM
//! parts of `membership.ts`).
//!
//! A DM is an MLS group of kind `dm` between two people, the same
//! conversation model as a group:
//!
//! - its metadata's admins are the original pair, and stay so after one of
//!   them leaves;
//! - it never admits a third person (8.1);
//! - both people's devices are its leaves.
//!
//! One pair can hold several DM sessions over time, after a leave and a
//! restart, or when both start a DM at the same moment. Every client must
//! pick the same current session, so the choice is the web's: usable
//! sessions first, then the smallest group id; unusable ones by recency.

use crate::controller::Conversation;
use crate::engine::{Engine, GroupRuntime};
use crate::error::{E2eeError, Result};
use crate::records::{ConversationKind, GroupStatus};
use std::cmp::Ordering;
use std::collections::BTreeSet;

/// The other person of a DM (`getDmPeerId`): the original pair from the
/// admins, or the current members when the admins are not a pair.
pub fn peer_id<'a>(
    kind: ConversationKind,
    admins: &'a [String],
    members: &BTreeSet<&'a str>,
    self_profile: &str,
) -> Option<&'a str> {
    if kind != ConversationKind::Dm {
        return None;
    }
    let original: BTreeSet<&str> = admins.iter().map(String::as_str).collect();
    let pair = if original.len() == 2 {
        &original
    } else {
        members
    };
    if pair.len() != 2 || !pair.contains(self_profile) {
        return None;
    }
    pair.iter().copied().find(|p| *p != self_profile)
}

/// Whether the DM can still reach its peer (`isUsableDm`): active, and
/// before its first commit, or with both people still members.
pub fn is_usable(
    kind: ConversationKind,
    admins: &[String],
    members: &BTreeSet<&str>,
    status: GroupStatus,
    epoch: u64,
    self_profile: &str,
) -> bool {
    let Some(peer) = peer_id(kind, admins, members, self_profile) else {
        return false;
    };
    status == GroupStatus::Active
        && (epoch == 0 || (members.contains(peer) && members.contains(self_profile)))
}

fn members_of(rt: &GroupRuntime) -> BTreeSet<&str> {
    rt.record
        .members
        .iter()
        .filter_map(|m| m.profile_id.as_deref())
        .collect()
}

fn conversation_members(c: &Conversation) -> BTreeSet<&str> {
    c.members.keys().map(String::as_str).collect()
}

fn usable_conversation(c: &Conversation, self_profile: &str) -> bool {
    is_usable(
        c.kind,
        &c.admins,
        &conversation_members(c),
        c.status,
        c.epoch,
        self_profile,
    )
}

/// The web's session order (`compareDmSessions`): usable first; unusable
/// ones newest first; then by group id, so every client agrees.
pub fn compare_sessions(a: &Conversation, b: &Conversation, self_profile: &str) -> Ordering {
    let (ua, ub) = (
        usable_conversation(a, self_profile),
        usable_conversation(b, self_profile),
    );
    if ua != ub {
        return if ua {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    if !ua && a.updated_at != b.updated_at {
        return b.updated_at.cmp(&a.updated_at);
    }
    a.g.cmp(&b.g)
}

/// One conversation-list entry: a group, or every session with one DM peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationThread {
    /// `dm:<peer profile>` or `group:<g>`.
    pub key: String,
    /// The session to show and send to.
    pub current: Conversation,
    /// Every session, in the web's order (`current` first).
    pub sessions: Vec<Conversation>,
}

/// One entry per DM peer (`groupConversationThreads`), in the input's
/// order. MLS groups and their histories stay as they are; a DM whose peer
/// cannot be identified stays on its own.
pub fn group_threads(
    conversations: Vec<Conversation>,
    self_profile: &str,
) -> Vec<ConversationThread> {
    let mut threads: Vec<(String, Vec<Conversation>)> = Vec::new();
    for c in conversations {
        let members = conversation_members(&c);
        let key = match peer_id(c.kind, &c.admins, &members, self_profile) {
            Some(peer) => format!("dm:{peer}"),
            None => format!("group:{}", c.g),
        };
        match threads.iter_mut().find(|(k, _)| *k == key) {
            Some((_, sessions)) => sessions.push(c),
            None => threads.push((key, vec![c])),
        }
    }
    threads
        .into_iter()
        .map(|(key, mut sessions)| {
            sessions.sort_by(|a, b| compare_sessions(a, b, self_profile));
            ConversationThread {
                key,
                current: sessions[0].clone(),
                sessions,
            }
        })
        .collect()
}

impl Engine {
    /// The DM peer of `g`, if it is a DM of this profile.
    pub fn dm_peer(&self, g: &str) -> Option<String> {
        let rt = self.groups.get(&g.to_ascii_lowercase())?;
        let members = members_of(rt);
        peer_id(
            rt.record.metadata.kind,
            &rt.record.metadata.admins,
            &members,
            &self.opts.profile_id,
        )
        .map(str::to_string)
    }

    /// Whether `g` is a DM that can still reach its peer. A UI offers
    /// `restart` instead of a composer when it cannot.
    pub fn is_usable_dm(&self, g: &str) -> bool {
        self.groups.get(&g.to_ascii_lowercase()).is_some_and(|rt| {
            let members = members_of(rt);
            is_usable(
                rt.record.metadata.kind,
                &rt.record.metadata.admins,
                &members,
                rt.record.status,
                rt.record.epoch,
                &self.opts.profile_id,
            )
        })
    }

    /// The current DM with `profile_id` (`findDm`): the first usable session
    /// in the web's order, so this client and the peer's agree.
    pub fn find_dm(&self, profile_id: &str) -> Option<String> {
        let mut matches: Vec<Conversation> = self
            .groups
            .keys()
            .filter(|g| self.dm_peer(g).as_deref() == Some(profile_id) && self.is_usable_dm(g))
            .filter_map(|g| self.conversation(g))
            .collect();
        matches.sort_by(|a, b| compare_sessions(a, b, &self.opts.profile_id));
        matches.into_iter().next().map(|c| c.g)
    }

    /// The conversation list with one entry per DM peer, in
    /// `conversations()` order ([`group_threads`]).
    pub fn conversation_threads(&self) -> Vec<ConversationThread> {
        group_threads(self.conversations(), &self.opts.profile_id)
    }

    /// The people to start `g` again with (`restartTargets`): its members,
    /// and for a DM the original pair, without this profile.
    pub(crate) fn restart_targets(&self, rt: &GroupRuntime) -> Vec<String> {
        let mut principals: BTreeSet<String> =
            members_of(rt).into_iter().map(str::to_string).collect();
        if rt.record.metadata.kind == ConversationKind::Dm {
            principals.extend(rt.record.metadata.admins.iter().cloned());
        }
        principals.remove(&self.opts.profile_id);
        principals.into_iter().collect()
    }

    /// Starts `g` again as a new conversation with the same people (the
    /// web's `restart`): a DM whose peer left, or a group this device was
    /// removed from. A DM restart finds a usable session first. A
    /// superseded conversation gets its successor on the current suite
    /// once; later calls return the same one.
    pub fn restart(&mut self, g: &str) -> Result<String> {
        self.require_ready()?;
        let key = g.to_ascii_lowercase();
        let rt = self
            .groups
            .get(&key)
            .ok_or(E2eeError::code("E2EE_NO_CONVERSATION"))?;
        if rt.record.status == GroupStatus::Superseded {
            return self.restart_superseded(&key);
        }
        let targets = self.restart_targets(rt);
        let kind = rt.record.metadata.kind;
        let name = rt.record.metadata.name.clone();
        self.create_conversation(&targets, kind, name.as_deref())
    }
}

#[cfg(test)]
mod tests {
    //! The web's `dm-conversations.test.ts`.
    use super::*;
    use std::collections::BTreeMap;

    const SELF: &str = "self";
    const ALICE: &str = "alice";
    const BOB: &str = "bob";

    fn conv(
        g: &str,
        kind: ConversationKind,
        admins: &[&str],
        members: &[&str],
        status: GroupStatus,
        epoch: u64,
        updated_at: i64,
    ) -> Conversation {
        Conversation {
            g: g.into(),
            kind,
            dm_peer: None,
            ciphersuite: 0x004f,
            successor: None,
            predecessor: None,
            name: None,
            members: members
                .iter()
                .map(|p| (p.to_string(), vec![format!("0x{p}")]))
                .collect::<BTreeMap<_, _>>(),
            admins: admins.iter().map(|a| a.to_string()).collect(),
            created_by: SELF.into(),
            epoch,
            safety_code: String::new(),
            status,
            invalid_reason: None,
            delayed: false,
            split_view: false,
            unread: 0,
            updated_at,
        }
    }

    fn dm(g: &str) -> Conversation {
        conv(
            g,
            ConversationKind::Dm,
            &[SELF, ALICE],
            &[SELF, ALICE],
            GroupStatus::Active,
            3,
            100,
        )
    }

    #[test]
    fn ended_and_restored_histories_join_their_current_dm() {
        let old = Conversation {
            status: GroupStatus::Left,
            members: BTreeMap::new(),
            updated_at: 900,
            ..dm("old")
        };
        let current = Conversation {
            updated_at: 200,
            ..dm("current")
        };
        let restored = Conversation {
            status: GroupStatus::Restored,
            members: BTreeMap::new(),
            ..dm("restored")
        };
        let bob = conv(
            "bob",
            ConversationKind::Dm,
            &[SELF, BOB],
            &[SELF, BOB],
            GroupStatus::Active,
            3,
            100,
        );
        let group = conv(
            "group",
            ConversationKind::Group,
            &[SELF],
            &[SELF, ALICE],
            GroupStatus::Active,
            3,
            100,
        );
        let threads = group_threads(vec![old, current, restored, bob, group], SELF);
        assert_eq!(threads.len(), 3);
        let alice = threads.iter().find(|t| t.key == "dm:alice").unwrap();
        assert_eq!(alice.current.g, "current");
        let mut gs: Vec<&str> = alice.sessions.iter().map(|s| s.g.as_str()).collect();
        gs.sort();
        assert_eq!(gs, ["current", "old", "restored"]);
        assert_eq!(
            threads
                .iter()
                .find(|t| t.current.g == "group")
                .unwrap()
                .sessions
                .len(),
            1
        );
    }

    #[test]
    fn the_same_session_wins_whatever_the_order_or_traffic() {
        let first = Conversation {
            updated_at: 1,
            ..dm("a")
        };
        let second = Conversation {
            updated_at: 999,
            ..dm("b")
        };
        for sessions in [
            vec![first.clone(), second.clone()],
            vec![second.clone(), first.clone()],
        ] {
            assert_eq!(group_threads(sessions, SELF)[0].current.g, "a");
        }
    }

    #[test]
    fn a_dm_the_peer_left_keeps_its_pair_but_is_not_reused() {
        let alone = conv(
            "alone",
            ConversationKind::Dm,
            &[SELF, ALICE],
            &[SELF],
            GroupStatus::Active,
            3,
            100,
        );
        let m = conversation_members(&alone);
        assert_eq!(peer_id(alone.kind, &alone.admins, &m, SELF), Some(ALICE));
        assert!(!usable_conversation(&alone, SELF));
        let creating = Conversation {
            epoch: 0,
            ..alone.clone()
        };
        assert!(usable_conversation(&creating, SELF));
        assert_eq!(
            group_threads(vec![alone, dm("replacement")], SELF)[0]
                .current
                .g,
            "replacement"
        );
    }

    #[test]
    fn dms_without_an_identifiable_peer_stay_apart() {
        let foreign = conv(
            "foreign",
            ConversationKind::Dm,
            &[ALICE, BOB],
            &[],
            GroupStatus::Active,
            3,
            100,
        );
        let m = conversation_members(&foreign);
        assert_eq!(peer_id(foreign.kind, &foreign.admins, &m, SELF), None);
        let bare = |g: &str| {
            conv(
                g,
                ConversationKind::Dm,
                &[],
                &[],
                GroupStatus::Active,
                3,
                100,
            )
        };
        assert_eq!(group_threads(vec![bare("a"), bare("b")], SELF).len(), 2);
    }
}
