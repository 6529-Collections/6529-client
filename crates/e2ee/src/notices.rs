//! Contract 8.6 timeline notices derived from a merged commit (the web's
//! `lib/e2ee/engine/notices.ts`), pure.

use crate::grant::parse_credential_identity;
use crate::records::{GroupMetadata, Leaf, MessageKind, NoticeType, StoredMessage, StoredNotice};
use crate::required::MemberRef;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub struct CommitChange<'a> {
    pub committer_profile_id: Option<&'a str>,
    pub members_before: &'a [MemberRef],
    pub added: &'a [MemberRef],
    pub removed: &'a [MemberRef],
    pub metadata_before: &'a GroupMetadata,
    pub metadata_after: &'a GroupMetadata,
    /// Device keys removed because their principal proposed leaving.
    pub leaving: &'a BTreeSet<String>,
    /// The epoch-0 creation commit by the creator.
    pub creation: bool,
    /// Device key to the lowercase wallet in the added leaf's credential.
    pub added_wallets: &'a BTreeMap<String, String>,
}

/// Wallets that signed the added leaves' grants, for the notice.
pub fn credential_wallets(leaves: &[Leaf]) -> BTreeMap<String, String> {
    leaves
        .iter()
        .filter_map(|l| {
            parse_credential_identity(&l.identity)
                .map(|(w, _)| (l.device_key.to_ascii_lowercase(), w))
        })
        .collect()
}

/// Profiles in insertion order with their leaf counts.
fn principals(members: &[MemberRef]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in members {
        if let Some(p) = &m.profile_id
            && !out.contains(p)
        {
            out.push(p.clone());
        }
    }
    out
}

fn notice(
    kind: NoticeType,
    actor: Option<&str>,
    targets: Vec<String>,
    detail: Option<String>,
) -> StoredNotice {
    StoredNotice {
        kind,
        actor_profile_id: actor.map(str::to_string),
        target_profile_ids: targets,
        detail,
    }
}

pub fn derive_commit_notices(c: &CommitChange<'_>) -> Vec<StoredNotice> {
    let before = principals(c.members_before);
    let removed_keys: BTreeSet<&str> = c.removed.iter().map(|m| m.device_key.as_str()).collect();
    let after_members: Vec<MemberRef> = c
        .members_before
        .iter()
        .filter(|m| !removed_keys.contains(m.device_key.as_str()))
        .chain(c.added.iter())
        .cloned()
        .collect();
    let after = principals(&after_members);
    let joined: Vec<String> = after
        .iter()
        .filter(|p| !before.contains(p))
        .cloned()
        .collect();
    let gone: Vec<String> = before
        .iter()
        .filter(|p| !after.contains(p))
        .cloned()
        .collect();
    let actor = c.committer_profile_id;
    let mut out = Vec::new();
    if c.creation {
        out.push(notice(
            NoticeType::Created,
            actor,
            joined
                .iter()
                .filter(|p| Some(p.as_str()) != actor)
                .cloned()
                .collect(),
            None,
        ));
    } else if !joined.is_empty() {
        out.push(notice(NoticeType::Joined, actor, joined, None));
    }
    // Departures: voluntary when the committer left or every leaf was leaving.
    let mut removed_people = Vec::new();
    for p in &gone {
        let voluntary = Some(p.as_str()) == actor
            || c.removed
                .iter()
                .filter(|m| m.profile_id.as_deref() == Some(p))
                .all(|m| c.leaving.contains(&m.device_key));
        if voluntary {
            out.push(notice(NoticeType::Left, Some(p), vec![p.clone()], None));
        } else {
            removed_people.push(p.clone());
        }
    }
    if !removed_people.is_empty() {
        out.push(notice(NoticeType::Removed, actor, removed_people, None));
    }
    // Devices of people who stay.
    let mut added_for = Vec::new();
    let mut added_wallets = Vec::new();
    for m in c.added {
        if let Some(p) = &m.profile_id
            && before.contains(p)
        {
            if !added_for.contains(p) {
                added_for.push(p.clone());
            }
            if let Some(w) = c.added_wallets.get(&m.device_key)
                && !added_wallets.contains(w)
            {
                added_wallets.push(w.clone());
            }
        }
    }
    let mut removed_for = Vec::new();
    for m in c.removed {
        if let Some(p) = &m.profile_id
            && after.contains(p)
            && !removed_for.contains(p)
        {
            removed_for.push(p.clone());
        }
    }
    if !added_for.is_empty() {
        out.push(notice(
            NoticeType::DeviceAdded,
            actor,
            added_for,
            (!added_wallets.is_empty()).then(|| added_wallets.join(",")),
        ));
    }
    if !removed_for.is_empty() {
        out.push(notice(NoticeType::DeviceRemoved, actor, removed_for, None));
    }
    // Metadata.
    let (mb, ma) = (c.metadata_before, c.metadata_after);
    if mb.name != ma.name {
        out.push(notice(
            NoticeType::Renamed,
            actor,
            vec![],
            Some(ma.name.clone().unwrap_or_default()),
        ));
    }
    let promoted: Vec<String> = ma
        .admins
        .iter()
        .filter(|a| !mb.admins.contains(a))
        .cloned()
        .collect();
    let demoted: Vec<String> = mb
        .admins
        .iter()
        .filter(|a| !ma.admins.contains(a))
        .cloned()
        .collect();
    if !promoted.is_empty() {
        out.push(notice(
            NoticeType::AdminsChanged,
            actor,
            promoted,
            Some("added".into()),
        ));
    }
    if !demoted.is_empty() {
        out.push(notice(
            NoticeType::AdminsChanged,
            actor,
            demoted,
            Some("removed".into()),
        ));
    }
    if out.is_empty() {
        out.push(notice(NoticeType::SafetyCodeChanged, actor, vec![], None));
    }
    out
}

/// The timeline entry of a notice: `notice-<seq>-<index>`.
pub fn notice_message(
    g: &str,
    seq: u64,
    index: usize,
    server_ts: i64,
    n: StoredNotice,
) -> StoredMessage {
    StoredMessage {
        id: format!("notice-{seq}-{index}"),
        g: g.into(),
        seq,
        kind: MessageKind::Notice,
        sender_profile_id: n.actor_profile_id.clone(),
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
        sig_ok: true,
        undecryptable: false,
        pending: false,
        notice: Some(n),
        epoch: None,
        body: None,
        sig: None,
        latest_edit: None,
        imported: None,
    }
}

#[cfg(test)]
mod tests {
    //! Cases from the web's `__tests__/lib/e2ee/notices.test.ts`.
    use super::*;
    use crate::records::ConversationKind;

    fn meta(admins: &[&str], name: Option<&str>) -> GroupMetadata {
        GroupMetadata {
            v: 1,
            g: "0x00".into(),
            kind: ConversationKind::Group,
            name: name.map(str::to_string),
            admins: admins.iter().map(|s| s.to_string()).collect(),
            created_by: "alice".into(),
            history: "from_join".into(),
        }
    }

    fn r(k: &str, p: &str) -> MemberRef {
        MemberRef {
            device_key: k.into(),
            profile_id: Some(p.into()),
        }
    }

    fn kinds(n: &[StoredNotice]) -> Vec<NoticeType> {
        n.iter().map(|x| x.kind).collect()
    }

    #[test]
    fn creation_joins_departures_devices_and_metadata() {
        let none = BTreeSet::new();
        let wallets = BTreeMap::new();
        let m = meta(&["alice"], None);
        let before = [r("a1", "alice")];
        let added = [r("b1", "bob"), r("c1", "carol")];
        let created = derive_commit_notices(&CommitChange {
            committer_profile_id: Some("alice"),
            members_before: &before,
            added: &added,
            removed: &[],
            metadata_before: &m,
            metadata_after: &m,
            leaving: &none,
            creation: true,
            added_wallets: &wallets,
        });
        assert_eq!(kinds(&created), [NoticeType::Created]);
        assert_eq!(created[0].target_profile_ids, ["bob", "carol"]);

        let before = [
            r("a1", "alice"),
            r("b1", "bob"),
            r("b2", "bob"),
            r("c1", "carol"),
        ];
        let leaving: BTreeSet<String> = ["c1".to_string()].into();
        let removed = [r("b2", "bob"), r("c1", "carol")];
        let n = derive_commit_notices(&CommitChange {
            committer_profile_id: Some("alice"),
            members_before: &before,
            added: &[r("a2", "alice")],
            removed: &removed,
            metadata_before: &m,
            metadata_after: &meta(&["alice", "bob"], Some("new")),
            leaving: &leaving,
            creation: false,
            added_wallets: &wallets,
        });
        assert_eq!(
            kinds(&n),
            [
                NoticeType::Left,
                NoticeType::DeviceAdded,
                NoticeType::DeviceRemoved,
                NoticeType::Renamed,
                NoticeType::AdminsChanged
            ]
        );
        assert_eq!(n[0].target_profile_ids, ["carol"]);
        assert_eq!(n[2].target_profile_ids, ["bob"]);
        assert_eq!(n[3].detail.as_deref(), Some("new"));
    }

    #[test]
    fn a_key_only_commit_is_a_safety_code_change() {
        let none = BTreeSet::new();
        let wallets = BTreeMap::new();
        let m = meta(&["alice"], None);
        let before = [r("a1", "alice"), r("b1", "bob")];
        let n = derive_commit_notices(&CommitChange {
            committer_profile_id: Some("bob"),
            members_before: &before,
            added: &[],
            removed: &[],
            metadata_before: &m,
            metadata_after: &m,
            leaving: &none,
            creation: false,
            added_wallets: &wallets,
        });
        assert_eq!(kinds(&n), [NoticeType::SafetyCodeChanged]);
        // Removing a person who did not propose leaving is a removal.
        let n = derive_commit_notices(&CommitChange {
            committer_profile_id: Some("alice"),
            members_before: &before,
            added: &[],
            removed: &[r("b1", "bob")],
            metadata_before: &m,
            metadata_after: &m,
            leaving: &none,
            creation: false,
            added_wallets: &wallets,
        });
        assert_eq!(kinds(&n), [NoticeType::Removed]);
        assert_eq!(n[0].actor_profile_id.as_deref(), Some("alice"));
        assert_eq!(
            notice_message("0x00", 7, 1, 5, n[0].clone()).id,
            "notice-7-1"
        );
    }
}
