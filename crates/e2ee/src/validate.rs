//! Contract 8.1 policy validation of a staged commit (the web's
//! `lib/e2ee/engine/validate.ts`), pure.

use crate::records::{ConversationKind, GroupMetadata};
use crate::required::MemberRef;
use std::collections::BTreeSet;

pub const MAX_GROUP_NAME: usize = 100;
const MAX_ADMINS: usize = 200;

/// An added leaf and whether its credential, grant and revocation checks
/// passed (2.2, 2.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedLeafRef {
    pub device_key: String,
    pub profile_id: Option<String>,
    pub ok: bool,
}

pub struct CommitValidationInput<'a> {
    pub entry_epoch: u64,
    pub committer: &'a MemberRef,
    pub members_before: &'a [MemberRef],
    pub added: &'a [AddedLeafRef],
    pub removed: &'a [MemberRef],
    pub metadata_before: &'a GroupMetadata,
    pub metadata_after: &'a GroupMetadata,
    pub declared_ok: bool,
    /// 8.2 required removal at the entry's time (lenient for idle).
    pub is_required_removal: &'a dyn Fn(&str) -> bool,
}

impl std::fmt::Debug for CommitValidationInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitValidationInput")
            .field("entry_epoch", &self.entry_epoch)
            .field("committer", &self.committer)
            .field("added", &self.added)
            .field("removed", &self.removed)
            .finish_non_exhaustive()
    }
}

/// `Ok`, or why the commit is invalid and whether it is a split-view alarm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validation {
    Ok,
    Invalid {
        reason: &'static str,
        split_view: bool,
    },
}

const fn invalid(reason: &'static str) -> Validation {
    Validation::Invalid {
        reason,
        split_view: false,
    }
}

/// Shape check of the 3.5 extension value.
pub fn is_valid_metadata(m: &GroupMetadata) -> bool {
    let name_ok = m
        .name
        .as_ref()
        .is_none_or(|n| n.chars().count() <= MAX_GROUP_NAME);
    m.v == 1
        && name_ok
        && m.admins.len() <= MAX_ADMINS
        && m.admins.iter().all(|a| !a.is_empty())
        && m.history == "from_join"
}

fn metadata_equal(a: &GroupMetadata, b: &GroupMetadata) -> bool {
    a.g.eq_ignore_ascii_case(&b.g)
        && a.kind == b.kind
        && a.name == b.name
        && a.created_by == b.created_by
        && a.admins == b.admins
}

fn check_metadata_change(i: &CommitValidationInput<'_>, admin: bool) -> Option<Validation> {
    let (before, after) = (i.metadata_before, i.metadata_after);
    if metadata_equal(before, after) {
        return None;
    }
    if !is_valid_metadata(after) {
        return Some(invalid("metadata-shape"));
    }
    if !admin {
        return Some(invalid("metadata-not-admin"));
    }
    if !after.g.eq_ignore_ascii_case(&before.g)
        || after.kind != before.kind
        || after.created_by != before.created_by
    {
        return Some(invalid("metadata-identity"));
    }
    if after.admins.is_empty() {
        return Some(invalid("metadata-no-admin"));
    }
    None
}

fn principals(members: &[MemberRef]) -> BTreeSet<&str> {
    members
        .iter()
        .filter_map(|m| m.profile_id.as_deref())
        .collect()
}

fn check_adds(i: &CommitValidationInput<'_>, admin: bool) -> Option<Validation> {
    let before = principals(i.members_before);
    let committer = i.committer.profile_id.as_deref();
    let mut fresh: BTreeSet<&str> = BTreeSet::new();
    for leaf in i.added {
        let Some(p) = leaf.profile_id.as_deref().filter(|_| leaf.ok) else {
            return Some(invalid("bad-leaf"));
        };
        if !before.contains(p) && Some(p) != committer {
            fresh.insert(p);
        }
    }
    if fresh.is_empty() {
        return None;
    }
    let meta = i.metadata_before;
    let creation = i.entry_epoch == 0 && committer == Some(meta.created_by.as_str());
    if meta.kind == ConversationKind::Dm {
        let total: BTreeSet<&str> = before.union(&fresh).copied().collect();
        return (!(creation && total.len() <= 2)).then_some(invalid("dm-new-principal"));
    }
    (!(creation || admin)).then_some(invalid("add-not-admin"))
}

fn check_removals(i: &CommitValidationInput<'_>, admin: bool) -> Option<Validation> {
    for leaf in i.removed {
        let own = leaf.profile_id.is_some() && leaf.profile_id == i.committer.profile_id;
        if own || admin {
            continue;
        }
        if !(i.is_required_removal)(&leaf.device_key) {
            return Some(invalid("remove-not-admin"));
        }
    }
    None
}

pub fn validate_commit(i: &CommitValidationInput<'_>) -> Validation {
    if !i.declared_ok {
        return Validation::Invalid {
            reason: "declared-mismatch",
            split_view: true,
        };
    }
    let Some(committer) = i.committer.profile_id.as_deref() else {
        return invalid("unknown-committer");
    };
    let admin = i.metadata_before.admins.iter().any(|a| a == committer);
    check_metadata_change(i, admin)
        .or_else(|| check_adds(i, admin))
        .or_else(|| check_removals(i, admin))
        .unwrap_or(Validation::Ok)
}

#[cfg(test)]
mod tests {
    //! The web's `__tests__/lib/e2ee/validate.test.ts`, case for case.
    use super::*;

    fn meta() -> GroupMetadata {
        GroupMetadata {
            v: 1,
            g: format!("0x{}", "aa".repeat(32)),
            kind: ConversationKind::Group,
            name: None,
            admins: vec!["alice".into()],
            created_by: "alice".into(),
            history: "from_join".into(),
        }
    }

    fn r(k: &str, p: Option<&str>) -> MemberRef {
        MemberRef {
            device_key: k.into(),
            profile_id: p.map(str::to_string),
        }
    }

    fn a(k: &str, p: &str, ok: bool) -> AddedLeafRef {
        AddedLeafRef {
            device_key: k.into(),
            profile_id: Some(p.into()),
            ok,
        }
    }

    struct Case {
        epoch: u64,
        committer: MemberRef,
        before: Vec<MemberRef>,
        added: Vec<AddedLeafRef>,
        removed: Vec<MemberRef>,
        meta_before: GroupMetadata,
        meta_after: GroupMetadata,
        declared_ok: bool,
        required: fn(&str) -> bool,
    }

    impl Case {
        fn new() -> Case {
            Case {
                epoch: 3,
                committer: r("a1", Some("alice")),
                before: vec![r("a1", Some("alice")), r("b1", Some("bob"))],
                added: vec![],
                removed: vec![],
                meta_before: meta(),
                meta_after: meta(),
                declared_ok: true,
                required: |_| false,
            }
        }

        fn run(&self) -> Validation {
            validate_commit(&CommitValidationInput {
                entry_epoch: self.epoch,
                committer: &self.committer,
                members_before: &self.before,
                added: &self.added,
                removed: &self.removed,
                metadata_before: &self.meta_before,
                metadata_after: &self.meta_after,
                declared_ok: self.declared_ok,
                is_required_removal: &self.required,
            })
        }
    }

    fn reason(v: Validation) -> &'static str {
        match v {
            Validation::Invalid { reason, .. } => reason,
            Validation::Ok => "ok",
        }
    }

    #[test]
    fn accepts_a_plain_self_update() {
        assert_eq!(Case::new().run(), Validation::Ok);
    }

    #[test]
    fn a_declared_mismatch_is_a_split_view_alarm() {
        let mut c = Case::new();
        c.declared_ok = false;
        assert_eq!(
            c.run(),
            Validation::Invalid {
                reason: "declared-mismatch",
                split_view: true
            }
        );
    }

    #[test]
    fn an_unknown_committer_is_invalid() {
        let mut c = Case::new();
        c.committer = r("x", None);
        assert_eq!(reason(c.run()), "unknown-committer");
    }

    #[test]
    fn adding_a_new_principal_needs_an_admin_and_a_group() {
        let mut c = Case::new();
        c.added = vec![a("c1", "carol", true)];
        assert_eq!(c.run(), Validation::Ok);
        c.committer = r("b1", Some("bob"));
        assert_eq!(reason(c.run()), "add-not-admin");
        let mut c = Case::new();
        c.added = vec![a("c1", "carol", true)];
        c.meta_before.kind = ConversationKind::Dm;
        c.meta_after.kind = ConversationKind::Dm;
        assert_eq!(reason(c.run()), "dm-new-principal");
    }

    #[test]
    fn allows_the_creation_commit_including_a_dms_second_principal() {
        let mut dm = meta();
        dm.kind = ConversationKind::Dm;
        dm.admins = vec!["alice".into(), "bob".into()];
        let mut c = Case::new();
        c.epoch = 0;
        c.before = vec![r("a1", Some("alice"))];
        c.added = vec![a("b1", "bob", true)];
        c.meta_before = dm.clone();
        c.meta_after = dm;
        assert_eq!(c.run(), Validation::Ok);
        c.added.push(a("c1", "carol", true));
        assert_eq!(reason(c.run()), "dm-new-principal");
    }

    #[test]
    fn anyone_may_add_devices_of_existing_principals_bad_leaves_are_refused() {
        let mut c = Case::new();
        c.committer = r("b1", Some("bob"));
        c.added = vec![a("a2", "alice", true)];
        assert_eq!(c.run(), Validation::Ok);
        let mut c = Case::new();
        c.added = vec![a("a2", "alice", false)];
        assert_eq!(reason(c.run()), "bad-leaf");
    }

    #[test]
    fn removing_another_principal_needs_an_admin_unless_required() {
        let mut c = Case::new();
        c.removed = vec![r("b1", Some("bob"))];
        assert_eq!(c.run(), Validation::Ok);
        let mut c = Case::new();
        c.committer = r("b1", Some("bob"));
        c.removed = vec![r("a1", Some("alice"))];
        assert_eq!(reason(c.run()), "remove-not-admin");
        c.required = |k| k == "a1";
        assert_eq!(c.run(), Validation::Ok);
        let mut c = Case::new();
        c.committer = r("b1", Some("bob"));
        c.before.push(r("b2", Some("bob")));
        c.removed = vec![r("b2", Some("bob"))];
        assert_eq!(c.run(), Validation::Ok);
    }

    #[test]
    fn metadata_changes_need_an_admin_and_keep_g_kind_and_an_admin() {
        let mut c = Case::new();
        c.meta_after.name = Some("x".into());
        assert_eq!(c.run(), Validation::Ok);
        c.committer = r("b1", Some("bob"));
        assert_eq!(reason(c.run()), "metadata-not-admin");
        let mut c = Case::new();
        c.meta_after.kind = ConversationKind::Dm;
        assert_eq!(reason(c.run()), "metadata-identity");
        let mut c = Case::new();
        c.meta_after.admins = vec![];
        assert_eq!(reason(c.run()), "metadata-no-admin");
        let mut c = Case::new();
        c.meta_after.name = Some("n".repeat(101));
        assert_eq!(reason(c.run()), "metadata-shape");
    }

    #[test]
    fn checks_the_metadata_shape() {
        assert!(is_valid_metadata(&meta()));
        let mut bad = meta();
        bad.v = 2;
        assert!(!is_valid_metadata(&bad));
        let mut bad = meta();
        bad.history = "all".into();
        assert!(!is_valid_metadata(&bad));
    }
}
