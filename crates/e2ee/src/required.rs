//! Contract 8.2 required changes and 8.4 maintenance, as pure functions (the
//! web's `lib/e2ee/engine/required-changes.ts`).

use crate::records::LeafActivity;
use std::collections::{BTreeMap, BTreeSet};

pub const T_IDLE_MS: i64 = 60 * 86_400_000;
pub const T_PCS_MS: i64 = 14 * 86_400_000;
/// Tolerance when judging someone else's idle removal (clock skew).
const IDLE_SKEW_MS: i64 = 86_400_000;

/// A leaf and its owner, when known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRef {
    pub device_key: String,
    pub profile_id: Option<String>,
}

/// What the directory knows about a leaf's device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceStatus {
    /// A revocation with a verified signature (2.4).
    pub revoked: bool,
    /// Grant expiry (ms), when known.
    pub expires_at: Option<i64>,
    /// The grant failed verification when last checked.
    pub bad_grant: bool,
}

#[derive(Clone, Debug)]
pub struct RequiredChangesInput<'a> {
    pub now: i64,
    pub own_device_key: &'a str,
    pub own_profile_id: &'a str,
    pub members: &'a [MemberRef],
    pub leaving: &'a BTreeSet<String>,
    pub bad_grants: &'a BTreeSet<String>,
    pub device_status: &'a BTreeMap<String, DeviceStatus>,
    pub activity: &'a BTreeMap<String, LeafActivity>,
    pub last_self_update_at: i64,
    pub self_update_requested: bool,
    /// Active, trusted devices per member principal (when known).
    pub active_devices: &'a BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequiredChanges {
    /// Revoked, expired, leaving or bad-grant leaves: overdue at once.
    pub strict_removals: Vec<String>,
    /// Idle longer than T_IDLE: overdue at discovery.
    pub idle_removals: Vec<String>,
    /// Active devices of this device's own principal that are not leaves.
    pub own_adds: Vec<String>,
    /// Active devices of other member principals that are not leaves:
    /// (profile, device key).
    pub other_adds: Vec<(String, String)>,
    pub self_update_due: bool,
}

/// Why a leaf must go at once (contract 8.2 STRICT).
pub fn is_strict_removal(
    device_key: &str,
    now: i64,
    leaving: &BTreeSet<String>,
    bad_grants: &BTreeSet<String>,
    device_status: &BTreeMap<String, DeviceStatus>,
) -> bool {
    if leaving.contains(device_key) || bad_grants.contains(device_key) {
        return true;
    }
    device_status
        .get(device_key)
        .is_some_and(|s| s.revoked || s.bad_grant || s.expires_at.is_some_and(|e| e <= now))
}

fn is_idle(activity: Option<&LeafActivity>, now: i64) -> bool {
    activity.is_some_and(|a| now - a.at > T_IDLE_MS)
}

/// Lenient reading for validating another member's idle removal: history
/// before this device joined is unknown, so only positive evidence of
/// activity within T_IDLE rejects it.
pub fn may_be_idle(activity: Option<&LeafActivity>, at_ms: i64) -> bool {
    match activity {
        Some(a) if a.known => at_ms - a.at >= T_IDLE_MS - IDLE_SKEW_MS,
        _ => true,
    }
}

/// Member principals and their leaves; a principal whose every leaf is
/// leaving has left and is never re-added.
fn member_principals(input: &RequiredChangesInput<'_>) -> BTreeMap<String, BTreeSet<String>> {
    let mut principals: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in input.members {
        if let Some(p) = &m.profile_id {
            principals
                .entry(p.clone())
                .or_default()
                .insert(m.device_key.clone());
        }
    }
    principals.retain(|_, leaves| !leaves.iter().all(|k| input.leaving.contains(k)));
    principals
}

pub fn compute_required_changes(input: &RequiredChangesInput<'_>) -> RequiredChanges {
    let mut out = RequiredChanges::default();
    for m in input.members {
        if m.device_key == input.own_device_key {
            continue;
        }
        if is_strict_removal(
            &m.device_key,
            input.now,
            input.leaving,
            input.bad_grants,
            input.device_status,
        ) {
            out.strict_removals.push(m.device_key.clone());
        } else if is_idle(input.activity.get(&m.device_key), input.now) {
            out.idle_removals.push(m.device_key.clone());
        }
    }
    let removed: BTreeSet<&String> = out
        .strict_removals
        .iter()
        .chain(out.idle_removals.iter())
        .collect();
    let leaf_keys: BTreeSet<&String> = input.members.iter().map(|m| &m.device_key).collect();
    for profile in member_principals(input).keys() {
        for key in input.active_devices.get(profile).into_iter().flatten() {
            let blocked = leaf_keys.contains(key)
                || removed.contains(key)
                || is_strict_removal(
                    key,
                    input.now,
                    input.leaving,
                    input.bad_grants,
                    input.device_status,
                );
            if blocked {
                continue;
            }
            if profile == input.own_profile_id {
                out.own_adds.push(key.clone());
            } else {
                out.other_adds.push((profile.clone(), key.clone()));
            }
        }
    }
    out.self_update_due =
        input.self_update_requested || input.now - input.last_self_update_at >= T_PCS_MS;
    out
}

pub fn has_overdue_changes(c: &RequiredChanges) -> bool {
    !c.strict_removals.is_empty() || !c.idle_removals.is_empty() || !c.own_adds.is_empty()
}

#[cfg(test)]
mod tests {
    //! The web's `__tests__/lib/e2ee/required-changes.test.ts`, case for case.
    use super::*;

    const NOW: i64 = 1_800_000_000_000;
    const OWN: &str = "0xown";

    fn ok(expires: i64) -> DeviceStatus {
        DeviceStatus {
            revoked: false,
            expires_at: Some(expires),
            bad_grant: false,
        }
    }

    fn m(k: &str, p: &str) -> MemberRef {
        MemberRef {
            device_key: k.into(),
            profile_id: Some(p.into()),
        }
    }

    fn known(at: i64) -> LeafActivity {
        LeafActivity { at, known: true }
    }

    struct Case {
        members: Vec<MemberRef>,
        leaving: BTreeSet<String>,
        bad: BTreeSet<String>,
        status: BTreeMap<String, DeviceStatus>,
        activity: BTreeMap<String, LeafActivity>,
        last_self_update_at: i64,
        requested: bool,
        active: BTreeMap<String, Vec<String>>,
    }

    impl Case {
        fn new() -> Case {
            Case {
                members: vec![m(OWN, "me"), m("0xb1", "bob"), m("0xc1", "carol")],
                leaving: BTreeSet::new(),
                bad: BTreeSet::new(),
                status: [OWN, "0xb1", "0xc1"]
                    .iter()
                    .map(|k| (k.to_string(), ok(NOW + 1_000_000_000)))
                    .collect(),
                activity: [OWN, "0xb1", "0xc1"]
                    .iter()
                    .map(|k| (k.to_string(), known(NOW)))
                    .collect(),
                last_self_update_at: NOW,
                requested: false,
                active: BTreeMap::new(),
            }
        }

        fn run(&self) -> RequiredChanges {
            compute_required_changes(&RequiredChangesInput {
                now: NOW,
                own_device_key: OWN,
                own_profile_id: "me",
                members: &self.members,
                leaving: &self.leaving,
                bad_grants: &self.bad,
                device_status: &self.status,
                activity: &self.activity,
                last_self_update_at: self.last_self_update_at,
                self_update_requested: self.requested,
                active_devices: &self.active,
            })
        }
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn is_empty_for_a_healthy_group() {
        let c = Case::new().run();
        assert_eq!(c, RequiredChanges::default());
        assert!(!has_overdue_changes(&c));
    }

    #[test]
    fn revoked_expired_leaving_and_bad_grant_leaves_are_strict() {
        let mut k = Case::new();
        k.members.push(m("0xd1", "dave"));
        k.members.push(m("0xe1", "erin"));
        k.leaving = set(&["0xd1"]);
        k.bad = set(&["0xe1"]);
        k.status = [
            (
                "0xb1".to_string(),
                DeviceStatus {
                    revoked: true,
                    expires_at: Some(NOW + 1_000_000_000),
                    bad_grant: false,
                },
            ),
            ("0xc1".to_string(), ok(NOW)),
        ]
        .into_iter()
        .collect();
        let mut c = k.run();
        c.strict_removals.sort();
        assert_eq!(c.strict_removals, ["0xb1", "0xc1", "0xd1", "0xe1"]);
        assert!(has_overdue_changes(&c));
    }

    #[test]
    fn never_removes_the_own_leaf() {
        let mut k = Case::new();
        k.status = [(
            OWN.to_string(),
            DeviceStatus {
                revoked: true,
                expires_at: Some(0),
                bad_grant: true,
            },
        )]
        .into_iter()
        .collect();
        assert!(k.run().strict_removals.is_empty());
    }

    #[test]
    fn flags_idle_leaves_after_60_days() {
        let mut k = Case::new();
        k.activity = [
            (OWN.to_string(), known(NOW - T_IDLE_MS - 1)),
            (
                "0xb1".to_string(),
                LeafActivity {
                    at: NOW - T_IDLE_MS - 1,
                    known: false,
                },
            ),
            ("0xc1".to_string(), known(NOW - T_IDLE_MS + 1000)),
        ]
        .into_iter()
        .collect();
        assert_eq!(k.run().idle_removals, ["0xb1"]);
    }

    #[test]
    fn is_lenient_when_judging_someone_elses_idle_removal() {
        assert!(may_be_idle(None, NOW));
        assert!(may_be_idle(
            Some(&LeafActivity {
                at: NOW,
                known: false
            }),
            NOW
        ));
        assert!(!may_be_idle(Some(&known(NOW - 1000)), NOW));
        assert!(may_be_idle(Some(&known(NOW - T_IDLE_MS)), NOW));
    }

    #[test]
    fn finds_missing_devices_own_and_others() {
        let mut k = Case::new();
        k.active = [
            ("me".to_string(), vec![OWN.to_string(), "0xa2".into()]),
            ("bob".to_string(), vec!["0xb1".into(), "0xb2".into()]),
            ("carol".to_string(), vec!["0xc1".into()]),
        ]
        .into_iter()
        .collect();
        let c = k.run();
        assert_eq!(c.own_adds, ["0xa2"]);
        assert_eq!(c.other_adds, [("bob".to_string(), "0xb2".to_string())]);
    }

    #[test]
    fn re_adds_a_principals_new_device_when_its_only_leaf_is_revoked() {
        let mut k = Case::new();
        k.status = [(
            "0xb1".to_string(),
            DeviceStatus {
                revoked: true,
                expires_at: Some(NOW + 1_000_000_000),
                bad_grant: false,
            },
        )]
        .into_iter()
        .collect();
        k.active = [("bob".to_string(), vec!["0xb2".to_string()])]
            .into_iter()
            .collect();
        let c = k.run();
        assert_eq!(c.strict_removals, ["0xb1"]);
        assert_eq!(c.other_adds, [("bob".to_string(), "0xb2".to_string())]);
    }

    #[test]
    fn does_not_add_devices_of_a_leaving_principal() {
        let mut k = Case::new();
        k.leaving = set(&["0xb1"]);
        k.active = [("bob".to_string(), vec!["0xb2".to_string()])]
            .into_iter()
            .collect();
        assert!(k.run().other_adds.is_empty());
    }

    #[test]
    fn does_not_add_devices_that_are_themselves_required_removals() {
        let mut k = Case::new();
        k.active = [("bob".to_string(), vec!["0xb2".to_string()])]
            .into_iter()
            .collect();
        k.status = [("0xb2".to_string(), ok(NOW - 1))].into_iter().collect();
        assert!(k.run().other_adds.is_empty());
    }

    #[test]
    fn schedules_self_updates_every_14_days_or_on_request() {
        let mut k = Case::new();
        k.last_self_update_at = NOW - T_PCS_MS;
        assert!(k.run().self_update_due);
        k.last_self_update_at = NOW - T_PCS_MS + 1;
        assert!(!k.run().self_update_due);
        k.requested = true;
        assert!(k.run().self_update_due);
    }

    #[test]
    fn strict_removal_reads_status_leaving_and_bad_grants() {
        let none = BTreeSet::new();
        let status = BTreeMap::new();
        assert!(!is_strict_removal("0xz", NOW, &none, &none, &status));
        assert!(is_strict_removal(
            "0xz",
            NOW,
            &set(&["0xz"]),
            &none,
            &status
        ));
        let bad: BTreeMap<String, DeviceStatus> = [(
            "0xz".to_string(),
            DeviceStatus {
                revoked: false,
                expires_at: None,
                bad_grant: true,
            },
        )]
        .into_iter()
        .collect();
        assert!(is_strict_removal("0xz", NOW, &none, &none, &bad));
    }
}
