//! Enrollment with the combined grant, the KeyPackage pool, claims and the
//! device directory, against the in-memory delivery service. Ported from the
//! web's `engine.lifecycle`, `engine.devices`, `engine.needs-new-device`,
//! `engine.login-grant`, `directory.revocation` and `trust` tests where the
//! native flow is the same.

mod support;

use client_e2ee::EngineStatus;
use client_e2ee::api::{ApiRevocation, ClaimTarget, E2eeApi, PolicyStatus};
use client_e2ee::directory::{DeviceDirectory, RevocationState};
use client_e2ee::mls::MlsClient;
use client_e2ee::records::E2EE_CIPHERSUITE;
use std::sync::atomic::Ordering;
use support::*;

const DAY: i64 = 86_400_000;

#[test]
fn one_grant_enrolls_registers_and_fills_the_pool() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut d = w.device(&alice, "a1", &keys);
    assert_eq!(d.engine.status(), EngineStatus::NeedsEnrollment);
    assert!(d.engine.needs_new_device().unwrap());
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    assert_eq!(
        d.calls.load(Ordering::SeqCst),
        1,
        "exactly one wallet grant"
    );
    let key = d.engine.device_key().unwrap().to_string();
    assert_eq!(w.ds.one_time_available(&key), 30);
    let me = w.ds.api("alice").get_me().unwrap();
    let status = &me.key_packages[0];
    assert!(status.last_resort_expires_at.is_some());
    let this = d.engine.this_device().unwrap();
    assert!(this.is_this_device && this.verified && this.linked_author_proof);
    assert_eq!(this.platform, "desktop");
    // Enrolling again on a ready engine does nothing (no renewal due).
    d.engine.enroll().unwrap();
    assert_eq!(d.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_restart_restores_the_device_without_a_prompt() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let key = {
        let mut d = w.device(&alice, "a1", &keys);
        d.engine.enroll().unwrap();
        d.engine.device_key().unwrap().to_string()
    };
    let d = w.device(&alice, "a1", &keys);
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    assert_eq!(d.engine.device_key(), Some(key.as_str()));
    assert_eq!(d.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_declined_grant_leaves_needs_enrollment() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut d = w.device(&alice, "a1", &keys);
    *d.refuse.lock().unwrap() = true;
    let e = d.engine.enroll().unwrap_err();
    assert!(e.is_code("E2EE_SIGNATURE_REJECTED"));
    assert_eq!(d.engine.status(), EngineStatus::NeedsEnrollment);
    assert_eq!(d.engine.error(), Some("E2EE_SIGNATURE_REJECTED"));
    // Nothing was registered.
    assert!(w.ds.api("alice").get_me().unwrap().devices.is_empty());
    *d.refuse.lock().unwrap() = false;
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
}

#[test]
fn a_pending_grant_resumes_and_a_refused_one_starts_over() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut d = w.device(&alice, "a1", &keys);
    // The wallet signs, then registration gets no answer.
    w.ds.state.lock().unwrap().fail_once.insert(
        "e2ee/devices/login-grant".into(),
        client_e2ee::api::ApiError::new(0, None, "offline"),
    );
    assert!(d.engine.enroll().is_err());
    assert_eq!(d.engine.status(), EngineStatus::Error);
    assert!(
        !d.engine.needs_new_device().unwrap(),
        "the signed grant is kept"
    );
    // A restart resumes the stored grant: no second prompt.
    let mut d = w.device(&alice, "a1", &keys);
    assert_eq!(d.engine.status(), EngineStatus::NeedsEnrollment);
    assert_eq!(d.engine.enroll_without_prompt(), EngineStatus::Ready);
    assert_eq!(d.calls.load(Ordering::SeqCst), 0);

    // Another machine whose stored grant the server stops accepting.
    let mut e = w.device(&alice, "a2", &keys);
    w.ds.state.lock().unwrap().fail_once.insert(
        "e2ee/devices/login-grant".into(),
        client_e2ee::api::ApiError::new(0, None, "offline"),
    );
    assert!(e.engine.enroll().is_err());
    assert_eq!(w.ds.count("e2ee/devices/login-grant"), 3);
    let pending = e.engine.device_key().unwrap().to_string();
    let ids: Vec<String> = {
        let s = w.ds.state.lock().unwrap();
        s.devices.values().map(|d| d.grant_id.clone()).collect()
    };
    // Revoke every grant the second device could hold (its pending one is
    // the only one not registered).
    for id in all_grant_ids(&w) {
        if !ids.contains(&id) {
            w.ds.revoke_grant(&id);
        }
    }
    let mut e = w.device(&alice, "a2", &keys);
    // Without a prompt the refusal is reported and the pending device dropped.
    assert_eq!(
        e.engine.enroll_without_prompt(),
        EngineStatus::NeedsEnrollment
    );
    assert!(e.engine.needs_new_device().unwrap());
    // With a prompt a fresh device enrolls with one new grant.
    e.engine.enroll().unwrap();
    assert_eq!(e.engine.status(), EngineStatus::Ready);
    assert_ne!(e.engine.device_key().unwrap(), pending);
    assert_eq!(e.calls.load(Ordering::SeqCst), 1);
}

fn all_grant_ids(w: &World) -> Vec<String> {
    w.ds.grant_ids()
}

#[test]
fn the_eleventh_device_hits_the_device_limit() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    for i in 0..MAX_DEVICES {
        let mut d = w.device(&alice, &format!("d{i}"), &keys);
        d.engine.enroll().unwrap();
        assert_eq!(d.engine.status(), EngineStatus::Ready);
    }
    let mut extra = w.device(&alice, "extra", &keys);
    extra.engine.enroll().unwrap();
    assert_eq!(extra.engine.status(), EngineStatus::DeviceLimit);
    // The screen can list the devices to revoke.
    assert_eq!(extra.engine.devices().len(), MAX_DEVICES);
    // Revoke one from another device; the stored grant then registers
    // without a second prompt.
    let mut first = w.device(&alice, "d0", &keys);
    let victim = w
        .device(&alice, "d1", &keys)
        .engine
        .device_key()
        .unwrap()
        .to_string();
    first.engine.revoke_device(&victim).unwrap();
    assert_eq!(extra.calls.load(Ordering::SeqCst), 1);
    let mut extra = w.device(&alice, "extra", &keys);
    extra.engine.enroll().unwrap();
    assert_eq!(extra.engine.status(), EngineStatus::Ready);
    assert_eq!(extra.calls.load(Ordering::SeqCst), 0, "no second grant");
}

#[test]
fn renewal_in_the_last_14_days_takes_one_new_grant() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut d = w.device(&alice, "a1", &keys);
    d.engine.enroll().unwrap();
    let key = d.engine.device_key().unwrap().to_string();
    let before = w.ds.api("alice").get_device(&key).unwrap();
    w.clock.advance(170 * DAY);
    d.engine.enroll().unwrap();
    assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    let after = w.ds.api("alice").get_device(&key).unwrap();
    assert_eq!(after.device_key, key, "the same MLS key");
    assert_ne!(after.grant_id, before.grant_id);
    assert!(after.grant.expires_at > before.grant.expires_at);
    assert_eq!(d.engine.status(), EngineStatus::Ready);
}

#[test]
fn refresh_refills_the_pool_after_claims() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let bob = w.user("bob");
    let mut a = w.device(&alice, "a1", &keys);
    let mut b = w.device(&bob, "b1", &keys);
    a.engine.enroll().unwrap();
    b.engine.enroll().unwrap();
    let bob_key = b.engine.device_key().unwrap().to_string();
    for _ in 0..25 {
        let c = a
            .engine
            .claim_key_packages(
                &[ClaimTarget {
                    profile_id: "bob".into(),
                    device_keys: None,
                }],
                None,
                E2EE_CIPHERSUITE,
            )
            .unwrap();
        assert_eq!(c.status["bob"], PolicyStatus::Ok);
        assert_eq!(c.packages.len(), 1);
    }
    assert_eq!(w.ds.one_time_available(&bob_key), 5);
    b.engine.refresh_me().unwrap();
    assert_eq!(w.ds.one_time_available(&bob_key), 30);
}

#[test]
fn claims_skip_own_revoked_and_unlisted_devices() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let bob = w.user("bob");
    let mut a1 = w.device(&alice, "a1", &keys);
    let mut a2 = w.device(&alice, "a2", &keys);
    let mut b1 = w.device(&bob, "b1", &keys);
    let mut b2 = w.device(&bob, "b2", &keys);
    for d in [&mut a1, &mut a2, &mut b1, &mut b2] {
        d.engine.enroll().unwrap();
    }
    let a1_key = a1.engine.device_key().unwrap().to_string();
    let b2_key = b2.engine.device_key().unwrap().to_string();
    // Own profile: the sibling, never this device.
    let own = a1
        .engine
        .claim_key_packages(
            &[ClaimTarget {
                profile_id: "alice".into(),
                device_keys: None,
            }],
            None,
            E2EE_CIPHERSUITE,
        )
        .unwrap();
    assert_eq!(own.packages.len(), 1);
    assert_ne!(own.packages[0].device.device_key, a1_key);
    // Only the listed device.
    let listed = a1
        .engine
        .claim_key_packages(
            &[ClaimTarget {
                profile_id: "bob".into(),
                device_keys: Some(vec![b2_key.clone()]),
            }],
            None,
            E2EE_CIPHERSUITE,
        )
        .unwrap();
    assert_eq!(listed.packages.len(), 1);
    assert_eq!(listed.packages[0].device.device_key, b2_key);
    // Revoked devices are not claimed.
    b1.engine.revoke_device(&b2_key).unwrap();
    let after = a1
        .engine
        .claim_key_packages(
            &[ClaimTarget {
                profile_id: "bob".into(),
                device_keys: None,
            }],
            None,
            E2EE_CIPHERSUITE,
        )
        .unwrap();
    assert!(after.packages.iter().all(|p| p.device.device_key != b2_key));
    // Policy refusals carry their status and no packages.
    w.ds.state
        .lock()
        .unwrap()
        .policy
        .insert(("alice".into(), "bob".into()), PolicyStatus::Blocked);
    let blocked = a1
        .engine
        .claim_key_packages(
            &[ClaimTarget {
                profile_id: "bob".into(),
                device_keys: None,
            }],
            None,
            E2EE_CIPHERSUITE,
        )
        .unwrap();
    assert_eq!(blocked.status["bob"], PolicyStatus::Blocked);
    assert!(blocked.packages.is_empty());
}

#[test]
fn revoking_this_device_wipes_it_back_to_enrollment() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut d = w.device(&alice, "a1", &keys);
    d.engine.enroll().unwrap();
    let key = d.engine.device_key().unwrap().to_string();
    d.engine.revoke_device(&key).unwrap();
    assert_eq!(d.engine.status(), EngineStatus::NeedsEnrollment);
    assert!(d.engine.device_key().is_none());
    // The stored state is gone too: a restart needs enrollment.
    let d = w.device(&alice, "a1", &keys);
    assert_eq!(d.engine.status(), EngineStatus::NeedsEnrollment);
}

#[test]
fn a_revocation_counts_only_with_a_valid_signature_from_an_allowed_device() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let bob = w.user("bob");
    let mut a1 = w.device(&alice, "a1", &keys);
    let mut a2 = w.device(&alice, "a2", &keys);
    let mut b1 = w.device(&bob, "b1", &keys);
    for d in [&mut a1, &mut a2, &mut b1] {
        d.engine.enroll().unwrap();
    }
    let a2_key = a2.engine.device_key().unwrap().to_string();
    let b1_key = b1.engine.device_key().unwrap().to_string();
    a1.engine.revoke_device(&a2_key).unwrap();
    let api = w.ds.api("bob");
    let mut dir = DeviceDirectory::default();
    let now = w.clock.now();
    let pinned = |_: &str, _: &str| None;
    let record = api.get_device(&a2_key).unwrap();
    assert_eq!(
        dir.revocation_state(&api, &record, now, &pinned).unwrap(),
        RevocationState::Verified
    );
    // A forged signature: the server says revoked, the client says no.
    let mut forged = record.clone();
    let rev = forged.revocation.as_mut().unwrap();
    rev.signature = format!("0x{}", "00".repeat(64));
    let mut dir = DeviceDirectory::default();
    assert_eq!(
        dir.revocation_state(&api, &forged, now, &pinned).unwrap(),
        RevocationState::Unverified
    );
    // A revocation "signed" by another person's device does not count.
    let other = MlsClient::create().unwrap();
    let mut by_bob = record.clone();
    by_bob.revocation = Some(ApiRevocation {
        revoker_device_key: b1_key,
        revoked_at: record.revocation.as_ref().unwrap().revoked_at,
        signature: other.sign_digest(&[0u8; 32]).unwrap(),
    });
    let mut dir = DeviceDirectory::default();
    assert_eq!(
        dir.revocation_state(&api, &by_bob, now, &pinned).unwrap(),
        RevocationState::Unverified
    );
}

#[test]
fn a_stale_process_stops_instead_of_overwriting_newer_state() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut a = w.device(&alice, "a1", &keys);
    a.engine.enroll().unwrap();
    // Two processes open the same profile's state.
    let mut first = w.device(&alice, "a1", &keys);
    let mut second = w.device(&alice, "a1", &keys);
    first.engine.rename_this_device("first").unwrap();
    let e = second.engine.rename_this_device("second").unwrap_err();
    assert_eq!(e.message(), "E2EE_STATE_CONFLICT");
    // The stale engine refuses everything afterwards.
    assert!(second.engine.revoke_device("0x00").is_err());
    let me = w.ds.api("alice").get_me().unwrap();
    assert_eq!(me.devices[0].label, "first");
}
