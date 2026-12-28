use super::*;
use client_core::api::native_reader::scene::DirectAccount;
const ADDRESS: &str = "0x0000000000000000000000000000000000000001";

fn identity() -> DirectAccount {
    DirectAccount {
        address: ADDRESS.into(),
        profile_id: "viewer".into(),
    }
}
#[test]
fn changed_and_reselected_identity_cannot_accept_a_stale_callback() {
    let mut owner = Coordinator::default();
    let (first, prior) = owner.begin(vec![identity()], 0, None, || true).unwrap();
    let (next, now) = owner.begin(vec![identity()], 0, None, || true).unwrap();
    assert!(prior.is_cancelled());
    assert!(!first.current());
    first.revoke();
    assert!(next.current());
    assert!(!now.is_cancelled());
    drop(owner);
    assert!(!next.current());
    assert!(now.is_cancelled());
}
#[test]
fn host_revocation_is_terminal_even_if_the_same_window_returns() {
    let visible = Rc::new(Cell::new(true));
    let mut owner = Coordinator::default();
    let (scope, attempt) = owner
        .begin(vec![identity()], 0, None, {
            let visible = visible.clone();
            move || visible.get()
        })
        .unwrap();
    assert!(scope.current());
    assert!(
        scope
            .tap(NativeTap {
                notification: 1,
                recipient: "viewer".into(),
                wave: "00000000-0000-4000-8000-000000000001".into(),
                hint: None
            })
            .is_none()
    );
    visible.set(false);
    assert!(!scope.current());
    visible.set(true);
    assert!(!scope.current());
    assert!(attempt.is_cancelled());
}
#[test]
fn invalid_replacements_cancel_before_new_requests() {
    let mut owner = Coordinator::default();
    for (accounts, index) in [
        (vec![], 0),
        (vec![identity()], 1),
        (vec![identity(), identity()], 0),
        (
            vec![DirectAccount {
                profile_id: "".into(),
                ..identity()
            }],
            0,
        ),
        (
            vec![DirectAccount {
                address: "0x".into(),
                ..identity()
            }],
            0,
        ),
    ] {
        let (old, pending) = owner.begin(vec![identity()], 0, None, || true).unwrap();
        assert!(owner.begin(accounts, index, None, || true).is_err());
        assert!(pending.is_cancelled());
        assert!(!old.current());
    }
    assert!(owner.begin(vec![identity()], 0, None, || false).is_err());
}
#[test]
fn a_dead_scope_does_not_keep_the_owner_or_its_verifier_alive() {
    let mut owner = Coordinator::default();
    let verifier = Rc::new(Cell::new(true));
    let (scope, attempt) = owner
        .begin(vec![identity()], 0, None, {
            let v = verifier.clone();
            move || v.get()
        })
        .unwrap();
    owner.clear();
    assert!(attempt.is_cancelled());
    assert_eq!(Rc::strong_count(&verifier), 1);
    assert!(!scope.current());
}

#[test]
fn scene_loss_during_a_foreground_check_retires_the_generation() {
    let mut owner = Coordinator::default();
    let signal = Rc::new(RefCell::new(None::<Capture>));
    let (scope, task) = owner
        .begin(vec![identity()], 0, None, {
            let signal = signal.clone();
            move || {
                if let Some(scene) = signal.take() {
                    scene.revoke();
                }
                true
            }
        })
        .unwrap();
    signal.replace(Some(scope.clone()));
    assert!(!scope.current());
    assert!(task.is_cancelled());
    assert!(!scope.current());
}

#[test]
fn roster_limit_and_ambiguity_apply_to_all_retained_accounts() {
    let make = |n: usize| -> Vec<_> {
        (0..n)
            .map(|i| DirectAccount {
                profile_id: format!("viewer-{i}"),
                address: format!("0x{:040x}", i + 10),
            })
            .collect()
    };
    assert!(validate_roster(&mut make(5), 4));
    assert!(!validate_roster(&mut make(6), 0));
    let mut duplicate = make(5);
    duplicate[4].profile_id = "Viewer-2".into();
    assert!(!validate_roster(&mut duplicate, 0));
    let mut duplicate = make(5);
    duplicate[4].address = format!("0x{:040X}", 12);
    assert!(!validate_roster(&mut duplicate, 0));
}
