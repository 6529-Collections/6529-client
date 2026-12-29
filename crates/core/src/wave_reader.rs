//! Read-only Wave handoff for a native owner, with no store or sign-in of its own.
//!
//! The host supplies a coherent observation on its serialized account lane.
//! Missing authority means None. Only a fresh, owner-verified direct session,
//! followed Wave and explicit read permission can be projected. Never derive
//! these facts from a page, a notification payload or the presence of cache rows.
//! The owner issues a unique public revision per transition. It validates its
//! own revision and consent before switching. Revoke on pause, account change,
//! new delivery, loss of authorization or transport changes.

pub type Generation = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Profile<'a> {
    pub address: &'a str,
    pub id: &'a str,
    pub handle: Option<&'a str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Session {
    #[cfg(test)]
    Unavailable,
    RetainedDirectV2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Requested,
    Connected,
}

/// Values come exclusively from the native owner. Membership and visibility
/// must refer to this exact recipient, Wave, backend and current generation.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub generation: Generation,
    pub active: Profile<'a>,
    pub target: Profile<'a>,
    pub followed_by: Profile<'a>,
    pub wave_id: &'a str,
    pub active_session: Session,
    pub target_session: Session,
    pub accessible: bool,
    pub interactive: bool,
    pub phase: Phase,
}

/// Only these fields may cross into the trusted, bundled reader.
pub struct Projection<'a> {
    pub version: u8,
    pub generation: Generation,
    pub active: Profile<'a>,
    pub target: Profile<'a>,
    pub wave_id: &'a str,
}

fn hex(n: u8) -> bool {
    n.is_ascii_digit() || (b'a'..=b'f').contains(&n)
}

fn label(s: &str, max: usize, dot: bool) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|n| n.is_ascii_alphanumeric() || n == b'_' || n == b'-' || (dot && n == b'.'))
}

fn valid(p: Profile<'_>) -> bool {
    p.address.len() == 42
        && p.address.starts_with("0x")
        && p.address.bytes().skip(2).all(hex)
        && label(p.id, 128, false)
        && p.handle.is_none_or(|s| label(s, 100, true))
}

impl<'a> Observation<'a> {
    fn project(self, phase: Phase) -> Option<Projection<'a>> {
        let unique = self.active == self.target
            || (self.active.address != self.target.address && self.active.id != self.target.id);
        let wave = self.wave_id.len() == 36
            && self.wave_id.bytes().enumerate().all(|(i, n)| match i {
                8 | 13 | 18 | 23 => n == b'-',
                _ => hex(n),
            });
        (self.phase == phase
            && self.generation != [0; 16]
            && self.interactive
            && self.accessible
            && self.active_session == Session::RetainedDirectV2
            && self.target_session == Session::RetainedDirectV2
            && unique
            && valid(self.active)
            && valid(self.target)
            && self.target == self.followed_by
            && wave)
            .then_some(Projection {
                version: 1,
                generation: self.generation,
                active: self.active,
                target: self.target,
                wave_id: self.wave_id,
            })
    }
}

/// One pending notification per reader. Retains no account collection.
/// Keep the native owner's snapshot alive only while a decision is pending.
#[derive(Default)]
pub struct Pending<'a>(Option<Projection<'a>>);

impl<'a> Pending<'a> {
    pub fn revoke(&mut self) {
        self.0 = None;
    }

    pub fn offer(&mut self, current: Option<Observation<'a>>) -> Option<&Projection<'a>> {
        self.revoke();
        self.0 = current.and_then(|f| f.project(Phase::Requested));
        self.0.as_ref()
    }

    /// Consume once. A successful owner decision always issues a fresh
    /// revision, even for the already active profile.
    pub fn finish<'b>(
        &mut self,
        expected: Generation,
        current: Option<Observation<'b>>,
    ) -> Option<Projection<'b>> {
        let offer = self.0.take()?;
        let now = current?.project(Phase::Connected)?;
        (expected == offer.generation
            && expected != now.generation
            && now.active == offer.target
            && now.target == offer.target
            && now.wave_id == offer.wave_id)
            .then_some(now)
    }
}

impl std::fmt::Debug for Profile<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Projection<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Projection").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Profile<'static> = Profile {
        address: "0x1111111111111111111111111111111111111111",
        id: "first",
        handle: None,
    };
    const B: Profile<'static> = Profile {
        address: "0x2222222222222222222222222222222222222222",
        id: "other",
        handle: Some("reader"),
    };
    const WAVE: &str = "00000000-0000-4000-8000-000000000123";

    fn facts() -> Observation<'static> {
        Observation {
            generation: [1; 16],
            active: A,
            target: B,
            followed_by: B,
            wave_id: WAVE,
            active_session: Session::RetainedDirectV2,
            target_session: Session::RetainedDirectV2,
            accessible: true,
            interactive: true,
            phase: Phase::Requested,
        }
    }

    #[test]
    fn projection_does_not_switch_and_is_single_use() {
        let mut request = Pending::default();
        assert!(request.offer(None).is_none());
        let view = request.offer(Some(facts())).unwrap();
        assert_eq!(view.version, 1);
        assert!(view.active == A);
        assert!(view.target == B);
        assert_eq!(view.wave_id, WAVE);
        let generation = view.generation;
        let changed = Observation {
            active: B,
            phase: Phase::Connected,
            generation: [2; 16],
            ..facts()
        };
        assert!(request.finish(generation, Some(changed)).is_some());
        assert!(request.finish(generation, Some(changed)).is_none());
    }

    #[test]
    fn rejects_missing_or_ambiguous_session_and_wave_scope() {
        for i in 0..13 {
            let mut f = facts();
            match i {
                0 => f.active_session = Session::Unavailable,
                1 => f.target_session = Session::Unavailable,
                2 => f.followed_by = A,
                3 => f.interactive = false,
                4 => f.accessible = false,
                5 => f.wave_id = "/waves/bad",
                6 => f.generation = [0; 16],
                7 => f.active.address = B.address,
                8 => f.active.id = B.id,
                9 => f.active.handle = Some("not valid"),
                10 => f.active.id = "",
                11 => f.active.address = "bad",
                _ => f.phase = Phase::Connected,
            }
            assert!(Pending::default().offer(Some(f)).is_none());
        }
    }

    #[test]
    fn stale_decisions_and_removed_access_never_deliver() {
        for i in 0..10 {
            let mut request = Pending::default();
            let mut prior = request.offer(Some(facts())).unwrap().generation;
            let mut f = Observation {
                active: B,
                generation: [2; 16],
                phase: Phase::Connected,
                ..facts()
            };
            match i {
                0 => request.revoke(),
                1 => prior = [3; 16],
                2 => f.active = A,
                3 => f.target = A,
                4 => f.generation = prior,
                5 => f.interactive = false,
                6 => f.phase = Phase::Requested,
                7 => f.wave_id = "00000000-0000-4000-8000-000000000124",
                8 => f.accessible = false,
                _ => f.target_session = Session::Unavailable,
            }
            assert!(request.finish(prior, Some(f)).is_none());
            assert!(request.finish(prior, Some(f)).is_none());
        }
    }
}
