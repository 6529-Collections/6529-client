//! Host adapter for the shared Wave projection. This layer owns no accounts.
//!
//! Only the existing authenticated owner constructs this input while holding
//! its serialized account context. There is no deserializer or page setter.
//! Use a fresh, unpredictable revision across account and backend changes.
//! The owner cancels pending reads before dropping that context.

use crate::wave_reader::{Generation, Observation, Phase, Profile, Session};

/// Capture from the native direct viewer who requested GET /waves/{id}.
/// The response alone cannot prove the viewer. Bind it to the operation that
/// issued the request. Drop on redirects, auth loss or any ambiguous outcome.
pub(crate) struct WaveRead<'a> {
    pub generation: Generation,
    pub viewer: Profile<'a>,
    pub id: &'a str,
    /// Require a current successful direct, non-DM response, visible Wave and
    /// parent, and a matching viewer. Never derive from an anonymous response,
    /// a previous subscription, a local row, or permission to chat.
    pub fresh_direct_visible_wave: bool,
    pub subscribed_actions: &'a [&'a str],
}

/// The owner supplies the current retained list. Only include confirmed
/// direct v2 profiles. Never use the page-side remembered account list.
/// The recipient is resolved from native context, never a raw link hint.
pub(crate) struct OwnerRead<'a> {
    pub generation: Generation,
    pub packaged_main_frame: bool,
    pub foreground_unlocked: bool,
    pub retained_direct_v2: &'a [Profile<'a>],
    pub active: Profile<'a>,
    pub recipient: Profile<'a>,
    pub wave_id: &'a str,
    pub phase: Phase,
    pub response: Option<WaveRead<'a>>,
}

impl<'a> OwnerRead<'a> {
    /// Borrow only the target and active identities into shared Core.
    /// Pass the result, including None, to Pending::offer or Pending::finish.
    /// Core owns request validation, revocation and one-shot consumption.
    pub(crate) fn observe(&self) -> Option<Observation<'a>> {
        let people = self.retained_direct_v2;
        if !self.packaged_main_frame
            || !self.foreground_unlocked
            || !(1..=5).contains(&people.len())
            || !people.contains(&self.active)
            || !people.contains(&self.recipient)
        {
            return None;
        }
        for (i, person) in people.iter().enumerate() {
            if people[..i].iter().any(|prior| {
                prior.address.eq_ignore_ascii_case(person.address) || prior.id == person.id
            }) {
                return None;
            }
        }
        let read = self.response.as_ref()?;
        if read.generation != self.generation
            || read.viewer != self.recipient
            || read.id != self.wave_id
            || !read.fresh_direct_visible_wave
            || !read.subscribed_actions.contains(&"DROP_CREATED")
        {
            return None;
        }
        Some(Observation {
            generation: self.generation,
            active: self.active,
            target: self.recipient,
            followed_by: read.viewer,
            wave_id: read.id,
            active_session: Session::RetainedDirectV2,
            target_session: Session::RetainedDirectV2,
            accessible: read.fresh_direct_visible_wave,
            interactive: self.foreground_unlocked,
            phase: self.phase,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wave_reader::Pending;

    const ACTIVE: Profile<'static> = Profile {
        address: "0x1111111111111111111111111111111111111111",
        id: "viewer",
        handle: None,
    };
    const OTHER: Profile<'static> = Profile {
        address: "0x2222222222222222222222222222222222222222",
        id: "reader",
        handle: Some("reader"),
    };
    const WAVE: &str = "00000000-0000-4000-8000-000000000123";

    fn sample<'a>(profiles: &'a [Profile<'a>]) -> OwnerRead<'a> {
        OwnerRead {
            generation: [1; 16],
            packaged_main_frame: true,
            foreground_unlocked: true,
            retained_direct_v2: profiles,
            active: ACTIVE,
            recipient: OTHER,
            wave_id: WAVE,
            phase: Phase::Requested,
            response: Some(WaveRead {
                generation: [1; 16],
                viewer: OTHER,
                id: WAVE,
                fresh_direct_visible_wave: true,
                subscribed_actions: &["DROP_CREATED"],
            }),
        }
    }

    #[test]
    fn active_and_recipient_are_bound_to_fresh_owner_state() {
        let accounts = [ACTIVE, OTHER];
        let mut gate = Pending::default();
        let before = sample(&accounts);
        let revision = gate.offer(before.observe()).unwrap().generation;
        let mut after = sample(&accounts);
        after.active = OTHER;
        after.phase = Phase::Connected;
        after.generation = [2; 16];
        after.response.as_mut().unwrap().generation = after.generation;
        let view = gate.finish(revision, after.observe()).unwrap();
        assert!(view.active == OTHER);
        assert!(gate.finish(revision, after.observe()).is_none());
    }

    #[test]
    fn missing_and_ambiguous_authority_fail_closed() {
        let accounts = [ACTIVE, OTHER];
        let duplicate = [ACTIVE, OTHER, OTHER];
        let too_many = [ACTIVE; 6];
        for i in 0..16 {
            let mut input = sample(&accounts);
            match i {
                0 => input.retained_direct_v2 = &[],
                1 => input.retained_direct_v2 = &accounts[..1],
                2 => input.retained_direct_v2 = &accounts[1..],
                3 => input.retained_direct_v2 = &duplicate,
                4 => input.retained_direct_v2 = &too_many,
                5 => input.packaged_main_frame = false,
                6 => input.foreground_unlocked = false,
                7 => input.response = None,
                8 => input.response.as_mut().unwrap().generation = [2; 16],
                9 => input.response.as_mut().unwrap().viewer = ACTIVE,
                10 => input.response.as_mut().unwrap().id = "other",
                11 => input.response.as_mut().unwrap().fresh_direct_visible_wave = false,
                12 => input.response.as_mut().unwrap().subscribed_actions = &[],
                13 => input.response.as_mut().unwrap().subscribed_actions = &["CHAT"],
                14 => input.active.handle = Some("renamed"),
                _ => input.recipient.id = "removed",
            }
            assert!(input.observe().is_none());
        }
    }
}
