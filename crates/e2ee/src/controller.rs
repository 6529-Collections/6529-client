//! Orchestration (the web's `lib/e2ee/engine/controller.ts`): sync passes,
//! maintenance, outbox flushing, wake events. The web arms timers; here the
//! timers are due times the next [`Engine::sync`] (or [`Engine::run_due`])
//! acts on, so the host owns the clock and the threads.

use crate::engine::Engine;
use crate::error::{E2eeError, Result};
use crate::groups::is_active;
use crate::maintenance::Planner;
use crate::mls::safety_code;
use crate::records::{ConversationKind, GroupStatus, MessageKind, StoredMessage, history_key};
use crate::types::EngineStatus;
use std::collections::BTreeMap;

const MAINTAIN_EVERY_MS: i64 = 10 * 60_000;
/// Retries of an own device's add while its KeyPackages are not uploaded:
/// after 1, 2, 4, 8 and 16 s.
const OWN_ADD_RETRIES: u32 = 5;
const OWN_ADD_RETRY_MS: i64 = 1_000;

/// A conversation as a UI lists it (`E2eeConversation`, without profiles).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    pub g: String,
    pub kind: ConversationKind,
    /// A DM's other person, kept after they leave (`dmPeer`).
    pub dm_peer: Option<String>,
    /// The group's MLS ciphersuite.
    pub ciphersuite: u16,
    /// The conversation that continues this one (a superseded one's
    /// restart), and the one this continues.
    pub successor: Option<String>,
    pub predecessor: Option<String>,
    pub name: Option<String>,
    /// Member profiles and their leaves.
    pub members: BTreeMap<String, Vec<String>>,
    pub admins: Vec<String>,
    pub created_by: String,
    pub epoch: u64,
    pub safety_code: String,
    pub status: GroupStatus,
    pub invalid_reason: Option<String>,
    pub delayed: bool,
    pub split_view: bool,
    pub unread: usize,
    pub updated_at: i64,
}

/// A wake hint from the WebSocket (5): it says only that something changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wake {
    /// `E2EE_GROUP_EVENT` or `E2EE_ROSTER_CHANGED`.
    Group(String),
    /// `E2EE_WELCOME`.
    Welcome,
    /// `E2EE_DEVICE_ADDED` or `E2EE_DEVICE_REVOKED`.
    Device {
        revoked: bool,
        profile_id: String,
        device_key: String,
    },
    /// Not a hint: the socket reconnected or the server dropped frames, so
    /// hints may be missing. Everything syncs.
    Resync,
}

impl Wake {
    /// Reads a WebSocket frame's type and data; `None` for anything else.
    pub fn from_frame(kind: &str, data: &serde_json::Value) -> Option<Wake> {
        client_core::transport::E2eeHint::from_frame(kind, data).map(|h| Wake::from_hint(&h))
    }
}

impl Engine {
    fn is_ready(&self) -> bool {
        !self.disposed && self.status == EngineStatus::Ready && self.mls.is_some()
    }

    /// Records a failure of one group's pass without stopping the others.
    pub(crate) fn guard(&mut self, r: Result<()>) -> Result<()> {
        match r {
            Ok(()) => Ok(()),
            Err(e @ E2eeError::Store(crate::store::StoreError::Conflict)) => Err(e),
            Err(e) => {
                self.error = Some(e.message());
                Ok(())
            }
        }
    }

    /// Pulls the Welcome inbox, then catches up every active group that the
    /// server says moved, runs due maintenance and flushes outboxes (the
    /// web's `syncAll`). Due timers run too.
    pub fn sync(&mut self) -> Result<()> {
        if !self.is_ready() {
            return Ok(());
        }
        self.last_full_sync_at = self.now();
        match self.process_inbox() {
            Ok(_) => {}
            Err(e) if e.api_code() == Some("E2EE_NOT_YOUR_DEVICE") => {
                return self.on_own_rejected();
            }
            Err(e) if e.is_networkish() => {}
            Err(e) => return Err(e),
        }
        if !self.is_ready() {
            return Ok(());
        }
        let own = self.own_key()?;
        let server = match self.api.get_device_groups(&own) {
            Ok(groups) => Some(groups),
            Err(e) if e.code_is("E2EE_NOT_YOUR_DEVICE") => return self.on_own_rejected(),
            Err(e) if e.is_networkish() => None,
            Err(e) => return Err(e.into()),
        };
        let last_seq: BTreeMap<String, u64> = server
            .iter()
            .flatten()
            .map(|d| (d.group.to_ascii_lowercase(), d.last_seq))
            .collect();
        let groups: Vec<(String, u64)> = self
            .groups
            .iter()
            .filter(|(_, rt)| is_active(rt))
            .map(|(g, rt)| (g.clone(), rt.record.cursor))
            .collect();
        for (g, cursor) in groups {
            let behind = last_seq.get(&g).is_none_or(|s| *s > cursor);
            let r = self.sync_group_with(&g, behind || server.is_none());
            self.guard(r)?;
            if !self.is_ready() {
                return Ok(());
            }
        }
        if self.now() - self.last_me_at >= MAINTAIN_EVERY_MS {
            let r = self.refresh_me();
            self.guard(r)?;
        }
        self.run_due()
    }

    /// Catches one group up, runs due maintenance and flushes its outbox.
    pub fn sync_group(&mut self, g: &str) -> Result<()> {
        self.sync_group_with(&g.to_ascii_lowercase(), true)
    }

    fn sync_group_with(&mut self, g: &str, fetch: bool) -> Result<()> {
        if !self.is_ready() || !self.groups.get(g).is_some_and(is_active) {
            return Ok(());
        }
        let changed = if fetch {
            self.with_group(g, |e, rt| e.try_catch_up(rt))?
        } else {
            false
        };
        let Some(rt) = self.groups.get(g) else {
            return Ok(());
        };
        let due = changed
            || rt.record.self_update_requested
            || rt.record.roster_check_needed
            || self.now() - self.maintained_at.get(g).copied().unwrap_or(0) >= MAINTAIN_EVERY_MS;
        if due && is_active(rt) {
            self.maintain(g)?;
        }
        if self
            .groups
            .get(g)
            .is_some_and(|rt| is_active(rt) && !rt.outbox.is_empty())
        {
            self.flush(g)?;
        }
        Ok(())
    }

    /// 8.2 maintenance of one group: required removals, own device adds and
    /// a due self-update; then other members' new devices after the 8.4
    /// random delay, and a roster check after the 8.5 one.
    pub fn maintain(&mut self, g: &str) -> Result<()> {
        let g = g.to_ascii_lowercase();
        if !self.is_ready() || !self.groups.get(&g).is_some_and(is_active) {
            return Ok(());
        }
        let now = self.now();
        self.maintained_at.insert(g.clone(), now);
        self.run_group_commit(
            &g,
            &Planner::Required {
                include_other_adds: false,
                allow_self_update: true,
            },
        )?;
        self.schedule_own_add_retry(&g);
        self.schedule_follow_ups(&g)
    }

    /// An own device was due to be added but had no KeyPackage yet (it
    /// registers first and uploads them right after): try again shortly
    /// rather than leave it to the other members' 8.4 delay.
    fn schedule_own_add_retry(&mut self, g: &str) {
        let now = self.now();
        let Some(tries) = self.own_adds_waiting.get_mut(g) else {
            return;
        };
        if *tries >= OWN_ADD_RETRIES {
            self.own_adds_waiting.remove(g);
            return;
        }
        let at = now + (OWN_ADD_RETRY_MS << *tries);
        *tries += 1;
        self.timers.entry(format!("ownadds:{g}")).or_insert(at);
    }

    fn schedule_follow_ups(&mut self, g: &str) -> Result<()> {
        if !self.is_ready() || !self.groups.get(g).is_some_and(is_active) {
            return Ok(());
        }
        let other_adds = match self.with_group(g, |e, rt| e.group_changes(rt, false)) {
            Ok(c) => c.other_adds.len(),
            Err(e) if e.is_networkish() => 0,
            Err(e) => return Err(e),
        };
        let now = self.now();
        if other_adds > 0 {
            let at = now + self.other_add_delay_ms();
            self.timers.entry(format!("adds:{g}")).or_insert(at);
        }
        if self
            .groups
            .get(g)
            .is_some_and(|rt| rt.record.roster_check_needed)
        {
            let at = now + self.roster_delay_ms();
            self.timers.entry(format!("roster:{g}")).or_insert(at);
        }
        Ok(())
    }

    /// 8.4: other members' devices, after the random delay, checked again.
    pub fn add_other_devices(&mut self, g: &str) -> Result<()> {
        let g = g.to_ascii_lowercase();
        if !self.is_ready() {
            return Ok(());
        }
        self.run_group_commit(
            &g,
            &Planner::Required {
                include_other_adds: true,
                allow_self_update: false,
            },
        )?;
        if self
            .groups
            .get(&g)
            .is_some_and(|rt| rt.record.roster_check_needed)
        {
            let at = self.now() + self.roster_delay_ms();
            self.timers.entry(format!("roster:{g}")).or_insert(at);
        }
        Ok(())
    }

    /// 8.5: catch up, then repair the server's roster if it differs.
    pub fn roster_check(&mut self, g: &str) -> Result<()> {
        let g = g.to_ascii_lowercase();
        if !self.is_ready() || !self.groups.get(&g).is_some_and(is_active) {
            return Ok(());
        }
        let r = self.with_group(&g, |e, rt| {
            e.try_catch_up(rt)?;
            if is_active(rt) {
                e.repair_roster(rt)?;
            }
            Ok(())
        });
        match r {
            Err(e) if e.is_networkish() => Ok(()),
            other => other,
        }
    }

    /// Rotates this device's keys in `g` now: a self-update commit (8.2).
    pub fn rotate_keys(&mut self, g: &str) -> Result<()> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        if let Some(rt) = self.groups.get_mut(&g) {
            rt.record.self_update_requested = true;
        }
        self.maintain(&g)
    }

    /// The due time of the next scheduled task, if any.
    pub fn next_due(&self) -> Option<i64> {
        self.timers.values().min().copied()
    }

    /// How long until the next scheduled task (zero when one is overdue).
    pub fn until_due(&self) -> Option<std::time::Duration> {
        self.next_due()
            .map(|at| std::time::Duration::from_millis(u64::try_from(at - self.now()).unwrap_or(0)))
    }

    /// Runs every scheduled task whose time has come (8.4 adds, 8.5 roster
    /// checks, stall retries, and for live hosts coalesced hints and the
    /// poll).
    pub fn run_due(&mut self) -> Result<()> {
        let now = self.now();
        let due: Vec<String> = self
            .timers
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in due {
            // A task can run or re-arm another (a sync runs due tasks too):
            // run each only if it is still due.
            if self.timers.get(&key).is_none_or(|at| *at > now) {
                continue;
            }
            self.timers.remove(&key);
            let (kind, g) = key.split_once(':').unwrap_or((&key, ""));
            let g = g.to_string();
            let r = match kind {
                "adds" => self.add_other_devices(&g),
                "roster" => self.roster_check(&g),
                "retry" => self.maintain(&g).and_then(|_| self.flush(&g)),
                "ownadds" => self.maintain(&g),
                // Live hosts (`live`): coalesced hints and the poll.
                "sync" => self.sync_group(&g),
                "maintain" => self.maintain(&g),
                "inbox" => self.sync(),
                "poll" => self.poll_once(),
                _ => Ok(()),
            };
            self.guard(r)?;
        }
        Ok(())
    }

    /// Acts on a wake hint (5) at once.
    pub fn on_wake(&mut self, wake: Wake) -> Result<()> {
        if !self.is_ready() {
            return Ok(());
        }
        match wake {
            Wake::Group(g) => self.sync_group(&g),
            Wake::Welcome | Wake::Resync => self.sync(),
            Wake::Device {
                revoked,
                profile_id,
                device_key,
            } => {
                for g in self.on_device_event(revoked, &profile_id, &device_key)? {
                    self.maintain(&g)?;
                }
                Ok(())
            }
        }
    }

    /// A device was added or revoked (5): caches go, and the groups it
    /// touches are returned for maintenance.
    pub(crate) fn on_device_event(
        &mut self,
        revoked: bool,
        profile_id: &str,
        device_key: &str,
    ) -> Result<Vec<String>> {
        self.directory.invalidate_profile(profile_id);
        self.directory.invalidate_device(device_key);
        if revoked
            && self
                .device
                .as_ref()
                .is_some_and(|d| d.device_key == device_key)
        {
            self.on_own_rejected()?;
            return Ok(vec![]);
        }
        if profile_id == self.opts.profile_id {
            self.refresh_me()?;
        }
        let own_profile = profile_id == self.opts.profile_id;
        let mut affected = Vec::new();
        for (g, rt) in self.groups.iter_mut() {
            let member = rt
                .record
                .members
                .iter()
                .any(|m| m.profile_id.as_deref() == Some(profile_id));
            if !is_active(rt) || !member {
                continue;
            }
            if revoked && own_profile {
                rt.record.self_update_requested = true;
            }
            affected.push(g.clone());
        }
        Ok(affected)
    }

    /// After a renewal (8.8): every active group self-updates to carry the
    /// new credential.
    pub(crate) fn after_renewal(&mut self) -> Result<()> {
        let groups: Vec<String> = self
            .groups
            .iter()
            .filter(|(_, rt)| is_active(rt))
            .map(|(g, _)| g.clone())
            .collect();
        for g in groups {
            self.maintain(&g)?;
        }
        Ok(())
    }

    /// One of this profile's devices was revoked from here.
    pub(crate) fn after_device_revoked(
        &mut self,
        profile_id: &str,
        device_key: &str,
    ) -> Result<()> {
        for g in self.on_device_event(true, profile_id, device_key)? {
            self.maintain(&g)?;
        }
        Ok(())
    }

    // -- snapshots -------------------------------------------------------------

    fn conversation_of(&self, g: &str) -> Option<Conversation> {
        let rt = self.groups.get(g)?;
        let r = &rt.record;
        let mut members: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for m in &r.members {
            if let Some(p) = &m.profile_id {
                members
                    .entry(p.clone())
                    .or_default()
                    .push(m.device_key.clone());
            }
        }
        let unread = self
            .messages(g)
            .iter()
            .filter(|m| {
                m.kind == MessageKind::Message
                    && !m.pending
                    && !m.deleted
                    && m.sender_profile_id.as_deref() != Some(self.opts.profile_id.as_str())
                    && m.seq > r.read_seq
            })
            .count();
        Some(Conversation {
            g: r.g.clone(),
            kind: r.metadata.kind,
            dm_peer: self.dm_peer(g),
            ciphersuite: r.ciphersuite,
            successor: r.successor.clone(),
            predecessor: r.predecessor.clone(),
            name: r.metadata.name.clone(),
            members,
            admins: r.metadata.admins.clone(),
            created_by: r.metadata.created_by.clone(),
            epoch: r.epoch,
            safety_code: safety_code(&r.epoch_fp),
            status: r.status,
            invalid_reason: r.invalid_reason.clone(),
            delayed: r.delayed,
            split_view: r.split_view,
            unread,
            updated_at: r.updated_at,
        })
    }

    /// Conversations, most recently updated first.
    pub fn conversations(&self) -> Vec<Conversation> {
        let mut out: Vec<Conversation> = self
            .groups
            .keys()
            .filter_map(|g| self.conversation_of(g))
            .collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.updated_at));
        out
    }

    pub fn conversation(&self, g: &str) -> Option<Conversation> {
        self.conversation_of(&g.to_ascii_lowercase())
    }

    /// The timeline in history order, notices interleaved: what is stored,
    /// with this session's unsaved changes on top.
    pub fn messages(&self, g: &str) -> Vec<StoredMessage> {
        let g = g.to_ascii_lowercase();
        let mut by_id: BTreeMap<String, StoredMessage> = self
            .store
            .messages(&g)
            .unwrap_or_default()
            .into_iter()
            .map(|m| (m.id.clone(), m))
            .collect();
        if let Some(rt) = self.groups.get(&g) {
            for id in &rt.deleted {
                by_id.remove(id);
            }
            for (id, m) in &rt.messages {
                by_id.insert(id.clone(), m.clone());
            }
        }
        let mut out: Vec<StoredMessage> = by_id.into_values().collect();
        out.sort_by_key(history_key);
        out
    }

    /// Marks everything up to the latest sequenced message as read. The
    /// conversation counts as open for a minute after.
    pub fn mark_read(&mut self, g: &str) -> Result<()> {
        let g = g.to_ascii_lowercase();
        if self.groups.contains_key(&g) {
            self.touch_open(&g);
        }
        let latest = self
            .messages(&g)
            .iter()
            .filter(|m| !m.pending)
            .map(|m| m.seq)
            .max()
            .unwrap_or(0);
        self.with_group(&g, |e, rt| {
            if latest <= rt.record.read_seq {
                return Ok(());
            }
            rt.record.read_seq = latest;
            e.checkpoint(&mut [&mut *rt], crate::engine::Extra::skip_wasm())
        })
    }
}
