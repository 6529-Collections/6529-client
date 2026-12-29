//! Log catch-up and the Welcome inbox (contract 8.1 order, 4.2 windows; the
//! web's `lib/e2ee/engine/sync.ts`).

use crate::api::{ApiWelcome, LogItem, LogPage};
use crate::engine::{Engine, Extra, GroupRuntime};
use crate::error::{E2eeError, Result};
use crate::groups::{is_active, new_group_record};
use crate::mls::WelcomeSummary;
use crate::records::{GroupStatus, LeafActivity, NoticeType, StoredNotice};
use crate::validate::is_valid_metadata;

const LOG_PAGE_LIMIT: u32 = 200;

impl Engine {
    fn fetch_page(&mut self, rt: &mut GroupRuntime) -> Result<Option<LogPage>> {
        let own = self.own_key()?;
        match self
            .api
            .get_log(&rt.record.g, &own, rt.record.cursor, LOG_PAGE_LIMIT)
        {
            Ok(p) => Ok(Some(p)),
            Err(e) if e.status == 404 && e.code_is("E2EE_NOT_MEMBER") => {
                self.mark_gone(rt, GroupStatus::Removed)?;
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Applies one page; checkpoints after every entry (8.7). A failure in
    /// the middle rolls back to the last checkpoint.
    fn process_page(&mut self, rt: &mut GroupRuntime, items: &[LogItem]) -> Result<bool> {
        let mut changed = false;
        for item in items {
            if item.seq <= rt.record.cursor {
                continue;
            }
            let step = self
                .apply_skipped(rt, item.seq)
                .and_then(|_| self.process_log_item(rt, item));
            if let Err(e) = step {
                self.rollback(Some(rt))?;
                return Err(e);
            }
            rt.record.cursor = item.seq;
            changed = true;
            let active = is_active(rt);
            if item.kind_of == crate::api::LogItemType::Entry || !active {
                self.checkpoint(&mut [&mut *rt], Extra::default())?;
            }
            if !active {
                break;
            }
        }
        Ok(changed)
    }

    /// Processes the group's log strictly in seq order until caught up.
    /// Returns whether anything was processed.
    pub(crate) fn catch_up_group(&mut self, rt: &mut GroupRuntime) -> Result<bool> {
        let mut changed = false;
        while is_active(rt) {
            let Some(page) = self.fetch_page(rt)? else {
                return Ok(true);
            };
            let mut page_changed = self.process_page(rt, &page.items)?;
            // A pruned tail has no next page and may never see another
            // message. Settle our own accepted changes through the reported
            // head, without advancing the cursor past unseen log entries.
            let through = page.next_after_seq.unwrap_or(page.group.last_seq);
            if through > rt.record.cursor && is_active(rt) {
                match self.apply_skipped(rt, through.saturating_add(1)) {
                    Ok(skipped) => page_changed |= skipped,
                    Err(e) => {
                        self.rollback(Some(rt))?;
                        return Err(e);
                    }
                }
                if page.next_after_seq.is_some() {
                    rt.record.cursor = through;
                }
            }
            changed |= page_changed;
            if page_changed {
                self.checkpoint(&mut [&mut *rt], Extra::default())?;
            }
            let caught_up = page.next_after_seq.is_none();
            if caught_up && is_active(rt) {
                // Our commit was never sequenced if the server is still at
                // its epoch.
                if rt
                    .record
                    .pending_commit
                    .as_ref()
                    .is_some_and(|p| p.epoch == page.group.epoch)
                {
                    self.discard_pending_commit(rt)?;
                }
                let own = self.own_key()?;
                if !page
                    .group
                    .roster
                    .iter()
                    .any(|r| r.device_key.eq_ignore_ascii_case(&own))
                {
                    self.mark_gone(rt, GroupStatus::Removed)?;
                }
            }
            if caught_up {
                break;
            }
        }
        Ok(changed)
    }

    /// Catch-up that turns network failures into "try later" (false).
    pub(crate) fn try_catch_up(&mut self, rt: &mut GroupRuntime) -> Result<bool> {
        match self.catch_up_group(rt) {
            Err(e) if e.is_networkish() => Ok(false),
            other => other,
        }
    }

    // -- Welcomes --------------------------------------------------------------

    fn ack(&mut self, welcome: &ApiWelcome) {
        if let Ok(own) = self.own_key() {
            // Retried with the next inbox pull.
            let _ = self.api.ack_welcome(&own, &welcome.id);
        }
    }

    fn inviter_blocked(&self, profile: Option<&str>) -> bool {
        match (profile, &self.is_blocked) {
            (Some(p), Some(check)) if p != self.opts.profile_id => check(p),
            _ => false,
        }
    }

    /// 2.2 / 2.3 checks of every member; bad leaves become STRICT removals.
    fn check_welcome_members(&mut self, s: &WelcomeSummary) -> Result<(bool, Vec<String>)> {
        let now = self.now();
        let own = self.own_key()?;
        let sender = s.sender.device_key.to_ascii_lowercase();
        let pinned = self.pinned_view();
        let mut sender_ok = false;
        let mut bad = Vec::new();
        for leaf in &s.members {
            let check = self
                .directory
                .check_leaf(&*self.api, leaf, now, now, &pinned)?;
            // A member's grant must admit the group's suite, as for an add.
            let ok = check.ok
                && check
                    .record
                    .as_ref()
                    .is_some_and(|r| crate::grant::grant_admits_suite(&r.grant, s.ciphersuite));
            let key = leaf.device_key.to_ascii_lowercase();
            if key == sender {
                sender_ok = ok;
            }
            if !ok && key != own {
                bad.push(key);
            }
        }
        Ok((sender_ok, bad))
    }

    /// The commit key the server holds for the joined epoch must be the
    /// Welcome's (a split view otherwise).
    fn commit_key_matches(&mut self, s: &WelcomeSummary) -> bool {
        let Ok(own) = self.own_key() else {
            return true;
        };
        match self.api.get_group(&s.g, &own) {
            Ok(group) => {
                group.epoch != s.epoch || group.commit_key.eq_ignore_ascii_case(&s.commit_key)
            }
            Err(_) => true,
        }
    }

    fn accept_join(
        &mut self,
        welcome: &ApiWelcome,
        staged: &WelcomeSummary,
        bad_grants: Vec<String>,
        split_view: bool,
        sender_profile: Option<String>,
    ) -> Result<()> {
        let g = welcome.group.to_ascii_lowercase();
        let summary = self.mls()?.accept_welcome(&g)?;
        let now = self.now();
        let existing = self.groups.remove(&g);
        let mut record = new_group_record(&summary, now, now, welcome.created_at);
        record.cursor = existing.as_ref().map_or(0, |e| e.record.cursor);
        record.read_seq = existing.as_ref().map_or(0, |e| e.record.read_seq);
        record.bad_grants = bad_grants;
        record.split_view = split_view;
        let mut rt = match existing {
            Some(mut e) => {
                e.record = record;
                e
            }
            None => GroupRuntime::new(record),
        };
        self.apply_summary(&mut rt, &summary);
        let keys: Vec<String> = rt
            .record
            .members
            .iter()
            .map(|m| m.device_key.clone())
            .collect();
        for k in keys {
            rt.record.activity.insert(
                k,
                LeafActivity {
                    at: now,
                    known: false,
                },
            );
        }
        rt.record.activity.insert(
            staged.sender.device_key.to_ascii_lowercase(),
            LeafActivity {
                at: welcome.created_at,
                known: true,
            },
        );
        let creation = welcome.epoch == 1
            && sender_profile.as_deref() == Some(summary.metadata.created_by.as_str());
        let notice = StoredNotice {
            kind: if creation {
                NoticeType::Created
            } else {
                NoticeType::Joined
            },
            actor_profile_id: sender_profile,
            target_profile_ids: vec![self.opts.profile_id.clone()],
            detail: None,
        };
        let seq = rt.record.cursor + 1;
        self.add_notices(&mut rt, vec![notice], seq, welcome.created_at);
        let result = self.checkpoint(&mut [&mut rt], Extra::default());
        self.groups.insert(g, rt);
        result
    }

    /// Validates and joins one Welcome; true when a group was joined.
    fn handle_welcome(&mut self, welcome: &ApiWelcome) -> Result<bool> {
        let g = welcome.group.to_ascii_lowercase();
        let has = self.mls()?.has_group(&g);
        if has
            && self
                .groups
                .get(&g)
                .is_some_and(|rt| rt.record.status == GroupStatus::Active)
        {
            self.ack(welcome);
            return Ok(false);
        }
        if self.inviter_blocked(Some(&welcome.added_by_profile_id)) {
            self.ack(welcome);
            return Ok(false);
        }
        let staged =
            match self
                .mls()?
                .join_welcome(&g, &welcome.data, welcome.ratchet_tree.as_deref())
            {
                Ok(s) => s,
                Err(_) => {
                    self.ack(welcome);
                    return Ok(false);
                }
            };
        let result = (|| -> Result<bool> {
            // A group on a suite this device's grant does not admit is
            // refused before the Welcome is accepted, so its one-time
            // KeyPackage is not spent.
            let suite_ok = self
                .device
                .as_ref()
                .is_some_and(|d| crate::grant::grant_admits_suite(&d.grant, staged.ciphersuite));
            if !suite_ok {
                self.mls()?.reject_welcome(&g)?;
                self.checkpoint(&mut [], Extra::default())?;
                self.ack(welcome);
                return Ok(false);
            }
            let metadata_ok =
                is_valid_metadata(&staged.metadata) && staged.metadata.g.eq_ignore_ascii_case(&g);
            let (sender_ok, bad) = self.check_welcome_members(&staged)?;
            let sender_profile = self.profile_of_leaf(&staged.sender.device_key);
            if !metadata_ok || !sender_ok || self.inviter_blocked(sender_profile.as_deref()) {
                self.mls()?.reject_welcome(&g)?;
                self.checkpoint(&mut [], Extra::default())?;
                self.ack(welcome);
                return Ok(false);
            }
            let split_view = !self.commit_key_matches(&staged);
            self.accept_join(welcome, &staged, bad, split_view, sender_profile)?;
            self.ack(welcome);
            Ok(true)
        })();
        if result.is_err() {
            self.rollback(None)?;
        }
        result
    }

    /// Pulls pending Welcomes (oldest first); returns the joined groups.
    pub(crate) fn process_inbox(&mut self) -> Result<Vec<String>> {
        let own = self.own_key()?;
        let welcomes = self.api.get_welcomes(&own).map_err(E2eeError::Api)?;
        let mut joined = Vec::new();
        for w in welcomes {
            if self.handle_welcome(&w)? {
                joined.push(w.group.to_ascii_lowercase());
            }
        }
        Ok(joined)
    }
}
