//! The conformance suite (R16 section 12): one set of cases every adapter
//! must pass through the [`DeliveryManager`], run on the mock relay in
//! tests and on staging by `c6529 transport-conformance`.
//!
//! | Case | What it proves |
//! | --- | --- |
//! | `order` | Every write arrives once, in write order, with no loss |
//! | `dedupe` | With two sources, each item is stored once and covered 2 of 2 |
//! | `gap` | Pushes lost on every source are noticed (`prev_serial_no` or `rseq`) and repaired |
//! | `resume` | Writes made while a wave was closed arrive on reopening, from the cursor |
//! | `resync` | Writes made while every link was down arrive after they come back |
//! | `outbox` | A publish that fails twice is retried, accepted once, and arrives once |
//! | `stale` | A v1 event older than 10 minutes is handed back for re-signing |
//!
//! The v1 event vectors and the C10 merge vectors run in `client-events`.

use crate::manager::{Delivery, DeliveryManager, OutboxState};
use crate::model::*;
use crate::ports::{EventSink, RightsSource, Transport};
use client_events::verify::SignedEvent;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What a case needs from the environment it runs in.
pub trait Harness {
    /// The transports under test, in preference order (one or two).
    fn sources(&self) -> Vec<Arc<dyn Transport>>;
    fn rights(&self) -> Option<Arc<dyn RightsSource>>;
    fn wave(&self) -> WaveRef;
    /// Writes `n` new items to the wave by another path (another client),
    /// one after another; returns each item's key and when its write began.
    fn write(&mut self, n: usize) -> Result<Vec<(DedupeKey, Instant)>, String>;
    /// Makes source `i` silently lose its next `n` pushes; `false` if it cannot.
    fn lose_next(&mut self, i: usize, n: usize) -> bool;
    /// Drops source `i`'s link; `false` if it cannot.
    fn break_link(&mut self, i: usize) -> bool;
    /// Makes source `i` fail its next `n` publishes; `false` if it cannot.
    fn fail_publishes(&mut self, i: usize, n: usize) -> bool;
    /// A fresh signed event for the wave, and the key it is stored under
    /// once delivered; `None` when this harness cannot sign.
    fn signed_event(&mut self) -> Option<(SignedEvent, Option<DedupeKey>)>;
    /// How long to wait for deliveries.
    fn patience(&self) -> Duration;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(String),
    Skipped(&'static str),
}

/// One case's result. `latency_ms` holds write-start to receipt for live
/// deliveries, measured on one clock.
#[derive(Clone, Debug)]
pub struct CaseResult {
    pub name: &'static str,
    pub outcome: Outcome,
    pub detail: String,
    pub latency_ms: Vec<f64>,
}

impl CaseResult {
    fn new(name: &'static str) -> CaseResult {
        CaseResult {
            name,
            outcome: Outcome::Pass,
            detail: String::new(),
            latency_ms: Vec::new(),
        }
    }

    fn fail(&mut self, why: String) {
        self.outcome = Outcome::Fail(why);
    }
}

/// What the manager did with the items of one case.
#[derive(Default)]
struct Seen {
    /// Key -> (first delivery kind, count of first-copy deliveries).
    first: BTreeMap<DedupeKey, (&'static str, usize)>,
    /// Order of first copies.
    order: Vec<DedupeKey>,
    received: BTreeMap<DedupeKey, Instant>,
    duplicates: BTreeMap<DedupeKey, usize>,
}

impl Seen {
    fn take(&mut self, ds: Vec<Delivery>) {
        for d in ds {
            let (key, kind, received) = match d {
                Delivery::New { key, received, .. } => (key, "live", Some(received)),
                Delivery::Repaired { key, .. } => (key, "repaired", None),
                Delivery::Duplicate { key, .. } => {
                    *self.duplicates.entry(key).or_default() += 1;
                    continue;
                }
                _ => continue,
            };
            let e = self.first.entry(key.clone()).or_insert((kind, 0));
            e.1 += 1;
            if e.1 == 1 {
                self.order.push(key.clone());
                if let Some(r) = received {
                    self.received.insert(key, r);
                }
            }
        }
    }

    fn has_all(&self, keys: &[DedupeKey]) -> bool {
        keys.iter().all(|k| self.first.contains_key(k))
    }
}

fn wait_for<S: EventSink>(
    m: &mut DeliveryManager<S>,
    seen: &mut Seen,
    keys: &[DedupeKey],
    patience: Duration,
) {
    let deadline = Instant::now() + patience;
    while !seen.has_all(keys) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        seen.take(m.poll(left.min(Duration::from_millis(200))));
    }
}

/// Settles stragglers (late duplicates) for a short while.
fn settle<S: EventSink>(m: &mut DeliveryManager<S>, seen: &mut Seen, d: Duration) {
    let deadline = Instant::now() + d;
    while Instant::now() < deadline {
        seen.take(m.poll(Duration::from_millis(100)));
    }
}

fn missing(seen: &Seen, keys: &[DedupeKey]) -> usize {
    keys.iter().filter(|k| !seen.first.contains_key(k)).count()
}

/// Waits, at most `patience`, until every source's link is open, so a case
/// does not start on a link still reconnecting from the case before. A
/// link that stays down is the case's failure to report, not hidden.
fn wait_open(sources: &[Arc<dyn Transport>], patience: Duration) {
    let deadline = Instant::now() + patience;
    while Instant::now() < deadline && !sources.iter().all(|s| s.status() == LinkStatus::Open) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Runs every case; `n` is the number of writes per live case.
pub fn run<S: EventSink>(h: &mut dyn Harness, sink: S, n: usize) -> (Vec<CaseResult>, S) {
    let sources = h.sources();
    let wave = h.wave();
    let mut m = DeliveryManager::new(sources.clone(), h.rights(), sink);
    let mut out = Vec::new();
    if let Err(e) = m.follow(&wave) {
        let mut f = CaseResult::new("follow");
        f.fail(e.to_string());
        out.push(f);
        return (out, m.sink);
    }
    // Let the subscription settle before writing.
    settle(&mut m, &mut Seen::default(), Duration::from_millis(500));

    // order (and dedupe, with two sources)
    let mut seen = Seen::default();
    let mut r = CaseResult::new("order");
    wait_open(&sources, h.patience());
    match h.write(n) {
        Err(e) => {
            r.fail(format!("write: {e}"));
            out.push(r);
        }
        Ok(written) => {
            let keys: Vec<DedupeKey> = written.iter().map(|(k, _)| k.clone()).collect();
            wait_for(&mut m, &mut seen, &keys, h.patience());
            // Second copies (other sources) may trail the first: wait for
            // them up to the harness's patience, then a little longer for
            // stragglers that would be stored twice.
            let deadline = Instant::now() + h.patience();
            while Instant::now() < deadline
                && sources.len() > 1
                && !keys.iter().all(|k| m.coverage(k).0 >= sources.len().min(2))
            {
                seen.take(m.poll(Duration::from_millis(100)));
            }
            settle(&mut m, &mut seen, Duration::from_millis(1_000));
            let lost = missing(&seen, &keys);
            let twice = keys
                .iter()
                .filter(|k| seen.first.get(*k).is_some_and(|x| x.1 > 1))
                .count();
            let order: Vec<&DedupeKey> = seen.order.iter().filter(|k| keys.contains(k)).collect();
            let in_order = order.iter().zip(keys.iter()).all(|(a, b)| *a == b);
            r.latency_ms = written
                .iter()
                .filter_map(|(k, at)| {
                    seen.received
                        .get(k)
                        .map(|r| r.duration_since(*at).as_secs_f64() * 1000.0)
                })
                .collect();
            r.detail = format!(
                "{} written, {} delivered live, {} repaired, {lost} lost, {twice} stored twice",
                keys.len(),
                keys.iter()
                    .filter(|k| seen.first.get(*k).is_some_and(|x| x.0 == "live"))
                    .count(),
                keys.iter()
                    .filter(|k| seen.first.get(*k).is_some_and(|x| x.0 == "repaired"))
                    .count(),
            );
            if lost > 0 || twice > 0 || !in_order {
                r.fail(format!(
                    "lost {lost}, stored twice {twice}, in order {in_order}"
                ));
            }
            out.push(r);

            let mut d = CaseResult::new("dedupe");
            if sources.len() < 2 {
                d.outcome = Outcome::Skipped("needs two sources");
            } else {
                let covered = keys.iter().filter(|k| m.coverage(k) == (2, 2)).count();
                let dups: usize = keys
                    .iter()
                    .map(|k| seen.duplicates.get(k).copied().unwrap_or(0))
                    .sum();
                d.detail = format!(
                    "{covered} of {} covered 2 of 2; {dups} second copies dropped",
                    keys.len()
                );
                if covered != keys.len() {
                    d.fail(format!(
                        "only {covered} of {} items came from both sources",
                        keys.len()
                    ));
                }
            }
            out.push(d);
        }
    }

    // gap
    let mut g = CaseResult::new("gap");
    wait_open(&sources, h.patience());
    // Every source loses the same pushes, so only repair can recover them.
    if !(0..sources.len()).all(|i| h.lose_next(i, 3)) {
        g.outcome = Outcome::Skipped("cannot lose pushes");
    } else {
        let gaps_before = m.stats.gaps;
        let mut seen = Seen::default();
        match h.write(6) {
            Err(e) => g.fail(format!("write: {e}")),
            Ok(w) => {
                let keys: Vec<DedupeKey> = w.into_iter().map(|(k, _)| k).collect();
                wait_for(&mut m, &mut seen, &keys, h.patience());
                settle(&mut m, &mut seen, Duration::from_millis(500));
                let lost = missing(&seen, &keys);
                let repaired = keys
                    .iter()
                    .filter(|k| seen.first.get(*k).is_some_and(|x| x.0 == "repaired"))
                    .count();
                g.detail = format!(
                    "3 of 6 pushes lost on every source; {} gap signals, {repaired} repaired, {lost} still missing",
                    m.stats.gaps - gaps_before
                );
                if lost > 0 || m.stats.gaps == gaps_before || repaired < 3 {
                    g.fail(g.detail.clone());
                }
            }
        }
    }
    out.push(g);

    // resume
    let mut c = CaseResult::new("resume");
    wait_open(&sources, h.patience());
    m.unfollow(&wave);
    match h.write(5) {
        Err(e) => c.fail(format!("write: {e}")),
        Ok(w) => {
            let keys: Vec<DedupeKey> = w.into_iter().map(|(k, _)| k).collect();
            let mut seen = Seen::default();
            match m.follow(&wave) {
                Err(e) => c.fail(format!("follow: {e}")),
                Ok(ds) => {
                    seen.take(ds);
                    wait_for(&mut m, &mut seen, &keys, h.patience());
                    let lost = missing(&seen, &keys);
                    c.detail = format!("5 written while closed; {} arrived on reopening", 5 - lost);
                    if lost > 0 {
                        c.fail(c.detail.clone());
                    }
                }
            }
        }
    }
    out.push(c);

    // resync (writes while every link is down: wait before breaking them)
    let mut s = CaseResult::new("resync");
    wait_open(&sources, h.patience());
    if !(0..sources.len()).all(|i| h.break_link(i)) {
        s.outcome = Outcome::Skipped("cannot break the link");
    } else {
        let before = m.stats.resyncs;
        match h.write(4) {
            Err(e) => s.fail(format!("write: {e}")),
            Ok(w) => {
                let keys: Vec<DedupeKey> = w.into_iter().map(|(k, _)| k).collect();
                let mut seen = Seen::default();
                wait_for(&mut m, &mut seen, &keys, h.patience() * 3);
                let lost = missing(&seen, &keys);
                s.detail = format!(
                    "every link dropped, 4 written; {} resync signals; {lost} missing",
                    m.stats.resyncs - before
                );
                if lost > 0 || m.stats.resyncs == before {
                    s.fail(s.detail.clone());
                }
            }
        }
    }
    out.push(s);

    // outbox
    let mut o = CaseResult::new("outbox");
    wait_open(&sources, h.patience());
    match h.signed_event() {
        None => o.outcome = Outcome::Skipped("this harness cannot sign"),
        Some((ev, key)) => {
            // Every home fails twice, so the third round is the first that can succeed.
            if !(0..sources.len()).all(|i| h.fail_publishes(i, 2)) {
                o.outcome = Outcome::Skipped("cannot fail publishes");
            } else {
                let t0 = now_ms();
                let idx = m.publish(ev, t0);
                let mut attempts = 0;
                let mut t = t0;
                while matches!(m.outbox_state(idx), Some(OutboxState::Pending { .. }))
                    && attempts < 10
                {
                    m.pump_outbox(t);
                    attempts += 1;
                    if let Some(OutboxState::Pending { next_at_ms, .. }) = m.outbox_state(idx) {
                        t = *next_at_ms;
                    }
                }
                let state = m.outbox_state(idx).cloned();
                // The item to expect: the harness's key, or the legacy drop
                // the source said the event became.
                let bridged = match &state {
                    Some(OutboxState::Sent { ack, .. }) => {
                        ack.receipts.iter().find_map(|r| match r {
                            Receipt::BridgeAccept {
                                legacy_drop_id,
                                serial_no,
                                ..
                            } => Some((legacy_drop_id.to_ascii_lowercase(), *serial_no)),
                            _ => None,
                        })
                    }
                    _ => None,
                };
                let is_it = |k: &DedupeKey| match (&key, &bridged, k) {
                    (Some(want), _, k) => k == want,
                    (
                        None,
                        Some((id, serial)),
                        DedupeKey::Legacy {
                            drop_id, serial: s, ..
                        },
                    ) => drop_id == id && s == serial,
                    _ => false,
                };
                let mut seen = Seen::default();
                let deadline = Instant::now() + h.patience();
                while Instant::now() < deadline && !seen.first.keys().any(&is_it) {
                    seen.take(m.poll(Duration::from_millis(200)));
                }
                settle(&mut m, &mut seen, Duration::from_millis(500));
                let arrived: usize = seen
                    .first
                    .iter()
                    .filter(|(k, _)| is_it(k))
                    .map(|(_, x)| x.1)
                    .sum();
                o.detail = format!(
                    "2 injected failures; {attempts} attempts; sent: {}; arrived {arrived} time(s)",
                    matches!(state, Some(OutboxState::Sent { .. }))
                );
                let sent = matches!(state, Some(OutboxState::Sent { .. }));
                if !sent || attempts != 3 || arrived != 1 {
                    o.fail(format!("{} (final state {state:?})", o.detail));
                }
            }
        }
    }
    out.push(o);

    // stale
    let mut st = CaseResult::new("stale");
    match h.signed_event() {
        None => st.outcome = Outcome::Skipped("this harness cannot sign"),
        Some((mut ev, _)) => {
            let now = now_ms();
            ev.claimed_time = now - 11 * 60 * 1000;
            let idx = m.publish(ev, now);
            m.pump_outbox(now);
            st.detail = format!("{:?}", m.outbox_state(idx));
            if m.outbox_state(idx) != Some(&OutboxState::NeedsResign) {
                st.fail(st.detail.clone());
            }
        }
    }
    out.push(st);
    (out, m.sink)
}

/// p50 and p95 of a sample, in milliseconds.
pub fn percentiles(v: &[f64]) -> Option<(f64, f64)> {
    if v.is_empty() {
        return None;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let p = |q: f64| s[((s.len() - 1) as f64 * q).round() as usize];
    Some((p(0.5), p(0.95)))
}
