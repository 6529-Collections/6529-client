//! Two [`EventSink`]s: the core's SQLite store (legacy drops today; events
//! once the core lane's store has an event table), and an in-memory sink
//! for tests and the conformance suite.

use crate::model::*;
use crate::ports::{EventSink, SyncIndex};
use client_core::api::DropRecord;
use client_core::store::{Store, StoreError};
use client_events::EventId;
use client_events::verify::SignedEvent;
use std::collections::{BTreeMap, BTreeSet};

/// Everything in memory.
#[derive(Debug, Default)]
pub struct MemorySink {
    /// Legacy drops by lowercase wave, then serial.
    pub legacy: BTreeMap<String, BTreeMap<i64, DropRecord>>,
    /// Events by lowercase wave, in `(t, eventId)` order.
    pub events: BTreeMap<String, BTreeMap<(u64, EventId), SignedEvent>>,
    pub removed: BTreeSet<ItemRef>,
}

impl MemorySink {
    pub fn legacy_count(&self, wave: &str) -> usize {
        self.legacy
            .get(&wave.to_ascii_lowercase())
            .map_or(0, BTreeMap::len)
    }

    pub fn event_count(&self, wave: &str) -> usize {
        self.events
            .get(&wave.to_ascii_lowercase())
            .map_or(0, BTreeMap::len)
    }
}

impl SyncIndex for MemorySink {
    fn events_in(&self, wave: &WaveRef, w: TimeWindow) -> Vec<(u64, EventId)> {
        self.events
            .get(&wave.to_ascii_lowercase())
            .map(|m| {
                m.keys()
                    .filter(|(t, _)| *t >= w.from_ms && *t <= w.to_ms)
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn legacy_top(&self, wave: &WaveRef) -> Option<i64> {
        self.legacy
            .get(&wave.to_ascii_lowercase())
            .and_then(|m| m.keys().next_back().copied())
    }
}

impl EventSink for MemorySink {
    fn put(&mut self, item: &Envelope) -> Result<bool, StoreError> {
        Ok(match item {
            Envelope::Legacy(d) => self
                .legacy
                .entry(d.wave_id.to_ascii_lowercase())
                .or_default()
                .insert(d.serial_no, (**d).clone())
                .is_none(),
            Envelope::Event { event, .. } => {
                let Some(id) = client_codec::hex::decode_fixed::<32>(&event.id) else {
                    return Ok(false);
                };
                self.events
                    .entry(event.wave.to_ascii_lowercase())
                    .or_default()
                    .insert((event.claimed_time, id), (**event).clone())
                    .is_none()
            }
        })
    }

    fn remove(&mut self, wave: &WaveRef, target: &ItemRef) -> Result<(), StoreError> {
        if let (ItemRef::LegacyDrop(id), Some(m)) =
            (target, self.legacy.get_mut(&wave.to_ascii_lowercase()))
        {
            m.retain(|_, d| !d.id.eq_ignore_ascii_case(id));
        }
        self.removed.insert(target.clone());
        Ok(())
    }

    fn holds_legacy_serial(&self, wave: &WaveRef, serial: i64) -> bool {
        self.legacy
            .get(&wave.to_ascii_lowercase())
            .is_some_and(|m| m.contains_key(&serial))
    }
}

/// The core's SQLite store as a sink, with its merge rules (a serial
/// belongs to one record, stale revisions are rejected, deletions are
/// tombstoned). The store has no event table yet (schema version 1), so
/// events are not kept here until the core lane adds one.
#[derive(Debug)]
pub struct StoreSink<'a> {
    pub store: &'a mut Store,
}

impl SyncIndex for StoreSink<'_> {
    fn events_in(&self, _: &WaveRef, _: TimeWindow) -> Vec<(u64, EventId)> {
        Vec::new()
    }

    fn legacy_top(&self, wave: &WaveRef) -> Option<i64> {
        self.store
            .page(wave, None, 1)
            .ok()
            .and_then(|p| p.first().map(|d| d.serial_no))
    }
}

impl EventSink for StoreSink<'_> {
    fn put(&mut self, item: &Envelope) -> Result<bool, StoreError> {
        match item {
            Envelope::Legacy(d) => self
                .store
                .merge(&d.wave_id, std::slice::from_ref(d))
                .map(|s| s.inserted > 0),
            Envelope::Event { .. } => Ok(false),
        }
    }

    fn remove(&mut self, wave: &WaveRef, target: &ItemRef) -> Result<(), StoreError> {
        if let ItemRef::LegacyDrop(id) = target {
            self.store.remove(wave, std::slice::from_ref(id))?;
        }
        Ok(())
    }

    fn holds_legacy_serial(&self, wave: &WaveRef, serial: i64) -> bool {
        self.store.holds_serial(wave, serial).unwrap_or(false)
    }
}
