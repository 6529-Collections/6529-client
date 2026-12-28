//! Live sync: applies pushed events from any [`crate::transport::Transport`]
//! to the store, and falls back to the REST sync engine whenever the push
//! path may have missed something.
//!
//! - A drop that says which serial preceded it (`prev_serial_no`) extends a
//!   known range or reveals a gap, which is repaired at once.
//! - A drop without that field (today's servers) is taken as contiguous
//!   while the socket has stayed up since the last catch-up: the transport
//!   reports every loss as [`Inbound::Reconnected`], and the server reports
//!   dropped frames as [`Inbound::ResyncRequired`]; both trigger a catch-up
//!   and gap repair.
//! - A `DROP_UPDATE_REF` is resolved by fetching the drop.

use crate::api::{Api, DropRecord};
use crate::outbox;
use crate::store::Store;
use crate::sync::{Live, SyncError, Syncer};
use crate::transport::Inbound;

/// What one event did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// A drop of the open wave was stored (`new`: first time seen).
    Stored {
        drop_id: String,
        serial_no: i64,
        new: bool,
    },
    /// A catch-up and gap repair ran; this many drops were new.
    Resynced {
        inserted: usize,
    },
    Removed {
        drop_id: String,
    },
    /// Read state, typing, activity elsewhere, or anything else.
    Other,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiveStats {
    pub drops: u64,
    pub new_drops: u64,
    pub gaps_repaired: u64,
    pub resyncs: u64,
    pub refs_fetched: u64,
}

/// Live sync for one open wave.
pub struct LiveSync<'a> {
    api: &'a dyn Api,
    syncer: Syncer<'a>,
    pub wave: String,
    pub stats: LiveStats,
}

impl std::fmt::Debug for LiveSync<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveSync")
            .field("wave", &self.wave)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<'a> LiveSync<'a> {
    pub fn new(api: &'a dyn Api, wave: &str) -> LiveSync<'a> {
        LiveSync {
            api,
            syncer: Syncer::new(api),
            wave: wave.into(),
            stats: LiveStats::default(),
        }
    }

    /// Catches up and repairs every gap.
    pub fn resync(&mut self, store: &mut Store) -> Result<Effect, SyncError> {
        let mut r = self.syncer.catch_up(store, &self.wave)?;
        let g = self.syncer.repair_gaps(store, &self.wave)?;
        r.inserted += g.inserted;
        self.stats.resyncs += 1;
        Ok(Effect::Resynced {
            inserted: r.inserted,
        })
    }

    fn drop(
        &mut self,
        store: &mut Store,
        d: &DropRecord,
        prev: Option<Option<i64>>,
    ) -> Result<Effect, SyncError> {
        let new = store.get(&self.wave, &d.id)?.is_none();
        self.stats.drops += 1;
        if new {
            self.stats.new_drops += 1;
        }
        let stored = Effect::Stored {
            drop_id: d.id.clone(),
            serial_no: d.serial_no,
            new,
        };
        let ranges = store.coverage(&self.wave)?;
        let Some(&(_, top)) = ranges.last() else {
            // Nothing known yet: take the drop, then catch up around it.
            store.merge(&self.wave, std::slice::from_ref(d))?;
            self.resync(store)?;
            return Ok(stored);
        };
        let prev = match prev {
            Some(p) => p,
            // No prev_serial_no: contiguous while the socket stayed up.
            None if d.serial_no > top => Some(top),
            None => {
                // An update of a drop at or below the top: merge only.
                store.merge(&self.wave, std::slice::from_ref(d))?;
                outbox::reconcile(store, std::slice::from_ref(d))?;
                return Ok(stored);
            }
        };
        if let Live::Gap { .. } = self.syncer.apply_live(store, &self.wave, d, prev)? {
            self.syncer.repair_gaps(store, &self.wave)?;
            self.stats.gaps_repaired += 1;
        }
        Ok(stored)
    }

    /// Applies one pushed event.
    pub fn handle(&mut self, store: &mut Store, ev: &Inbound) -> Result<Effect, SyncError> {
        match ev {
            Inbound::Drop {
                wave_id,
                drop,
                prev_serial,
            } if *wave_id == self.wave => self.drop(store, drop, *prev_serial),
            Inbound::DropRef {
                wave_id, drop_id, ..
            } if *wave_id == self.wave => {
                let d = self.api.drop_by_id(drop_id)?;
                self.stats.refs_fetched += 1;
                self.drop(store, &d, None)
            }
            Inbound::Deleted { wave_id, drop_id } if *wave_id == self.wave => {
                store.remove(&self.wave, std::slice::from_ref(drop_id))?;
                Ok(Effect::Removed {
                    drop_id: drop_id.clone(),
                })
            }
            Inbound::Reconnected | Inbound::ResyncRequired => self.resync(store),
            _ => Ok(Effect::Other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::tests::FakeApi;

    fn frame(api: &FakeApi, wave: &str, serial: i64) -> Inbound {
        let d = api
            .drops
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.wave_id == wave && d.serial_no == serial)
            .cloned()
            .unwrap();
        Inbound::Drop {
            wave_id: wave.into(),
            drop: Box::new(d),
            prev_serial: None,
        }
    }

    #[test]
    fn contiguous_pushes_then_a_reconnect_repairs_what_was_missed() {
        let api = FakeApi::default();
        api.add("w", 30);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        // Pushed while connected: no REST call.
        let s = api.add("w", 3);
        let calls = *api.calls.lock().unwrap();
        for serial in &s {
            let e = live.handle(&mut store, &frame(&api, "w", *serial)).unwrap();
            assert!(matches!(e, Effect::Stored { new: true, .. }));
        }
        assert_eq!(
            *api.calls.lock().unwrap(),
            calls,
            "no fetch while contiguous"
        );
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        // The socket drops; 12 drops are posted; it reconnects.
        let missed = api.add("w", 12);
        let Effect::Resynced { inserted } = live.handle(&mut store, &Inbound::Reconnected).unwrap()
        else {
            panic!()
        };
        assert_eq!(inserted, 12);
        assert!(missed.iter().all(|m| store.holds_serial("w", *m).unwrap()));
        assert_eq!(store.count("w").unwrap(), 45);
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        // A late duplicate frame changes nothing.
        let dup = frame(&api, "w", s[0]);
        assert!(matches!(
            live.handle(&mut store, &dup).unwrap(),
            Effect::Stored { new: false, .. }
        ));
        assert_eq!(store.count("w").unwrap(), 45);
    }

    #[test]
    fn prev_serial_reveals_and_repairs_a_gap() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let missed = api.add("w", 4);
        let s = api.add("w", 1)[0];
        let Inbound::Drop { wave_id, drop, .. } = frame(&api, "w", s) else {
            panic!()
        };
        let ev = Inbound::Drop {
            wave_id,
            drop,
            prev_serial: Some(Some(*missed.last().unwrap())),
        };
        live.handle(&mut store, &ev).unwrap();
        assert_eq!(live.stats.gaps_repaired, 1);
        assert!(missed.iter().all(|m| store.holds_serial("w", *m).unwrap()));
        assert_eq!(store.coverage("w").unwrap().len(), 1);
    }
}
