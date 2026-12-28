//! The native host installs one verified scene and the tap that belongs to it.
//! The host checks public route fields against the operation before polling.
//! There is no registration ABI.
use client_core::api::native_reader::scene::{Dispatch, Scene};
use std::sync::{
    Mutex,
    mpsc::{self, Receiver, SyncSender, TryRecvError},
};
use std::time::{Duration, Instant};

enum Event {
    Prompt(u64, bool),
    Committed(Dispatch),
}
#[derive(Clone, Copy)]
enum Phase {
    Armed,
    Prompt(i64),
    Approved(i64),
}
struct Job {
    id: i64,
    owner: Scene,
    phase: Phase,
    events: Receiver<Event>,
    approve: SyncSender<()>,
    started: Instant,
    address: String,
    notification: u64,
    profile: String,
    wave: String,
    hint: Option<u64>,
}
static JOB: Mutex<Option<Job>> = Mutex::new(None);
static NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
const DEADLINE: Duration = Duration::from_secs(10);

/// The native owner must bind the returned process-local ID to the same OS tap
/// and document on its serial scene lane. This accepts no renderer arguments.
/// On failure the previous slot is also discarded.
pub fn install(
    owner: Scene,
    address: String,
    profile: String,
    notification: u64,
    wave: String,
    hint: Option<u64>,
) -> Option<i64> {
    let mut slot = JOB.lock().ok()?;
    *slot = None;
    let id = NEXT
        .fetch_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |n| n.checked_add(1),
        )
        .ok()?;
    let attempt = owner.tap(notification, wave.clone(), hint)?;
    let (tx, events) = mpsc::sync_channel(1);
    let (approve, decision) = mpsc::sync_channel(1);
    let (viewer, target) = (profile.clone(), wave.clone());
    let started = Instant::now();
    std::thread::Builder::new()
        .name("native-reader".into())
        .spawn(move || {
            let proof = attempt.resolve(|p, w, serial, had_hint| {
                if p != viewer
                    || w != target
                    || hint.is_some() != had_hint
                    || hint.is_some_and(|v| v != serial)
                {
                    return false;
                }
                if tx.try_send(Event::Prompt(serial, had_hint)).is_err() {
                    return false;
                }
                decision
                    .recv_timeout(DEADLINE.saturating_sub(started.elapsed()))
                    .is_ok()
            });
            if let Some(d) = proof {
                let _ = tx.try_send(Event::Committed(d));
            }
        })
        .ok()?;
    *slot = Some(Job {
        id,
        owner,
        phase: Phase::Armed,
        events,
        approve,
        started,
        address,
        notification,
        profile,
        wave,
        hint,
    });
    Some(id)
}

/// Version, ASCII profile length, little-endian notification and optional
/// serial (zero means absent), lowercase address, canonical Wave UUID and
/// profile padded with zeroes. Compare only. No address or session returned.
#[repr(C)]
pub(crate) struct RouteV1 {
    bytes: [u8; 224],
}

// Private projection for the native account service. Never accept a frame
// from a notification. The operation must still be armed in this image.
fn encode_route(
    notification: u64,
    hint: Option<u64>,
    address: &str,
    wave: &str,
    profile: &str,
) -> Option<[u8; 224]> {
    const MAX: u64 = (1 << 53) - 1;
    if !(1..MAX).contains(&notification)
        || hint.is_some_and(|v| !(1..=MAX).contains(&v))
        || address.len() != 42
        || wave.len() != 36
        || !(1..=128).contains(&profile.len())
        || !profile
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-'))
    {
        return None;
    }
    let mut frame = [0; 224];
    frame[0] = 1;
    frame[1] = u8::try_from(profile.len()).ok()?;
    frame[2..10].copy_from_slice(&notification.to_le_bytes());
    frame[10..18].copy_from_slice(&hint.unwrap_or(0).to_le_bytes());
    frame[18..60].copy_from_slice(address.as_bytes());
    frame[60..96].copy_from_slice(wave.as_bytes());
    frame[96..96 + profile.len()].copy_from_slice(profile.as_bytes());
    Some(frame)
}

pub(crate) fn pending_route(
    id: i64,
    address: &str,
    tap: &crate::direct_stage::NativeTap,
) -> Option<[u8; 224]> {
    let slot = JOB.lock().ok()?;
    let job = slot.as_ref()?;
    if job.id != id || !matches!(job.phase, Phase::Armed) || job.started.elapsed() >= DEADLINE {
        return None;
    }
    let route = RouteV1 {
        bytes: encode_route(
            tap.notification,
            tap.hint,
            address,
            &tap.wave,
            &tap.recipient,
        )?,
    };
    route
        .matches(
            job.notification,
            job.hint,
            &job.address,
            &job.wave,
            &job.profile,
        )
        .then_some(route.bytes)
}

impl RouteV1 {
    fn matches(
        &self,
        notification: u64,
        hint: Option<u64>,
        address: &str,
        wave: &str,
        profile: &str,
    ) -> bool {
        let b = &self.bytes;
        b[0] == 1
            && (1..=128).contains(&profile.len())
            && usize::from(b[1]) == profile.len()
            && b[2..10] == notification.to_le_bytes()
            && b[10..18] == hint.unwrap_or(0).to_le_bytes()
            && &b[18..60] == address.as_bytes()
            && &b[60..96] == wave.as_bytes()
            && &b[96..96 + profile.len()] == profile.as_bytes()
            && b[96 + profile.len()..].iter().all(|v| *v == 0)
    }
}

/// No effect on the job or its deadline. Stale operations are refused.
/// Avoid competing with the worker's session lock. Only the subsequent
/// authenticated prompt and confirmation responses can authorize delivery.
// SAFETY: unique export, a C struct containing one fixed byte array by value,
// and fixed-width scalars. No borrowed data or pointers cross the boundary.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub(crate) extern "C" fn core6529_reader_matches_v1(id: i64, route: RouteV1) -> i32 {
    std::panic::catch_unwind(|| {
        i32::from(JOB.lock().is_ok_and(|slot| {
            slot.as_ref().is_some_and(|job| {
                id == job.id
                    && matches!(job.phase, Phase::Armed)
                    && job.started.elapsed() < DEADLINE
                    && route.matches(
                        job.notification,
                        job.hint,
                        &job.address,
                        &job.wave,
                        &job.profile,
                    )
            })
        }))
    })
    .unwrap_or(0)
}

#[cfg(test)]
mod binding_tests;

// Zero means pending. A positive value is an independently read serial. We
// compare the bound native value again during dispatch. No ticket or token out.
fn step(id: i64, op: i32) -> i64 {
    let Ok(mut slot) = JOB.lock() else {
        return -1;
    };
    if id <= 0 || slot.as_ref().is_none_or(|j| j.id != id) {
        return -1;
    }
    let Some(mut j) = slot.take() else {
        return -1;
    };
    if op == 0 || j.started.elapsed() >= DEADLINE {
        return -1;
    }
    // An empty poll cannot reveal or approve anything. The worker may still
    // hold the session lock while resolving. Validate after the channel
    // handoff instead, when the worker is waiting for consent or finished.
    let value = match (j.phase, op) {
        (Phase::Prompt(serial), 2) => {
            if !j.owner.is_current() || j.approve.try_send(()).is_err() {
                return -1;
            }
            let n = serial;
            j.phase = Phase::Approved(n);
            n
        }
        (Phase::Armed, 1) | (Phase::Approved(_), 3) => match j.events.try_recv() {
            Err(TryRecvError::Empty) => 0,
            Ok(Event::Prompt(n, h)) if op == 1 && h == j.hint.is_some() && j.owner.is_current() => {
                let serial = n as i64;
                j.phase = Phase::Prompt(serial);
                serial
            }
            Ok(Event::Committed(d)) if op == 3 && j.owner.is_current() => {
                let Phase::Approved(expected) = j.phase else {
                    return -1;
                };
                let mut final_value = -1;
                j.owner.dispatch(d, |p, w, n, h, _| {
                    if p == j.profile
                        && w == j.wave
                        && n as i64 == expected
                        && h == j.hint.is_some()
                    {
                        final_value = expected;
                    }
                });
                return final_value;
            }
            _ => return -1,
        },
        _ => return -1,
    };
    *slot = Some(j);
    value
}

/// Native scene executor only. Cancel=0, poll prompt=1, approve=2, poll verified
/// result=3. Invalid order consumes this operation. Stale IDs cannot cancel a
/// newer one. The host always cancels on invalidation or on local timeout.
// SAFETY: this crate alone exports the named ABI. Both inputs and the return
// value are fixed-width integers. No pointer or borrowed memory crosses it.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn core6529_reader_v2(id: i64, op: i32) -> i64 {
    std::panic::catch_unwind(|| step(id, op)).unwrap_or(-1)
}
