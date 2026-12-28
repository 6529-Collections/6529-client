//! E2EE wake hints on the legacy path: `E2EE_*` frames reach `Inbox`
//! subscriptions as `Wake` signals, in server order; other subscriptions do
//! not see them, and every subscription sees resyncs.

use client_core::api::{Api, ApiError, DropRecord, Nonce, Page, Session};
use client_core::transport::{E2eeHint, Inbound, Transport as FrameSource, decode_frame};
use client_transport::legacy::{LegacyAdapter, LegacyRest, LegacySocket};
use client_transport::model::{Filter, ResyncReason, Signal, Tagged, WakeReason};
use client_transport::ports::Transport;
use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct NoRest;

impl Api for NoRest {
    fn wave_drops(&self, _: &str, _: Page) -> Result<Vec<DropRecord>, ApiError> {
        Ok(Vec::new())
    }
    fn create_drop(&self, _: &serde_json::Value) -> Result<DropRecord, ApiError> {
        unreachable!()
    }
    fn signed_events(&self, _: &str) -> Result<serde_json::Value, ApiError> {
        unreachable!()
    }
    fn session_nonce(&self, _: &str) -> Result<Nonce, ApiError> {
        unreachable!()
    }
    fn session_login(&self, _: &str, _: &Nonce, _: &str) -> Result<Session, ApiError> {
        unreachable!()
    }
}

impl LegacyRest for NoRest {
    fn send(&self, _: &str, _: &str, _: &serde_json::Value) -> Result<serde_json::Value, ApiError> {
        unreachable!()
    }
}

/// A socket that plays back frames pushed to it.
struct Scripted(Arc<Mutex<VecDeque<Inbound>>>);

impl FrameSource for Scripted {
    fn subscribe(&mut self, _: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn next(&mut self, t: Duration) -> Result<Option<Inbound>, String> {
        let got = self.0.lock().unwrap().pop_front();
        if got.is_none() {
            std::thread::sleep(t.min(Duration::from_millis(5)));
        }
        Ok(got)
    }
}

impl LegacySocket for Scripted {
    fn send_typing(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn kill(&mut self) {}
    fn is_connected(&self) -> bool {
        true
    }
}

fn collect(rx: &mpsc::Receiver<Tagged>, n: usize) -> Vec<Signal> {
    let mut out = Vec::new();
    while out.len() < n {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(t) => out.push(t.signal),
            Err(_) => break,
        }
    }
    out
}

#[test]
fn e2ee_hints_reach_inbox_subscriptions_in_order() {
    let frames = Arc::new(Mutex::new(VecDeque::new()));
    let a = LegacyAdapter::start(
        "legacy:test".into(),
        Arc::new(NoRest),
        Box::new(Scripted(frames.clone())),
    );
    let (inbox_tx, inbox) = mpsc::channel();
    let (activity_tx, activity) = mpsc::channel();
    let inbox_sub = a
        .subscribe(Filter::Inbox(String::new()), None, inbox_tx)
        .unwrap();
    a.subscribe(Filter::Activity(Vec::new()), None, activity_tx)
        .unwrap();
    let batch = r#"{"type":"BATCH","data":{"messages":[
        {"type":"E2EE_GROUP_EVENT","data":{"group":"0xAA","seq":3,"epoch":1,"type":"message"}},
        {"type":"E2EE_DEVICE_REVOKED","data":{"profile_id":"p","device_key":"0xBB"}},
        {"type":"E2EE_WELCOME","data":{"device_key":"0x01","welcome_id":"w","group":"0xcc"}}]}}"#;
    {
        let mut f = frames.lock().unwrap();
        f.extend(decode_frame(batch));
        f.extend(decode_frame(r#"{"type":"RESYNC_REQUIRED","data":{}}"#));
    }
    let wake = |h: E2eeHint| Signal::Wake {
        reason: WakeReason::E2ee(h),
    };
    assert_eq!(
        collect(&inbox, 4),
        vec![
            wake(E2eeHint::GroupEvent {
                group: "0xaa".into(),
                seq: Some(3)
            }),
            wake(E2eeHint::Device {
                revoked: true,
                profile_id: "p".into(),
                device_key: "0xbb".into()
            }),
            wake(E2eeHint::Welcome {
                group: Some("0xcc".into())
            }),
            Signal::Resync {
                sub: inbox_sub,
                reason: ResyncReason::ServerDroppedFrames
            },
        ]
    );
    // A wave-activity subscription sees the resync, not the hints.
    let other = collect(&activity, 1);
    assert!(matches!(other[..], [Signal::Resync { .. }]), "{other:?}");
    assert!(activity.recv_timeout(Duration::from_millis(50)).is_err());
}
