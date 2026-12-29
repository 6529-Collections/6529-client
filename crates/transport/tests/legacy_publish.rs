//! How the `LegacyAdapter` turns each signed event kind into today's REST
//! write, and how it reports refusals and failures.

use client_core::api::{Api, ApiError, DropRecord, Nonce, Page, Session};
use client_core::transport::{Inbound, Transport as FrameSource};
use client_events::verify::SignedEvent;
use client_transport::legacy::{LegacyAdapter, LegacyRest, LegacySocket};
use client_transport::manager::{DeliveryManager, OutboxState};
use client_transport::model::{PublishStatus, Receipt, TransportError};
use client_transport::ports::Transport;
use client_transport::sink::MemorySink;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Call = (String, String, serde_json::Value);

#[derive(Default)]
struct Recorder {
    account: Mutex<Option<String>>,
    calls: Mutex<Vec<Call>>,
    answer: Mutex<Option<ApiError>>,
}

impl Api for Recorder {
    fn posting_account(&self) -> Option<String> {
        self.account.lock().unwrap().clone()
    }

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

impl LegacyRest for Recorder {
    fn send(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.into(), path.into(), body.clone()));
        if let Some(e) = self.answer.lock().unwrap().take() {
            return Err(e);
        }
        Ok(match (method, path) {
            ("POST", "/drops") => {
                serde_json::json!({"id": "d9", "serial_no": 9, "created_at": 1, "wave": {"id": "w"}})
            }
            _ => serde_json::Value::Null,
        })
    }
}

struct Idle;

impl FrameSource for Idle {
    fn subscribe(&mut self, _: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn next(&mut self, t: Duration) -> Result<Option<Inbound>, String> {
        std::thread::sleep(t.min(Duration::from_millis(5)));
        Ok(None)
    }
}

impl LegacySocket for Idle {
    fn send_typing(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn kill(&mut self) {}
    fn is_connected(&self) -> bool {
        true
    }
}

fn event(kind: u16, refs: &[&str], body: Option<&str>) -> SignedEvent {
    SignedEvent {
        id: "0x01".into(),
        kind,
        kind_version: 1,
        wave: "w".into(),
        author: "0x11".into(),
        key_type: 2,
        device_key: "0x22".into(),
        auth_ref: "0xgrant".into(),
        seq: 7,
        anchor: 0,
        claimed_time: 8,
        refs: refs.iter().map(|r| r.to_string()).collect(),
        body: body.map(str::to_string),
        body_hash: "0x33".into(),
        body_size: 0,
        signature: "0xsig".into(),
    }
}

#[test]
fn each_kind_maps_to_its_rest_write() {
    let rest = Arc::new(Recorder::default());
    let a = LegacyAdapter::start("legacy:test".into(), rest.clone(), Box::new(Idle));
    let post = a
        .publish(&event(
            1,
            &[],
            Some(r#"{"parts":[{"content":"gm"}],"wave_id":"w"}"#),
        ))
        .unwrap();
    assert_eq!(post.status, PublishStatus::Accepted);
    assert!(matches!(
        &post.receipts[..],
        [Receipt::BridgeAccept { legacy_drop_id, serial_no: 9, .. }] if legacy_drop_id == "d9"
    ));
    a.publish(&event(2, &["d9"], Some(r#"{"parts":[{"content":"gn"}]}"#)))
        .unwrap();
    a.publish(&event(3, &["d9"], None)).unwrap();
    a.publish(&event(4, &["d9"], Some(r#"{"on":true,"reaction":":+1:"}"#)))
        .unwrap();
    a.publish(&event(4, &["d9"], Some(r#"{"on":false}"#)))
        .unwrap();
    let calls = rest.calls.lock().unwrap().clone();
    let shape: Vec<(&str, &str)> = calls
        .iter()
        .map(|(m, p, _)| (m.as_str(), p.as_str()))
        .collect();
    assert_eq!(
        shape,
        vec![
            ("POST", "/drops"),
            ("POST", "/drops/d9"),
            ("DELETE", "/drops/d9"),
            ("POST", "/drops/d9/reaction"),
            ("DELETE", "/drops/d9/reaction"),
        ]
    );
    let sig = serde_json::json!({"grant_id": "0xgrant", "seq": 7, "claimed_time": 8, "signature": "0xsig"});
    assert_eq!(
        calls[0].2["parts"][0]["content"], "gm",
        "the signed body is the request"
    );
    for (_, _, body) in &calls {
        assert_eq!(body["device_signature"], sig);
    }
    assert_eq!(
        calls[3].2["reaction"], ":+1:",
        "the reaction request carries its name"
    );
    assert!(calls[2].2.get("parts").is_none());
}

#[test]
fn refusals_and_failures() {
    let rest = Arc::new(Recorder::default());
    let a = LegacyAdapter::start("legacy:test".into(), rest.clone(), Box::new(Idle));
    let post = event(1, &[], Some("{}"));
    *rest.answer.lock().unwrap() = Some(ApiError::Http {
        status: 409,
        body: "CLIENT_DROP_ID_REUSED".into(),
    });
    let ack = a.publish(&post).unwrap();
    assert!(matches!(ack.status, PublishStatus::Rejected(ref r) if r.contains("409")));
    *rest.answer.lock().unwrap() = Some(ApiError::Http {
        status: 503,
        body: String::new(),
    });
    assert!(matches!(a.publish(&post), Err(TransportError::Network(_))));
    a.fail_next_publishes(1);
    assert!(matches!(a.publish(&post), Err(TransportError::Network(_))));
    assert_eq!(
        rest.calls.lock().unwrap().len(),
        2,
        "an injected failure sends nothing"
    );
    assert!(matches!(
        a.publish(&event(4, &["d9"], Some(r#"{"on":true}"#))),
        Err(TransportError::Decode(_))
    ));
    assert!(matches!(
        a.publish(&event(2, &[], Some("{}"))),
        Err(TransportError::Unsupported(_))
    ));
}

#[test]
fn ambiguous_accounts_do_not_publish() {
    let rests = [Arc::new(Recorder::default()), Arc::new(Recorder::default())];
    let sources = rests
        .iter()
        .enumerate()
        .map(|(i, rest)| {
            *rest.account.lock().unwrap() = Some(i.to_string());
            Arc::new(LegacyAdapter::start(
                format!("legacy:{i}"),
                rest.clone(),
                Box::new(Idle),
            )) as Arc<dyn Transport>
        })
        .collect();
    let mut m = DeliveryManager::new(sources, None, MemorySink::default());
    let idx = m.publish(event(1, &[], Some("{}")), 10);
    assert!(matches!(m.outbox_state(idx), Some(OutboxState::Failed(_))));
    m.pump_outbox(10);
    assert!(rests.iter().all(|r| r.calls.lock().unwrap().is_empty()));
}

#[test]
fn an_expired_sign_in_keeps_the_event_for_a_retry() {
    let rest = Arc::new(Recorder::default());
    let a = LegacyAdapter::start("legacy:test".into(), rest.clone(), Box::new(Idle));
    let mut m = DeliveryManager::new(
        vec![Arc::new(a) as Arc<dyn Transport>],
        None,
        MemorySink::default(),
    );
    *rest.answer.lock().unwrap() = Some(ApiError::Http {
        status: 401,
        body: "expired".into(),
    });
    *rest.account.lock().unwrap() = Some("first".into());
    let post = event(1, &[], Some(r#"{"parts":[{"content":"keep me"}]}"#));
    let idx = m.publish(post, 10);
    assert!(m.pump_outbox(10).is_empty(), "a 401 is not final");
    let Some(OutboxState::Pending {
        attempts: 1,
        next_at_ms,
    }) = m.outbox_state(idx).cloned()
    else {
        panic!("{:?}", m.outbox_state(idx));
    };
    *rest.account.lock().unwrap() = Some("other".into());
    let waiting = m.outbox_state(idx).cloned();
    for n in 0..10 {
        assert!(m.pump_outbox(next_at_ms + n * 30_000).is_empty());
        assert_eq!(m.outbox_state(idx), waiting.as_ref());
    }
    assert_eq!(rest.calls.lock().unwrap().len(), 1);
    *rest.account.lock().unwrap() = Some("first".into());
    assert_eq!(m.pump_outbox(next_at_ms + 300_000), vec![idx]);
    assert!(matches!(
        m.outbox_state(idx),
        Some(OutboxState::Sent { .. })
    ));
    let calls = rest.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], calls[1], "the retry sends the same request");
}
