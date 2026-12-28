//! The transport adapter: how pushed events reach the core. Today's source
//! is 6529.io's WebSocket. The sync
//! engine only sees [`Inbound`] events, so the source can change without
//! touching it.
//!
//! This module holds the trait and the frame decoder (version 1 of the
//! frame shapes: `{type, data, reason?, prev_serial_no?, sent_at?}`, with
//! `BATCH` flattened in order). The socket itself is a thin adapter on top.

use crate::api::DropRecord;

/// A pushed event, independent of where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inbound {
    /// A new or changed drop, with the previous surviving serial in its wave
    /// when the source knows it (gap detection).
    Drop {
        wave_id: String,
        drop: Box<DropRecord>,
        prev_serial: Option<Option<i64>>,
    },
    Deleted {
        wave_id: String,
        drop_id: String,
    },
    /// Activity in a wave that is not open: bump unread, fetch nothing.
    Activity {
        wave_id: String,
        serial_no: i64,
        prev_serial: Option<i64>,
        unread_delta: u8,
    },
    /// The profile's wave list changed.
    WavesChanged,
    /// A reference to a drop too large for a frame (`DROP_UPDATE_REF`):
    /// fetch it by id.
    DropRef {
        wave_id: String,
        drop_id: String,
        serial_no: i64,
        update_type: String,
    },
    /// The read watermark of a wave moved (`READ_STATE`); apply only a
    /// higher `version`.
    ReadState {
        wave_id: String,
        latest_read_serial_no: i64,
        version: i64,
    },
    /// Someone is typing in a wave (`USER_IS_TYPING`).
    Typing {
        wave_id: String,
    },
    /// The server dropped frames for this connection (`RESYNC_REQUIRED`,
    /// recovery capability `resync_v1`): catch up and repair.
    ResyncRequired,
    /// The transport reconnected after a loss: anything could have been
    /// missed while it was down, so catch up and repair.
    Reconnected,
    /// An end-to-end encryption wake hint (`E2EE_*`).
    E2ee(E2eeHint),
    /// Anything else, by type name (ignored by sync).
    Other(String),
}

/// An end-to-end encryption wake hint (D109, contract section 5). Hints
/// carry no content: they say only what to fetch again over REST. The server
/// sends them to every app socket of the profiles concerned. Group ids and
/// device keys are lowercase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum E2eeHint {
    /// `E2EE_GROUP_EVENT`: a group's log has a new entry (`seq`).
    GroupEvent { group: String, seq: Option<u64> },
    /// `E2EE_ROSTER_CHANGED`: a group's roster was repaired.
    RosterChanged { group: String },
    /// `E2EE_WELCOME`: a Welcome waits for a device of this profile.
    Welcome { group: Option<String> },
    /// `E2EE_DEVICE_ADDED` or `E2EE_DEVICE_REVOKED`.
    Device {
        revoked: bool,
        profile_id: String,
        device_key: String,
    },
}

impl E2eeHint {
    /// Reads an `E2EE_*` frame's type and data; `None` for anything else, or
    /// for a hint without the fields it needs.
    pub fn from_frame(kind: &str, data: &serde_json::Value) -> Option<E2eeHint> {
        let s = |k: &str| {
            data.get(k)
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .map(str::to_ascii_lowercase)
        };
        match kind {
            "E2EE_GROUP_EVENT" => Some(E2eeHint::GroupEvent {
                group: s("group")?,
                seq: data.get("seq").and_then(|v| v.as_u64()),
            }),
            "E2EE_ROSTER_CHANGED" => Some(E2eeHint::RosterChanged { group: s("group")? }),
            "E2EE_WELCOME" => Some(E2eeHint::Welcome { group: s("group") }),
            "E2EE_DEVICE_ADDED" | "E2EE_DEVICE_REVOKED" => Some(E2eeHint::Device {
                revoked: kind == "E2EE_DEVICE_REVOKED",
                // Profile ids are compared as the server sends them.
                profile_id: data
                    .get("profile_id")
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty())?
                    .to_string(),
                device_key: s("device_key")?,
            }),
            _ => None,
        }
    }
}

/// A source of pushed events.
pub trait Transport {
    /// Tells the source which wave is open (the app socket's subscription).
    fn subscribe(&mut self, wave_id: Option<&str>) -> Result<(), String>;
    /// The next event, waiting at most `timeout`; `None` on timeout.
    fn next(&mut self, timeout: std::time::Duration) -> Result<Option<Inbound>, String>;
}

fn prev_of(frame: &serde_json::Value) -> Option<Option<i64>> {
    // Absent: unknown. Present: a serial or null (no previous drop).
    frame.get("prev_serial_no").map(|v| v.as_i64())
}

fn decode_one(frame: &serde_json::Value, out: &mut Vec<Inbound>) {
    let kind = frame.get("type").and_then(|t| t.as_str()).unwrap_or("");
    let data = frame.get("data").unwrap_or(&serde_json::Value::Null);
    match kind {
        "BATCH" => {
            if let Some(messages) = data.get("messages").and_then(|m| m.as_array()) {
                for m in messages {
                    decode_one(m, out);
                }
            }
        }
        "DROP_UPDATE" => {
            let wave = data
                .get("wave")
                .and_then(|w| w.get("id"))
                .or_else(|| data.get("wave_id"))
                .and_then(|w| w.as_str())
                .unwrap_or("");
            match DropRecord::from_api(wave, data) {
                Ok(d) => out.push(Inbound::Drop {
                    wave_id: d.wave_id.clone(),
                    drop: Box::new(d),
                    prev_serial: prev_of(frame),
                }),
                Err(_) => out.push(Inbound::Other(kind.into())),
            }
        }
        "DROP_DELETE" => {
            let s = |k: &str| data.get(k).and_then(|v| v.as_str()).map(str::to_string);
            match (s("wave_id"), s("drop_id")) {
                (Some(wave_id), Some(drop_id)) => out.push(Inbound::Deleted { wave_id, drop_id }),
                _ => out.push(Inbound::Other(kind.into())),
            }
        }
        "WAVE_ACTIVITY" => {
            let wave = data.get("wave_id").and_then(|v| v.as_str());
            let serial = data.get("serial_no").and_then(|v| v.as_i64());
            match (wave, serial) {
                (Some(w), Some(s)) => out.push(Inbound::Activity {
                    wave_id: w.into(),
                    serial_no: s,
                    prev_serial: data.get("prev_serial_no").and_then(|v| v.as_i64()),
                    unread_delta: data
                        .get("unread_delta")
                        .and_then(|v| v.as_u64())
                        .map_or(0, |d| d.min(1) as u8),
                }),
                _ => out.push(Inbound::Other(kind.into())),
            }
        }
        "WAVES_CHANGED" => out.push(Inbound::WavesChanged),
        "DROP_UPDATE_REF" => {
            let s = |k: &str| data.get(k).and_then(|v| v.as_str()).map(str::to_string);
            match (
                s("wave_id"),
                s("drop_id"),
                data.get("serial_no").and_then(|v| v.as_i64()),
            ) {
                (Some(wave_id), Some(drop_id), Some(serial_no)) => out.push(Inbound::DropRef {
                    wave_id,
                    drop_id,
                    serial_no,
                    update_type: s("update_type").unwrap_or_else(|| "DROP_UPDATE".into()),
                }),
                _ => out.push(Inbound::Other(kind.into())),
            }
        }
        "READ_STATE" => {
            let n = |k: &str| data.get(k).and_then(|v| v.as_i64());
            match (
                data.get("wave_id").and_then(|v| v.as_str()),
                n("latest_read_serial_no"),
                n("version"),
            ) {
                (Some(w), Some(serial), Some(version)) => out.push(Inbound::ReadState {
                    wave_id: w.into(),
                    latest_read_serial_no: serial,
                    version,
                }),
                _ => out.push(Inbound::Other(kind.into())),
            }
        }
        "USER_IS_TYPING" => match data.get("wave_id").and_then(|v| v.as_str()) {
            Some(w) => out.push(Inbound::Typing { wave_id: w.into() }),
            None => out.push(Inbound::Other(kind.into())),
        },
        "RESYNC_REQUIRED" => out.push(Inbound::ResyncRequired),
        e2ee if e2ee.starts_with("E2EE_") => match E2eeHint::from_frame(e2ee, data) {
            Some(h) => out.push(Inbound::E2ee(h)),
            None => out.push(Inbound::Other(kind.into())),
        },
        other => out.push(Inbound::Other(other.into())),
    }
}

/// Decodes one WebSocket text frame into events, in server order.
pub fn decode_frame(text: &str) -> Vec<Inbound> {
    let mut out = Vec::new();
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(v) => decode_one(&v, &mut out),
        Err(_) => out.push(Inbound::Other("unparseable".into())),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_frames_and_batches() {
        let frame = r#"{"type":"BATCH","data":{"messages":[
            {"type":"DROP_UPDATE","data":{"id":"d9","serial_no":9,"created_at":1,"wave":{"id":"w"},"parts":[{"content":"hi"}]},"prev_serial_no":7,"sent_at":5},
            {"type":"DROP_UPDATE","data":{"id":"d1","serial_no":1,"created_at":1,"wave":{"id":"w"}},"prev_serial_no":null},
            {"type":"DROP_DELETE","data":{"wave_id":"w","drop_id":"d9"}},
            {"type":"WAVE_ACTIVITY","data":{"wave_id":"x","drop_id":"e","serial_no":12,"prev_serial_no":10,"created_at":3,"author_id":null,"unread_delta":1}},
            {"type":"USER_IS_TYPING","data":{}}]}}"#;
        let events = decode_frame(frame);
        assert_eq!(events.len(), 5);
        let Inbound::Drop {
            drop, prev_serial, ..
        } = &events[0]
        else {
            panic!()
        };
        assert_eq!((drop.serial_no, *prev_serial), (9, Some(Some(7))));
        assert!(matches!(
            &events[1],
            Inbound::Drop {
                prev_serial: Some(None),
                ..
            }
        ));
        assert_eq!(
            events[2],
            Inbound::Deleted {
                wave_id: "w".into(),
                drop_id: "d9".into()
            }
        );
        assert!(matches!(
            events[3],
            Inbound::Activity {
                serial_no: 12,
                prev_serial: Some(10),
                unread_delta: 1,
                ..
            }
        ));
        assert_eq!(events[4], Inbound::Other("USER_IS_TYPING".into()));
        assert_eq!(
            decode_frame("not json"),
            vec![Inbound::Other("unparseable".into())]
        );
    }

    #[test]
    fn decodes_e2ee_wake_hints() {
        // The backend's shapes (`e2ee-events.ts`); a batch keeps them in order.
        let frame = r#"{"type":"BATCH","data":{"messages":[
            {"type":"E2EE_GROUP_EVENT","data":{"group":"0xAB","seq":7,"epoch":3,"type":"message","item":{"seq":7}}},
            {"type":"E2EE_WELCOME","data":{"device_key":"0x01","welcome_id":"w1","group":"0xCD"}},
            {"type":"E2EE_DEVICE_ADDED","data":{"profile_id":"p-1","device_key":"0xEF"}},
            {"type":"E2EE_DEVICE_REVOKED","data":{"profile_id":"p-2","device_key":"0x02"}},
            {"type":"E2EE_ROSTER_CHANGED","data":{"group":"0xab","epoch":4}},
            {"type":"E2EE_GROUP_EVENT","data":{"seq":1}},
            {"type":"E2EE_SOMETHING_NEW","data":{}}]}}"#;
        assert_eq!(
            decode_frame(frame),
            vec![
                Inbound::E2ee(E2eeHint::GroupEvent {
                    group: "0xab".into(),
                    seq: Some(7)
                }),
                Inbound::E2ee(E2eeHint::Welcome {
                    group: Some("0xcd".into())
                }),
                Inbound::E2ee(E2eeHint::Device {
                    revoked: false,
                    profile_id: "p-1".into(),
                    device_key: "0xef".into()
                }),
                Inbound::E2ee(E2eeHint::Device {
                    revoked: true,
                    profile_id: "p-2".into(),
                    device_key: "0x02".into()
                }),
                Inbound::E2ee(E2eeHint::RosterChanged {
                    group: "0xab".into()
                }),
                // A hint without its group, or of an unknown type, is ignored.
                Inbound::Other("E2EE_GROUP_EVENT".into()),
                Inbound::Other("E2EE_SOMETHING_NEW".into()),
            ]
        );
    }
}
