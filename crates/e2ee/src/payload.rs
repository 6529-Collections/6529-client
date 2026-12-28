//! Contract section 6: the JSON payload inside MLS application messages, a
//! port of the web's `lib/e2ee/payload.ts` with the same limits and the same
//! rejections. Payload format version 1 (`v`).

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const PAYLOAD_VERSION: u64 = 1;
const MAX_TEXT_CHARS: usize = 10_000;
const MAX_REACTION_CHARS: usize = 64;
const MAX_ATTACHMENTS: usize = 10;
const MAX_MENTIONS: usize = 200;
const MAX_NAME_CHARS: usize = 255;
/// The largest MESSAGE bucket is 64 KiB; the wrap header, the inner framing,
/// the sender signature and the MLS overhead must fit too.
pub const MAX_BODY_BYTES: usize = 60_000;

/// An encrypted file reference with its key material (contract 6.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadAttachment {
    pub blob: String,
    pub k: String,
    pub n: String,
    pub chunks: u64,
    pub mime: String,
    pub size: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub w: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h: Option<u64>,
    /// Fields this codec does not know, kept as received so they survive a
    /// round trip: the additive encrypted-media fields (`ct`, `pt_sha256`,
    /// `thumbhash`) the content lane's `EncryptedMediaRef` defines.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

/// The attachment fields this codec reads (contract 6.2).
const ATTACHMENT_FIELDS: [&str; 9] = ["blob", "k", "n", "chunks", "mime", "size", "name", "w", "h"];

/// What a payload does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayloadBody {
    Msg {
        text: String,
        mentions: Vec<String>,
        reply: Option<String>,
        att: Vec<PayloadAttachment>,
        /// History moved from an unencrypted DM, kept as received.
        imp: Option<Value>,
    },
    Edit {
        target: String,
        text: String,
        mentions: Vec<String>,
    },
    Del {
        target: String,
    },
    React {
        target: String,
        r: String,
    },
    Unreact {
        target: String,
        r: String,
    },
}

/// One payload: `{v: 1, id, ts, t, ...}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    /// 32 lowercase hex characters.
    pub id: String,
    /// Sender clock, ms.
    pub ts: i64,
    pub body: PayloadBody,
}

/// A payload the encoder refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadError {
    Invalid,
    TooLarge,
}

impl PayloadError {
    pub fn code(self) -> &'static str {
        match self {
            PayloadError::Invalid => "E2EE_PAYLOAD_INVALID",
            PayloadError::TooLarge => "E2EE_PAYLOAD_TOO_LARGE",
        }
    }
}

impl std::fmt::Display for PayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for PayloadError {}

/// A fresh message id: 16 random bytes as 32 lowercase hex characters.
pub fn new_message_id() -> String {
    let mut b = [0u8; 16];
    // The OS generator does not fail on supported platforms; a failure here
    // would be a broken platform, not a recoverable condition.
    getrandom::fill(&mut b).expect("OS randomness");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn is_message_id(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    (s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then_some(s)
}

/// JS `Number.isSafeInteger(x) && x >= 0`.
fn non_negative_int(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return (n <= MAX_SAFE_INTEGER).then_some(n);
    }
    let f = v.as_f64()?;
    (f >= 0.0 && f.fract() == 0.0 && f <= MAX_SAFE_INTEGER as f64).then_some(f as u64)
}

/// JS `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Characters as the web counts them (`[...s].length`: code points).
fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// JS `s.length` (UTF-16 code units).
fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn is_text(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    (char_len(s) <= MAX_TEXT_CHARS).then_some(s)
}

fn parse_mentions(v: Option<&Value>) -> Option<Vec<String>> {
    let Some(v) = v else {
        return Some(vec![]);
    };
    let items = v.as_array()?;
    if items.len() > MAX_MENTIONS {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let s = item.as_str()?;
        if s.is_empty() || js_len(s) > 128 {
            return None;
        }
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    Some(out)
}

fn is_base64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    !body.is_empty()
        && s.len() - body.len() <= 2
        && body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

fn is_hex16(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.strip_prefix("0x").is_some_and(|b| {
            b.len() == 32
                && b.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
    })
}

/// `None` when absent or null; `Some(None)` when present but invalid.
fn optional_dimension(v: Option<&Value>) -> Option<Option<u64>> {
    match v {
        None | Some(Value::Null) => None,
        Some(x) => Some(non_negative_int(x)),
    }
}

fn parse_attachment(v: &Value) -> Option<PayloadAttachment> {
    let o = v.as_object()?;
    let s = |k: &str| o.get(k).and_then(Value::as_str);
    let (k, n, mime, name) = (s("k")?, s("n")?, s("mime")?, s("name")?);
    let chunks = non_negative_int(o.get("chunks")?)?;
    let size = non_negative_int(o.get("size")?)?;
    if !is_hex16(o.get("blob")?)
        || !is_base64(k)
        || !is_base64(n)
        || chunks == 0
        || js_len(mime) > 255
        || char_len(name) > MAX_NAME_CHARS
    {
        return None;
    }
    let w = match optional_dimension(o.get("w")) {
        Some(None) => return None,
        other => other.flatten(),
    };
    let h = match optional_dimension(o.get("h")) {
        Some(None) => return None,
        other => other.flatten(),
    };
    Some(PayloadAttachment {
        blob: s("blob")?.to_string(),
        k: k.into(),
        n: n.into(),
        chunks,
        mime: mime.into(),
        size,
        name: name.into(),
        w,
        h,
        extra: o
            .iter()
            .filter(|(k, _)| !ATTACHMENT_FIELDS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    })
}

fn parse_attachments(v: Option<&Value>) -> Option<Vec<PayloadAttachment>> {
    let Some(v) = v else {
        return Some(vec![]);
    };
    let items = v.as_array()?;
    if items.len() > MAX_ATTACHMENTS {
        return None;
    }
    items.iter().map(parse_attachment).collect()
}

fn parse_msg(o: &Map<String, Value>) -> Option<PayloadBody> {
    let mentions = parse_mentions(o.get("mentions"))?;
    let att = parse_attachments(o.get("att"))?;
    let empty = Value::String(String::new());
    let text = is_text(o.get("text").unwrap_or(&empty))?;
    let reply = match o.get("reply") {
        None | Some(Value::Null) => None,
        Some(r) => Some(is_message_id(r)?.to_string()),
    };
    // A malformed `imp` is dropped, not fatal, as on the web.
    let imp = o.get("imp").filter(|v| v.is_object()).cloned();
    Some(PayloadBody::Msg {
        text: text.to_string(),
        mentions,
        reply,
        att,
        imp,
    })
}

fn parse_targeted(t: &str, o: &Map<String, Value>) -> Option<PayloadBody> {
    let target = is_message_id(o.get("target")?)?.to_string();
    match t {
        "del" => Some(PayloadBody::Del { target }),
        "edit" => {
            let mentions = parse_mentions(o.get("mentions"))?;
            let text = is_text(o.get("text")?)?.to_string();
            Some(PayloadBody::Edit {
                target,
                text,
                mentions,
            })
        }
        "react" | "unreact" => {
            let r = o.get("r")?.as_str()?;
            if r.is_empty() || char_len(r) > MAX_REACTION_CHARS {
                return None;
            }
            let r = r.to_string();
            Some(if t == "react" {
                PayloadBody::React { target, r }
            } else {
                PayloadBody::Unreact { target, r }
            })
        }
        _ => None,
    }
}

/// Parses and validates a payload object; unknown fields are ignored.
pub fn parse_payload(v: &Value) -> Option<Payload> {
    let o = v.as_object()?;
    if o.get("v").and_then(non_negative_int) != Some(PAYLOAD_VERSION) {
        return None;
    }
    let id = is_message_id(o.get("id")?)?.to_string();
    let ts = i64::try_from(non_negative_int(o.get("ts")?)?).ok()?;
    let t = o.get("t")?.as_str()?;
    let body = if t == "msg" {
        parse_msg(o)?
    } else {
        parse_targeted(t, o)?
    };
    Some(Payload { id, ts, body })
}

impl Payload {
    /// The type word `t`.
    pub fn t(&self) -> &'static str {
        match self.body {
            PayloadBody::Msg { .. } => "msg",
            PayloadBody::Edit { .. } => "edit",
            PayloadBody::Del { .. } => "del",
            PayloadBody::React { .. } => "react",
            PayloadBody::Unreact { .. } => "unreact",
        }
    }

    /// The message a targeted payload acts on; its own id for a message.
    pub fn target(&self) -> &str {
        match &self.body {
            PayloadBody::Msg { .. } => &self.id,
            PayloadBody::Edit { target, .. }
            | PayloadBody::Del { target }
            | PayloadBody::React { target, .. }
            | PayloadBody::Unreact { target, .. } => target,
        }
    }

    /// The JSON object, in the web's field order.
    pub fn to_value(&self) -> Value {
        let mut o = json!({ "v": PAYLOAD_VERSION, "id": self.id, "ts": self.ts, "t": self.t() });
        let m = o.as_object_mut().expect("object literal");
        match &self.body {
            PayloadBody::Msg {
                text,
                mentions,
                reply,
                att,
                imp,
            } => {
                m.insert("text".into(), json!(text));
                m.insert("mentions".into(), json!(mentions));
                if let Some(r) = reply {
                    m.insert("reply".into(), json!(r));
                }
                if !att.is_empty() {
                    m.insert("att".into(), json!(att));
                }
                if let Some(i) = imp {
                    m.insert("imp".into(), i.clone());
                }
            }
            PayloadBody::Edit {
                target,
                text,
                mentions,
            } => {
                m.insert("target".into(), json!(target));
                m.insert("text".into(), json!(text));
                m.insert("mentions".into(), json!(mentions));
            }
            PayloadBody::Del { target } => {
                m.insert("target".into(), json!(target));
            }
            PayloadBody::React { target, r } | PayloadBody::Unreact { target, r } => {
                m.insert("target".into(), json!(target));
                m.insert("r".into(), json!(r));
            }
        }
        o
    }
}

/// Validates (round-trips through the parser) and serializes a payload.
pub fn encode_payload(p: &Payload) -> Result<Vec<u8>, PayloadError> {
    let parsed = parse_payload(&p.to_value()).ok_or(PayloadError::Invalid)?;
    let bytes = serde_json::to_vec(&parsed.to_value()).map_err(|_| PayloadError::Invalid)?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(PayloadError::TooLarge);
    }
    Ok(bytes)
}

/// Decodes a received body; `None` for anything invalid.
pub fn decode_payload(body: &[u8]) -> Option<Payload> {
    if body.len() > MAX_BODY_BYTES {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    parse_payload(&serde_json::from_str(text).ok()?)
}

impl Serialize for Payload {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_value().serialize(s)
    }
}

impl<'de> Deserialize<'de> for Payload {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        parse_payload(&v).ok_or_else(|| serde::de::Error::custom("invalid E2EE payload"))
    }
}

#[cfg(test)]
mod tests {
    //! Ported from the web's `__tests__/lib/e2ee/payload.test.ts`.
    use super::*;

    const ID: &str = "00112233445566778899aabbccddeeff";
    const ID2: &str = "ffeeddccbbaa99887766554433221100";

    fn attachment() -> Value {
        json!({
            "blob": "0x0123456789abcdef0123456789abcdef",
            "k": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "n": "AAAAAAAAAAAAAAAA",
            "chunks": 1, "mime": "image/png", "size": 10, "name": "a.png", "w": 4, "h": 3
        })
    }

    #[test]
    fn round_trips_every_payload_type() {
        let values = [
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"hi","mentions":["p2"],"reply":ID2,"att":[attachment()]}),
            json!({"v":1,"t":"edit","id":ID,"ts":2,"target":ID2,"text":"edited","mentions":[]}),
            json!({"v":1,"t":"del","id":ID,"ts":3,"target":ID2}),
            json!({"v":1,"t":"react","id":ID,"ts":4,"target":ID2,"r":":fire:"}),
            json!({"v":1,"t":"unreact","id":ID,"ts":5,"target":ID2,"r":"🔥"}),
        ];
        for v in values {
            let p = parse_payload(&v).unwrap();
            assert_eq!(p.to_value(), v);
            assert_eq!(decode_payload(&encode_payload(&p).unwrap()).unwrap(), p);
        }
    }

    #[test]
    fn ignores_unknown_fields_and_defaults_optional_ones() {
        let p = parse_payload(&json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"x","extra":true}))
            .unwrap();
        assert_eq!(
            p.to_value(),
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"x","mentions":[]})
        );
    }

    #[test]
    fn rejects_bad_versions_ids_types_and_limits() {
        let mut bad_blob = attachment();
        bad_blob["blob"] = json!("0x12");
        let mut bad_w = attachment();
        bad_w["w"] = json!(-1);
        let bad = [
            Value::Null,
            json!([]),
            json!({"v":2,"t":"msg","id":ID,"ts":1,"text":""}),
            json!({"v":1,"t":"msg","id":"XYZ","ts":1,"text":""}),
            json!({"v":1,"t":"msg","id":ID,"ts":-1,"text":""}),
            json!({"v":1,"t":"nope","id":ID,"ts":1,"target":ID2}),
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"x".repeat(10_001)}),
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"","reply":"short"}),
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"","att":vec![attachment(); 11]}),
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"","att":[bad_blob]}),
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"","att":[bad_w]}),
            json!({"v":1,"t":"edit","id":ID,"ts":1,"target":ID2}),
            json!({"v":1,"t":"del","id":ID,"ts":1}),
            json!({"v":1,"t":"react","id":ID,"ts":1,"target":ID2,"r":""}),
            json!({"v":1,"t":"react","id":ID,"ts":1,"target":ID2,"r":"x".repeat(65)}),
            json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"","mentions":[1]}),
        ];
        for v in bad {
            assert!(parse_payload(&v).is_none(), "{v}");
        }
    }

    #[test]
    fn counts_text_and_reactions_in_characters() {
        let emoji = "😀".repeat(10_000);
        assert!(parse_payload(&json!({"v":1,"t":"msg","id":ID,"ts":1,"text":emoji})).is_some());
        let r = "😀".repeat(64);
        assert!(
            parse_payload(&json!({"v":1,"t":"react","id":ID,"ts":1,"target":ID2,"r":r})).is_some()
        );
    }

    #[test]
    fn decodes_only_valid_utf8_json_within_the_limit() {
        assert!(decode_payload(&[0xff, 0xfe]).is_none());
        assert!(decode_payload(b"not json").is_none());
        assert!(decode_payload(&vec![0u8; MAX_BODY_BYTES + 1]).is_none());
    }

    #[test]
    fn refuses_invalid_or_oversized_payloads() {
        let bad = Payload {
            id: "x".into(),
            ts: 1,
            body: PayloadBody::Del { target: ID2.into() },
        };
        assert_eq!(encode_payload(&bad), Err(PayloadError::Invalid));
        let big = Payload {
            id: ID.into(),
            ts: 1,
            body: PayloadBody::Msg {
                text: "\u{1}".repeat(10_000),
                mentions: vec![],
                reply: None,
                att: vec![],
                imp: None,
            },
        };
        assert_eq!(
            encode_payload(&big).unwrap_err().code(),
            "E2EE_PAYLOAD_TOO_LARGE"
        );
    }

    #[test]
    fn generates_32_hex_ids() {
        let a = new_message_id();
        assert!(is_message_id(&json!(a)).is_some());
        assert_ne!(a, new_message_id());
    }

    #[test]
    fn unknown_attachment_fields_survive_a_round_trip() {
        let mut att = attachment();
        att["pt_sha256"] = json!("ab");
        att["thumbhash"] = json!("CC");
        let v = json!({"v":1,"t":"msg","id":ID,"ts":1,"text":"","mentions":[],"att":[att]});
        let p = parse_payload(&v).unwrap();
        assert_eq!(p.to_value(), v);
        let PayloadBody::Msg { att, .. } = &p.body else {
            unreachable!()
        };
        assert_eq!(att[0].extra.len(), 2);
    }

    #[test]
    fn serde_goes_through_the_validator() {
        let p: Payload =
            serde_json::from_value(json!({"v":1,"t":"del","id":ID,"ts":3,"target":ID2})).unwrap();
        assert_eq!(p.target(), ID2);
        assert!(
            serde_json::from_value::<Payload>(json!({"v":1,"t":"del","id":ID,"ts":3})).is_err()
        );
    }
}
