//! The API adapter: today's 6529.io HTTP API behind a trait, so the chain,
//! relays and peers can replace it later (C9). Only interface shapes come
//! from today's API; nothing else in the core depends on it.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;
pub mod mobile_reply;
pub mod native_reader;

/// Which deployment. The CLI only ever uses staging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    Staging,
    Production,
}

impl Environment {
    pub fn api_base(self) -> &'static str {
        match self {
            Environment::Staging => "https://api.staging.6529.io/api",
            Environment::Production => "https://api.6529.io/api",
        }
    }
}

/// An API failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    /// A queued write belongs to a different sign-in.
    AccountChanged,
    /// The server answered with an error status.
    Http { status: u16, body: String },
    /// No answer: connection, TLS or timeout.
    Network(String),
    /// An answer this client could not read.
    Decode(String),
}

impl ApiError {
    /// Whether retrying the same request may succeed.
    pub fn retryable(&self) -> bool {
        match self {
            ApiError::Network(_) => true,
            ApiError::Http { status, .. } => *status == 429 || *status >= 500,
            ApiError::Decode(_) | ApiError::AccountChanged => false,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Error bodies can echo request content; keep them short.
            ApiError::Http { status, body } => {
                write!(
                    f,
                    "HTTP {status}: {}",
                    body.chars().take(200).collect::<String>()
                )
            }
            ApiError::Network(e) => write!(f, "network: {e}"),
            ApiError::Decode(e) => write!(f, "decode: {e}"),
            ApiError::AccountChanged => write!(f, "sign in with the account that queued this post"),
        }
    }
}

impl std::error::Error for ApiError {}

/// A media item of a drop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRef {
    pub url: String,
    pub mime_type: String,
}

/// A drop as the store keeps it: the fields the core indexes, and the
/// server's JSON as received (wire format versioned by the API).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropRecord {
    pub id: String,
    pub wave_id: String,
    pub serial_no: i64,
    pub created_at: i64,
    pub updated_at: Option<i64>,
    pub author: Option<String>,
    pub content: String,
    pub media: Vec<MediaRef>,
    pub is_signed: bool,
    /// Present only on the create response and its creation frame.
    pub client_drop_id: Option<String>,
    pub json: String,
}

fn media_of(v: &serde_json::Value) -> Vec<MediaRef> {
    v.as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|m| {
                    Some(MediaRef {
                        url: m.get("url")?.as_str()?.to_string(),
                        mime_type: m
                            .get("mime_type")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

impl DropRecord {
    /// Reads a drop from the API (v2 compact or v1 with parts).
    pub fn from_api(wave_id: &str, v: &serde_json::Value) -> Result<DropRecord, ApiError> {
        let bad = |what: &str| ApiError::Decode(format!("drop without {what}"));
        let id = v
            .get("id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| bad("id"))?;
        let serial_no = v
            .get("serial_no")
            .and_then(|x| x.as_i64())
            .ok_or_else(|| bad("serial_no"))?;
        let created_at = v
            .get("created_at")
            .and_then(|x| x.as_i64())
            .ok_or_else(|| bad("created_at"))?;
        let wave = v
            .get("wave_id")
            .or_else(|| v.get("wave").and_then(|w| w.get("id")))
            .and_then(|x| x.as_str())
            .unwrap_or(wave_id);
        let (content, media) = match v.get("parts").and_then(|p| p.as_array()) {
            Some(parts) => (
                parts
                    .iter()
                    .filter_map(|p| p.get("content").and_then(|c| c.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n"),
                parts
                    .iter()
                    .flat_map(|p| media_of(p.get("media").unwrap_or(&serde_json::Value::Null)))
                    .collect(),
            ),
            None => (
                v.get("content")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                media_of(v.get("media").unwrap_or(&serde_json::Value::Null)),
            ),
        };
        Ok(DropRecord {
            id: id.to_string(),
            wave_id: wave.to_string(),
            serial_no,
            created_at,
            updated_at: v.get("updated_at").and_then(|x| x.as_i64()),
            author: v
                .get("author")
                .and_then(|a| a.get("handle"))
                .and_then(|h| h.as_str())
                .map(str::to_string),
            content,
            media,
            is_signed: v
                .get("is_signed")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            client_drop_id: v
                .get("client_drop_id")
                .and_then(|x| x.as_str())
                .map(str::to_ascii_lowercase),
            json: v.to_string(),
        })
    }
}

/// Which page of a wave's timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// The newest drops.
    Newest { limit: u32 },
    /// Drops with a lower serial than `serial`.
    Older { serial: i64, limit: u32 },
    /// Drops with a higher serial than `serial`.
    Newer { serial: i64, limit: u32 },
}

/// The sign-in challenge.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Nonce {
    pub signable_message: String,
    pub server_signature: String,
}

/// A desktop session. The tokens are secrets: kept in memory only.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Session {
    pub address: String,
    pub access_token: String,
    pub native_refresh_token: Option<String>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// A wave in a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaveSummary {
    pub id: String,
    pub name: String,
    pub drops: Option<i64>,
}

/// What the core needs from a server. Today: 6529.io's HTTP API.
pub trait Api: Send + Sync {
    /// The most-subscribed public waves.
    fn waves(&self, limit: u32) -> Result<Vec<WaveSummary>, ApiError> {
        let _ = limit;
        Ok(Vec::new())
    }
    fn wave_drops(&self, wave_id: &str, page: Page) -> Result<Vec<DropRecord>, ApiError>;
    /// Creates a drop; the request is the exact JSON body to send.
    fn create_drop(&self, request: &serde_json::Value) -> Result<DropRecord, ApiError>;
    /// A stable, non-secret account identifier for queued writes. The default
    /// is for fixed, account-independent adapters. A switchable adapter must
    /// also check the account when it selects credentials for the request.
    fn posting_account(&self) -> Option<String> {
        None
    }
    fn create_drop_for(
        &self,
        account: Option<&str>,
        request: &serde_json::Value,
    ) -> Result<DropRecord, ApiError> {
        if self.posting_account().as_deref() != account {
            return Err(ApiError::AccountChanged);
        }
        self.create_drop(request)
    }
    /// One drop by id (to resolve a `DROP_UPDATE_REF`).
    fn drop_by_id(&self, drop_id: &str) -> Result<DropRecord, ApiError> {
        let _ = drop_id;
        Err(ApiError::Decode(
            "drop_by_id is not supported by this adapter".into(),
        ))
    }
    /// The drop's signed events and grants (`ApiDropSignedEvents`).
    fn signed_events(&self, drop_id: &str) -> Result<serde_json::Value, ApiError>;
    fn session_nonce(&self, address: &str) -> Result<Nonce, ApiError>;
    fn session_login(
        &self,
        address: &str,
        nonce: &Nonce,
        signature: &str,
    ) -> Result<Session, ApiError>;
    /// Renews a desktop session with its refresh token
    /// (`POST /auth/session-refresh`); `request_id` lets a lost answer be
    /// recovered with the same request.
    fn session_refresh(
        &self,
        address: &str,
        refresh_token: &str,
        request_id: &str,
    ) -> Result<Session, ApiError> {
        let _ = (address, refresh_token, request_id);
        Err(ApiError::Decode(
            "session_refresh is not supported by this adapter".into(),
        ))
    }
}

/// The HTTPS adapter for 6529.io.
pub struct HttpApi {
    staging_native_client: bool,
    agent: ureq::Agent,
    base: String,
    /// The staging gate header (`x-6529-auth`), from the environment only.
    gate: Option<String>,
    /// The loopback origin a desktop session is bound to.
    origin: String,
    token: Mutex<Option<String>>,
    reader_epoch: Mutex<std::sync::Arc<()>>,
    #[cfg(test)]
    reader_response: Option<fn(&str) -> Vec<u8>>,
}

impl fmt::Debug for HttpApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpApi")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl HttpApi {
    fn request_session_login(
        &self,
        address: &str,
        nonce: &Nonce,
        signature: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let body = serde_json::json!({
            "client_type": self.session_client(),
            "server_signature": nonce.server_signature,
            "client_signature": signature,
            "client_address": address,
        });
        let v = self.post("/auth/session-login", &body, false)?;
        Ok(v)
    }
    fn begin_native_login(
        &self,
        address: &str,
        nonce: &Nonce,
        signature: &str,
    ) -> Result<mobile_reply::NativeReply, ApiError> {
        if !self.staging_native_client {
            return Err(ApiError::Decode("Native staging only".to_owned()));
        }
        let value = self.request_session_login(address, nonce, signature)?;
        mobile_reply::NativeReply::parse(self, address, value)
    }
    fn request_session_refresh(
        &self,
        address: &str,
        refresh_token: &str,
        request_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let body = serde_json::json!({
            "client_type": self.session_client(),
            "client_address": address,
            "native_refresh_token": refresh_token,
            "refresh_request_id": request_id,
        });
        let v = self.post("/auth/session-refresh", &body, false)?;
        Ok(v)
    }
    fn begin_native_refresh(
        &self,
        address: &str,
        refresh_token: &str,
        request_id: &str,
    ) -> Result<mobile_reply::NativeReply, ApiError> {
        if !self.staging_native_client {
            return Err(ApiError::Decode("Native staging only".to_owned()));
        }
        let value = self.request_session_refresh(address, refresh_token, request_id)?;
        mobile_reply::NativeReply::parse(self, address, value)
    }

    /// The app account coordinator uses this for the normal session calls.
    /// Neither the deployment nor the client type comes from web content.
    pub fn staging_native(gate: Option<String>) -> Self {
        let mut api = Self::new(Environment::Staging, gate, "https://staging.6529.io");
        api.agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .max_redirects(0)
            .http_status_as_error(false)
            .user_agent(concat!("6529-client/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        api.staging_native_client = true;
        api
    }

    fn session_client(&self) -> &'static str {
        if self.staging_native_client {
            "native"
        } else {
            "desktop"
        }
    }

    fn accept_mobile_reply(
        &self,
        value: &serde_json::Value,
        address: &str,
    ) -> Result<(), ApiError> {
        if !self.staging_native_client {
            return Ok(());
        }
        let same = value
            .get("address")
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.is_empty() && v.eq_ignore_ascii_case(address));
        let direct = value.get("role").is_some_and(|v| v.is_null());
        let mobile = value.get("client_type").and_then(|v| v.as_str()) == Some("native");
        if !(same && direct && mobile) {
            return Err(ApiError::Decode(
                "Direct mobile session required".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn new(env: Environment, gate: Option<String>, origin: &str) -> HttpApi {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .user_agent(concat!("6529-client/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        HttpApi {
            agent,
            base: env.api_base().into(),
            staging_native_client: false,
            gate,
            origin: origin.into(),
            token: Mutex::new(None),
            reader_epoch: Mutex::new(std::sync::Arc::new(())),
            #[cfg(test)]
            reader_response: None,
        }
    }

    /// Uses `token` as the bearer token from now on (memory only).
    pub fn set_token(&self, token: Option<String>) {
        if let Ok(mut t) = self.token.lock() {
            self.revoke_reader();
            *t = token;
        }
    }

    // Scope the local queue to this deployment, wallet and role. An opaque
    // token can only resume its own writes. Never persist the token itself.
    fn account_key(&self, token: Option<&str>) -> String {
        use client_codec::{hex, sanctions::sha256};
        let key = match token {
            None => serde_json::json!([self.base, "anonymous"]),
            Some(t) => match crate::session::claims(t) {
                Some(c) if c.sub.as_ref().is_some_and(|s| !s.is_empty()) => {
                    serde_json::json!([
                        self.base,
                        "wallet",
                        c.sub.unwrap_or_default().to_lowercase(),
                        c.role.unwrap_or_default().to_lowercase()
                    ])
                }
                _ => serde_json::json!([self.base, "opaque", hex::encode(&sha256(t.as_bytes()))]),
            },
        };
        hex::encode(&sha256(key.to_string().as_bytes()))
    }

    /// Use the same token snapshot for the account check and the HTTP request.
    pub fn write_drop_for(
        &self,
        account: Option<&str>,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        let token = self
            .token
            .lock()
            .map_err(|_| ApiError::AccountChanged)?
            .clone();
        if Some(self.account_key(token.as_deref()).as_str()) != account {
            return Err(ApiError::AccountChanged);
        }
        let url = format!("{}{}", self.base, path);
        let req = match method {
            "POST" => self.agent.post(&url),
            "DELETE" => self.agent.delete(&url).force_send_body(),
            _ => return Err(ApiError::Decode("unsupported drop method".into())),
        };
        let mut req = self.headers(req, false);
        if let Some(t) = token {
            req = req.header("authorization", &format!("Bearer {t}"));
        }
        Self::read(
            req.header("content-type", "application/json")
                .send(body.to_string()),
        )
    }

    fn headers<B>(&self, mut req: ureq::RequestBuilder<B>, auth: bool) -> ureq::RequestBuilder<B> {
        req = req
            .header("accept", "application/json")
            .header("origin", &self.origin);
        if let Some(g) = &self.gate {
            req = req.header("x-6529-auth", g);
        }
        if auth && let Some(t) = self.token.lock().ok().and_then(|t| t.clone()) {
            req = req.header("authorization", &format!("Bearer {t}"));
        }
        req
    }

    fn read(
        resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut resp = resp.map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| ApiError::Network(e.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(ApiError::Http { status, body });
        }
        if body.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&body).map_err(|e| ApiError::Decode(e.to_string()))
    }

    /// GET `path` (under the API base), with the token when `auth`.
    pub fn get(&self, path: &str, auth: bool) -> Result<serde_json::Value, ApiError> {
        let url = format!("{}{}", self.base, path);
        Self::read(self.headers(self.agent.get(&url), auth).call())
    }

    /// GET `path` (under the API base, with its query), with the token when `auth`.
    pub fn get_json(&self, path: &str, auth: bool) -> Result<serde_json::Value, ApiError> {
        self.get(path, auth)
    }

    /// PUT a JSON body to `path`, with the token when `auth`.
    pub fn put(
        &self,
        path: &str,
        body: &serde_json::Value,
        auth: bool,
    ) -> Result<serde_json::Value, ApiError> {
        let url = format!("{}{}", self.base, path);
        let text = serde_json::to_string(body).map_err(|e| ApiError::Decode(e.to_string()))?;
        Self::read(
            self.headers(self.agent.put(&url), auth)
                .header("content-type", "application/json")
                .send(text),
        )
    }

    /// DELETE `path` (under the API base) with a JSON body, as 6529.io's
    /// signed deletes and reaction removals send their device signature.
    pub fn delete(
        &self,
        path: &str,
        body: &serde_json::Value,
        auth: bool,
    ) -> Result<serde_json::Value, ApiError> {
        let url = format!("{}{}", self.base, path);
        let text = serde_json::to_string(body).map_err(|e| ApiError::Decode(e.to_string()))?;
        Self::read(
            self.headers(self.agent.delete(&url).force_send_body(), auth)
                .header("content-type", "application/json")
                .send(text),
        )
    }

    /// DELETE `path` without a body, with the token when `auth`.
    pub fn delete_empty(&self, path: &str, auth: bool) -> Result<serde_json::Value, ApiError> {
        let url = format!("{}{}", self.base, path);
        Self::read(self.headers(self.agent.delete(&url), auth).call())
    }

    /// POST a JSON body to `path` (under the API base), with the token when `auth`.
    pub fn post(
        &self,
        path: &str,
        body: &serde_json::Value,
        auth: bool,
    ) -> Result<serde_json::Value, ApiError> {
        let url = format!("{}{}", self.base, path);
        let text = serde_json::to_string(body).map_err(|e| ApiError::Decode(e.to_string()))?;
        Self::read(
            self.headers(self.agent.post(&url), auth)
                .header("content-type", "application/json")
                .send(text),
        )
    }
}

/// Percent-encodes a query or path component.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Api for HttpApi {
    fn waves(&self, limit: u32) -> Result<Vec<WaveSummary>, ApiError> {
        let v = self.get(
            &format!("/waves-overview?type=MOST_SUBSCRIBED&limit={limit}"),
            true,
        )?;
        let items = v
            .as_array()
            .ok_or_else(|| ApiError::Decode("waves".into()))?;
        Ok(items
            .iter()
            .filter_map(|w| {
                Some(WaveSummary {
                    id: w.get("id")?.as_str()?.to_string(),
                    name: w
                        .get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string(),
                    drops: w
                        .get("metrics")
                        .and_then(|m| m.get("drops_count"))
                        .and_then(|d| d.as_i64()),
                })
            })
            .collect())
    }

    fn wave_drops(&self, wave_id: &str, page: Page) -> Result<Vec<DropRecord>, ApiError> {
        let q = match page {
            Page::Newest { limit } => format!("limit={limit}"),
            Page::Older { serial, limit } => {
                format!("limit={limit}&serial_no_limit={serial}&search_strategy=FIND_OLDER")
            }
            Page::Newer { serial, limit } => {
                format!("limit={limit}&serial_no_limit={serial}&search_strategy=FIND_NEWER")
            }
        };
        let v = self.get(&format!("/v2/waves/{}/drops?{q}", encode(wave_id)), true)?;
        let drops = v
            .get("drops")
            .and_then(|d| d.as_array())
            .ok_or_else(|| ApiError::Decode("no drops".into()))?;
        drops
            .iter()
            .map(|d| DropRecord::from_api(wave_id, d))
            .collect()
    }

    fn posting_account(&self) -> Option<String> {
        let token = self.token.lock().ok()?;
        Some(self.account_key(token.as_deref()))
    }

    fn create_drop(&self, request: &serde_json::Value) -> Result<DropRecord, ApiError> {
        self.create_drop_for(self.posting_account().as_deref(), request)
    }

    fn create_drop_for(
        &self,
        account: Option<&str>,
        request: &serde_json::Value,
    ) -> Result<DropRecord, ApiError> {
        let wave = request
            .get("wave_id")
            .and_then(|w| w.as_str())
            .unwrap_or_default()
            .to_string();
        let v = self.write_drop_for(account, "POST", "/drops", request)?;
        DropRecord::from_api(&wave, &v)
    }

    fn drop_by_id(&self, drop_id: &str) -> Result<DropRecord, ApiError> {
        let v = self.get(&format!("/drops/{}", encode(drop_id)), true)?;
        let wave = v
            .get("wave")
            .and_then(|w| w.get("id"))
            .and_then(|w| w.as_str())
            .unwrap_or_default()
            .to_string();
        DropRecord::from_api(&wave, &v)
    }

    fn signed_events(&self, drop_id: &str) -> Result<serde_json::Value, ApiError> {
        self.get(&format!("/drops/{}/signed-events", encode(drop_id)), true)
    }

    fn session_nonce(&self, address: &str) -> Result<Nonce, ApiError> {
        let v = self.get(
            &format!(
                "/auth/session-nonce?signer_address={}&client_type={}&chain_id=1",
                encode(address),
                self.session_client()
            ),
            false,
        )?;
        serde_json::from_value(v).map_err(|e| ApiError::Decode(e.to_string()))
    }

    fn session_login(
        &self,
        address: &str,
        nonce: &Nonce,
        signature: &str,
    ) -> Result<Session, ApiError> {
        let v = self.request_session_login(address, nonce, signature)?;
        self.accept_mobile_reply(&v, address)?;
        serde_json::from_value(v).map_err(|e| ApiError::Decode(e.to_string()))
    }

    fn session_refresh(
        &self,
        address: &str,
        refresh_token: &str,
        request_id: &str,
    ) -> Result<Session, ApiError> {
        let v = self.request_session_refresh(address, refresh_token, request_id)?;
        self.accept_mobile_reply(&v, address)?;
        serde_json::from_value(v).map_err(|e| ApiError::Decode(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_write_rechecks_the_account_before_sending() {
        let mut api = HttpApi::new(Environment::Staging, None, "test");
        api.base = "http://127.0.0.1:0".into();
        api.set_token(Some("fixture-a".into()));
        let first = api.posting_account();
        api.set_token(Some("fixture-b".into()));
        for method in ["POST", "DELETE"] {
            assert_eq!(
                api.write_drop_for(first.as_deref(), method, "/drops", &serde_json::json!({})),
                Err(ApiError::AccountChanged)
            );
        }
    }

    #[test]
    fn reads_v2_and_v1_drops() {
        let v2 = serde_json::json!({"id": "d1", "serial_no": 7, "created_at": 1000, "updated_at": null,
            "author": {"handle": "punk6529"}, "content": "gm", "media": [{"url": "https://x/a.png", "mime_type": "image/png"}],
            "is_signed": true});
        let d = DropRecord::from_api("w", &v2).unwrap();
        assert_eq!(
            (d.serial_no, d.content.as_str(), d.author.as_deref()),
            (7, "gm", Some("punk6529"))
        );
        assert_eq!(d.media.len(), 1);
        assert!(d.is_signed);
        let v1 = serde_json::json!({"id": "d2", "serial_no": 8, "created_at": 2000, "wave": {"id": "w2"},
            "client_drop_id": "ABC", "parts": [{"content": "a", "media": []}, {"content": "b", "media": [{"url": "u"}]}]});
        let d = DropRecord::from_api("w", &v1).unwrap();
        assert_eq!(
            (
                d.wave_id.as_str(),
                d.content.as_str(),
                d.client_drop_id.as_deref()
            ),
            ("w2", "a\nb", Some("abc"))
        );
        assert!(DropRecord::from_api("w", &serde_json::json!({"id": "x"})).is_err());
    }

    #[test]
    fn retryable_errors() {
        assert!(ApiError::Network("reset".into()).retryable());
        assert!(
            ApiError::Http {
                status: 503,
                body: String::new()
            }
            .retryable()
        );
        assert!(
            ApiError::Http {
                status: 429,
                body: String::new()
            }
            .retryable()
        );
        assert!(
            !ApiError::Http {
                status: 409,
                body: String::new()
            }
            .retryable()
        );
        assert_eq!(encode("a b/c"), "a%20b%2Fc");
    }
}

#[cfg(test)]
mod staging_constructor_tests {
    use super::*;
    #[test]
    fn ordinary_api_is_still_desktop_and_mobile_is_only_staging() {
        let ordinary = HttpApi::new(Environment::Staging, None, "https://staging.6529.io");
        let mobile = HttpApi::staging_native(None);
        assert_eq!(ordinary.session_client(), "desktop");
        assert_eq!(mobile.session_client(), "native");
        assert_eq!(mobile.base, Environment::Staging.api_base());
        assert_eq!(mobile.origin, "https://staging.6529.io");
        let wallet = "sample";
        let direct = serde_json::json!({"address":wallet, "role":null, "client_type":"native"});
        assert!(mobile.accept_mobile_reply(&direct, wallet).is_ok());
        assert!(mobile.accept_mobile_reply(&direct, "another").is_err());
        for rejected in [
            serde_json::json!({"address":wallet,"role":"proxy","client_type":"native"}),
            serde_json::json!({"address":wallet,"role":null,"client_type":"desktop"}),
            serde_json::json!({"address":wallet,"client_type":"native"}),
            serde_json::Value::Null,
        ] {
            assert!(mobile.accept_mobile_reply(&rejected, wallet).is_err());
            assert!(ordinary.accept_mobile_reply(&rejected, wallet).is_ok());
        }
    }
}
