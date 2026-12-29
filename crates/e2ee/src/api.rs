//! Contract 4.2: the delivery service endpoints the engine uses (`/e2ee/*`),
//! behind a trait so tests inject a fake and a relay or the chain can
//! replace 6529.io later (C9). Shapes and routes are the web's
//! (`lib/e2ee/api-types.ts`, `lib/e2ee/api-client.ts`).

use crate::records::{DeviceGrant, E2EE_CIPHERSUITE_AES128, NotifyHint};
use client_core::api::{ApiError as CoreError, HttpApi, encode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt;
use std::sync::Arc;

/// A REST failure. `status` 0 means no HTTP answer: the outcome of a write
/// is then unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    /// The structured code (`E2EE_EPOCH_CONFLICT` and the like), if any.
    pub code: Option<String>,
    /// The epoch hint of an epoch conflict.
    pub current_epoch: Option<u64>,
    pub message: String,
}

impl ApiError {
    pub fn new(status: u16, code: Option<&str>, message: &str) -> ApiError {
        ApiError {
            status,
            code: code.map(str::to_string),
            current_epoch: None,
            message: message.to_string(),
        }
    }

    /// No answer, a server error or rate limiting: try again later.
    pub fn is_networkish(&self) -> bool {
        self.status == 0 || self.status >= 500 || self.status == 429
    }

    pub fn code_is(&self, code: &str) -> bool {
        self.code.as_deref() == Some(code)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.code {
            Some(c) => write!(f, "HTTP {} {c}", self.status),
            None => write!(f, "HTTP {}: {}", self.status, self.message),
        }
    }
}

impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiRevocation {
    pub revoker_device_key: String,
    pub revoked_at: i64,
    pub signature: String,
}

/// A device record (`ApiE2eeDevice`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDevice {
    pub device_key: String,
    pub profile_id: String,
    pub grant: DeviceGrant,
    pub grant_id: String,
    pub wallet_signature: String,
    #[serde(default)]
    pub verified_via: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub last_seen_at: Option<i64>,
    /// Milliseconds.
    #[serde(default)]
    pub revoked_at: Option<i64>,
    #[serde(default)]
    pub revocation: Option<ApiRevocation>,
    /// The exact message a combined grant signed: a SIWE sign-in message
    /// (NC8) or an app grant's typed data as JSON.
    #[serde(default)]
    pub grant_message: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPackageStatus {
    pub device_key: String,
    pub one_time_available: u64,
    pub last_resort_expires_at: Option<i64>,
}

/// `GET /e2ee/me`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiMe {
    pub profile_id: String,
    pub devices: Vec<ApiDevice>,
    #[serde(default)]
    pub key_packages: Vec<KeyPackageStatus>,
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub attachments_enabled: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPackageUpload {
    pub data: String,
    pub last_resort: bool,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimTarget {
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_keys: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedKeyPackage {
    pub device: ApiDevice,
    pub key_package: String,
    #[serde(default)]
    pub last_resort: bool,
}

/// `OK`, `POLICY`, `BLOCKED` or `NO_DEVICES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyStatus {
    Ok,
    Policy,
    Blocked,
    NoDevices,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimResult {
    pub profile_id: String,
    pub status: PolicyStatus,
    #[serde(default)]
    pub key_packages: Vec<ClaimedKeyPackage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityItem {
    pub profile_id: String,
    pub status: PolicyStatus,
    #[serde(default)]
    pub active_devices: u32,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterDevice {
    pub device_key: String,
    pub profile_id: String,
    pub joined_epoch: u64,
}

/// A group as the delivery service sees it (`ApiE2eeGroup`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiGroup {
    pub group: String,
    pub epoch: u64,
    pub commit_key: String,
    pub last_seq: u64,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
    pub roster: Vec<RosterDevice>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WelcomeUpload {
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratchet_tree: Option<String>,
    pub targets: Vec<String>,
}

/// `commit` or `proposal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Commit,
    Proposal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitEntryRequest {
    pub kind: EntryKind,
    pub epoch: u64,
    pub data: String,
    pub entry_hash: String,
    pub epoch_commitment: String,
    pub next_commit_key: String,
    pub signature: String,
    pub sender_device_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roster_add: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roster_remove: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome: Option<WelcomeUpload>,
}

/// `entry` (a commit or proposal) or `message`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogItemType {
    Entry,
    Message,
}

/// One item of a group's log, in seq order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogItem {
    pub seq: u64,
    #[serde(rename = "type")]
    pub kind_of: LogItemType,
    pub epoch: u64,
    pub kind: Option<EntryKind>,
    pub data: String,
    pub entry_hash: Option<String>,
    pub epoch_commitment: Option<String>,
    pub next_commit_key: Option<String>,
    pub signature: Option<String>,
    #[serde(default)]
    pub roster_add: Vec<String>,
    #[serde(default)]
    pub roster_remove: Vec<String>,
    pub epoch_fp: Option<String>,
    pub created_at: i64,
}

impl LogItem {
    /// The fields the MLS device reads (it unwraps with wrapE_n / wrapM_n).
    pub fn device_json(&self) -> Value {
        json!({
            "seq": self.seq,
            "type": self.kind_of,
            "epoch": self.epoch,
            "kind": self.kind,
            "data": self.data,
            "entry_hash": self.entry_hash,
            "epoch_commitment": self.epoch_commitment,
            "next_commit_key": self.next_commit_key,
            "signature": self.signature,
            "epoch_fp": self.epoch_fp,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogPage {
    pub items: Vec<LogItem>,
    pub next_after_seq: Option<u64>,
    pub group: ApiGroup,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageRequest {
    pub epoch: u64,
    pub data: String,
    pub epoch_fp: String,
    pub sender_device_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notify: Vec<NotifyHint>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageResponse {
    pub seq: u64,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterRepairRequest {
    pub epoch: u64,
    pub device_keys: Vec<String>,
    pub requester_device_key: String,
    pub signature: String,
}

/// A pending Welcome in this device's inbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiWelcome {
    pub id: String,
    pub group: String,
    pub epoch: u64,
    pub data: String,
    pub ratchet_tree: Option<String>,
    pub added_by_profile_id: String,
    pub added_by_device_key: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGroup {
    pub group: String,
    pub epoch: u64,
    pub last_seq: u64,
    #[serde(default)]
    pub joined_epoch: u64,
    #[serde(default)]
    pub updated_at: i64,
}

/// `POST e2ee/blobs`: room for one encrypted attachment in a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateBlobRequest {
    pub group: String,
    pub uploader_device_key: String,
    /// Ciphertext bytes.
    pub size: u64,
    pub chunk_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBlob {
    pub blob_id: String,
    pub group: String,
    pub size: u64,
    pub chunk_count: u64,
    pub complete: bool,
    #[serde(default)]
    pub created_at: i64,
}

/// One ciphertext chunk, base64.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobChunk {
    pub data: String,
}

impl fmt::Debug for BlobChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobChunk")
            .field("len", &self.data.len())
            .finish()
    }
}

/// Every `/e2ee/*` endpoint the engine uses (contract 4.2). Reports are not
/// part of the native engine yet.
pub trait E2eeApi: Send {
    fn get_me(&self) -> ApiResult<ApiMe>;
    /// Registers an MLS key with an EIP-712 `MlsDeviceGrant` (the web's
    /// separate grant prompt; the native engine registers through
    /// [`E2eeApi::register_login_grant_device`]).
    fn register_device(&self, body: &Value) -> ApiResult<ApiDevice>;
    /// Registers (or renews) the MLS key a combined grant also granted.
    fn register_login_grant_device(
        &self,
        grant_id: &str,
        label: &str,
        platform: &str,
    ) -> ApiResult<ApiDevice>;
    fn get_device(&self, device_key: &str) -> ApiResult<ApiDevice>;
    /// The profile's devices that can join groups on `suite`.
    fn get_profile_devices(&self, profile_id: &str, suite: u16) -> ApiResult<Vec<ApiDevice>>;
    fn revoke_device(&self, device_key: &str, body: &ApiRevocation) -> ApiResult<ApiDevice>;
    fn rename_device(&self, device_key: &str, label: &str) -> ApiResult<ApiDevice>;
    fn upload_key_packages(
        &self,
        device_key: &str,
        packages: &[KeyPackageUpload],
    ) -> ApiResult<KeyPackageStatus>;
    /// KeyPackages on `suite` (the group's) of devices that can join it.
    fn claim_key_packages(
        &self,
        targets: &[ClaimTarget],
        group: Option<&str>,
        claimer_device_key: &str,
        suite: u16,
    ) -> ApiResult<Vec<ClaimResult>>;
    fn check_eligibility(
        &self,
        profile_ids: &[String],
        suite: u16,
    ) -> ApiResult<Vec<EligibilityItem>>;
    fn create_group(&self, group: &str, commit_key: &str, creator: &str) -> ApiResult<ApiGroup>;
    fn get_group(&self, group: &str, device_key: &str) -> ApiResult<ApiGroup>;
    fn submit_entry(&self, group: &str, body: &SubmitEntryRequest) -> ApiResult<LogItem>;
    fn get_log(
        &self,
        group: &str,
        device_key: &str,
        after_seq: u64,
        limit: u32,
    ) -> ApiResult<LogPage>;
    fn send_message(
        &self,
        group: &str,
        body: &SendMessageRequest,
    ) -> ApiResult<SendMessageResponse>;
    fn repair_roster(&self, group: &str, body: &RosterRepairRequest) -> ApiResult<ApiGroup>;
    fn get_welcomes(&self, device_key: &str) -> ApiResult<Vec<ApiWelcome>>;
    fn ack_welcome(&self, device_key: &str, welcome_id: &str) -> ApiResult<()>;
    fn get_device_groups(&self, device_key: &str) -> ApiResult<Vec<DeviceGroup>>;
    /// Encrypted attachments (contract 6): create, upload each chunk,
    /// complete; members read chunks by index.
    fn create_blob(&self, body: &CreateBlobRequest) -> ApiResult<ApiBlob>;
    fn put_blob_chunk(&self, blob_id: &str, index: u64, body: &BlobChunk) -> ApiResult<()>;
    fn complete_blob(&self, blob_id: &str) -> ApiResult<ApiBlob>;
    fn get_blob_chunk(&self, blob_id: &str, index: u64, device_key: &str) -> ApiResult<BlobChunk>;
}

/// The engine's client over today's 6529.io HTTPS API (`client-core`).
#[derive(Clone)]
pub struct HttpE2eeApi {
    http: Arc<HttpApi>,
}

impl fmt::Debug for HttpE2eeApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpE2eeApi").finish_non_exhaustive()
    }
}

/// Reads a structured E2EE error body: `{code, current_epoch}`. Anything
/// else in the body is dropped (it can echo request content).
fn from_core(e: CoreError) -> ApiError {
    match e {
        CoreError::Http { status, body } => {
            let parsed: Option<Value> = serde_json::from_str(&body).ok();
            let code = parsed
                .as_ref()
                .and_then(|v| v.get("code"))
                .and_then(Value::as_str)
                .filter(|c| {
                    c.starts_with("E2EE_")
                        && c.len() <= 85
                        && c.bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                })
                .map(str::to_string);
            let current_epoch = parsed
                .as_ref()
                .and_then(|v| v.get("current_epoch"))
                .and_then(Value::as_u64);
            ApiError {
                status,
                code,
                current_epoch,
                message: format!("E2EE request failed (HTTP {status})"),
            }
        }
        CoreError::Network(_) => ApiError::new(0, None, "E2EE request failed (no answer)"),
        CoreError::AccountChanged => ApiError::new(0, None, "E2EE account changed"),
        CoreError::Decode(_) => ApiError::new(0, None, "E2EE request failed (unreadable answer)"),
    }
}

fn parse<T: DeserializeOwned>(v: Value) -> ApiResult<T> {
    serde_json::from_value(v).map_err(|e| ApiError::new(0, None, &format!("E2EE response: {e}")))
}

fn body<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

impl HttpE2eeApi {
    pub fn new(http: Arc<HttpApi>) -> HttpE2eeApi {
        HttpE2eeApi { http }
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> ApiResult<T> {
        parse(
            self.http
                .get_json(&format!("/{path}"), true)
                .map_err(from_core)?,
        )
    }

    fn post<T: DeserializeOwned>(&self, path: &str, b: &Value) -> ApiResult<T> {
        parse(
            self.http
                .post(&format!("/{path}"), b, true)
                .map_err(from_core)?,
        )
    }

    pub(crate) fn raw_get(&self, path: &str) -> ApiResult<Value> {
        self.http
            .get_json(&format!("/{path}"), true)
            .map_err(from_core)
    }

    pub(crate) fn raw_post(&self, path: &str, b: &Value) -> ApiResult<Value> {
        self.http
            .post(&format!("/{path}"), b, true)
            .map_err(from_core)
    }

    fn put(&self, path: &str, b: &Value) -> ApiResult<Value> {
        self.http
            .put(&format!("/{path}"), b, true)
            .map_err(from_core)
    }

    pub(crate) fn raw_delete(&self, path: &str) -> ApiResult<Value> {
        self.http
            .delete_empty(&format!("/{path}"), true)
            .map_err(from_core)
    }
}

impl E2eeApi for HttpE2eeApi {
    fn get_me(&self) -> ApiResult<ApiMe> {
        self.get("e2ee/me")
    }

    fn register_device(&self, b: &Value) -> ApiResult<ApiDevice> {
        self.post("e2ee/devices", b)
    }

    fn register_login_grant_device(
        &self,
        grant_id: &str,
        label: &str,
        platform: &str,
    ) -> ApiResult<ApiDevice> {
        self.post(
            "e2ee/devices/login-grant",
            &json!({ "grant_id": grant_id, "label": label, "platform": platform }),
        )
    }

    fn get_device(&self, device_key: &str) -> ApiResult<ApiDevice> {
        self.get(&format!("e2ee/devices/{}", encode(device_key)))
    }

    fn get_profile_devices(&self, profile_id: &str, suite: u16) -> ApiResult<Vec<ApiDevice>> {
        self.get(&profile_devices_path(profile_id, suite))
    }

    fn revoke_device(&self, device_key: &str, b: &ApiRevocation) -> ApiResult<ApiDevice> {
        self.post(
            &format!("e2ee/devices/{}/revoke", encode(device_key)),
            &body(b),
        )
    }

    fn rename_device(&self, device_key: &str, label: &str) -> ApiResult<ApiDevice> {
        self.post(
            &format!("e2ee/devices/{}/label", encode(device_key)),
            &json!({ "label": label }),
        )
    }

    fn upload_key_packages(
        &self,
        device_key: &str,
        packages: &[KeyPackageUpload],
    ) -> ApiResult<KeyPackageStatus> {
        self.post(
            &format!("e2ee/devices/{}/key-packages", encode(device_key)),
            &json!({ "key_packages": packages }),
        )
    }

    fn claim_key_packages(
        &self,
        targets: &[ClaimTarget],
        group: Option<&str>,
        claimer_device_key: &str,
        suite: u16,
    ) -> ApiResult<Vec<ClaimResult>> {
        let mut b = json!({ "targets": targets, "claimer_device_key": claimer_device_key });
        if let Some(g) = group {
            b["group"] = json!(g);
        }
        with_suite(&mut b, suite);
        let v: Value = self.post("e2ee/key-packages/claim", &b)?;
        parse(v.get("results").cloned().unwrap_or(Value::Null))
    }

    fn check_eligibility(
        &self,
        profile_ids: &[String],
        suite: u16,
    ) -> ApiResult<Vec<EligibilityItem>> {
        let mut b = json!({ "profile_ids": profile_ids });
        with_suite(&mut b, suite);
        let v: Value = self.post("e2ee/eligibility", &b)?;
        parse(v.get("results").cloned().unwrap_or(Value::Null))
    }

    fn create_group(&self, group: &str, commit_key: &str, creator: &str) -> ApiResult<ApiGroup> {
        self.post(
            "e2ee/groups",
            &json!({ "group": group, "commit_key": commit_key, "creator_device_key": creator }),
        )
    }

    fn get_group(&self, group: &str, device_key: &str) -> ApiResult<ApiGroup> {
        self.get(&format!(
            "e2ee/groups/{}?device_key={}",
            encode(group),
            encode(device_key)
        ))
    }

    fn submit_entry(&self, group: &str, b: &SubmitEntryRequest) -> ApiResult<LogItem> {
        self.post(&format!("e2ee/groups/{}/entries", encode(group)), &body(b))
    }

    fn get_log(
        &self,
        group: &str,
        device_key: &str,
        after_seq: u64,
        limit: u32,
    ) -> ApiResult<LogPage> {
        self.get(&format!(
            "e2ee/groups/{}/log?device_key={}&after_seq={after_seq}&limit={limit}",
            encode(group),
            encode(device_key)
        ))
    }

    fn send_message(&self, group: &str, b: &SendMessageRequest) -> ApiResult<SendMessageResponse> {
        self.post(&format!("e2ee/groups/{}/messages", encode(group)), &body(b))
    }

    fn repair_roster(&self, group: &str, b: &RosterRepairRequest) -> ApiResult<ApiGroup> {
        self.post(&format!("e2ee/groups/{}/roster", encode(group)), &body(b))
    }

    fn get_welcomes(&self, device_key: &str) -> ApiResult<Vec<ApiWelcome>> {
        self.get(&format!("e2ee/devices/{}/welcomes", encode(device_key)))
    }

    fn ack_welcome(&self, device_key: &str, welcome_id: &str) -> ApiResult<()> {
        let _: Value = self.post(
            &format!(
                "e2ee/devices/{}/welcomes/{}/ack",
                encode(device_key),
                encode(welcome_id)
            ),
            &json!({}),
        )?;
        Ok(())
    }

    fn get_device_groups(&self, device_key: &str) -> ApiResult<Vec<DeviceGroup>> {
        self.get(&format!("e2ee/devices/{}/groups", encode(device_key)))
    }

    fn create_blob(&self, b: &CreateBlobRequest) -> ApiResult<ApiBlob> {
        self.post("e2ee/blobs", &body(b))
    }

    fn put_blob_chunk(&self, blob_id: &str, index: u64, b: &BlobChunk) -> ApiResult<()> {
        self.put(
            &format!("e2ee/blobs/{}/chunks/{index}", encode(blob_id)),
            &body(b),
        )
        .map(|_| ())
    }

    fn complete_blob(&self, blob_id: &str) -> ApiResult<ApiBlob> {
        self.post(
            &format!("e2ee/blobs/{}/complete", encode(blob_id)),
            &Value::Object(Default::default()),
        )
    }

    fn get_blob_chunk(&self, blob_id: &str, index: u64, device_key: &str) -> ApiResult<BlobChunk> {
        self.get(&format!(
            "e2ee/blobs/{}/chunks/{index}?device_key={}",
            encode(blob_id),
            encode(device_key)
        ))
    }
}

// D172: the suite goes on every call that takes it (listings, claims,
// eligibility), except 0x004F. A server without 0x004E refuses the field,
// and every server reads it as absent there: 0x004F for listings and
// eligibility, the claimer's suite (0x004F for a version-1 grant) for claims.
fn with_suite(body: &mut Value, suite: u16) {
    if suite != E2EE_CIPHERSUITE_AES128 {
        body["ciphersuite"] = json!(suite);
    }
}

fn profile_devices_path(profile_id: &str, suite: u16) -> String {
    let path = format!("e2ee/profiles/{}/devices", encode(profile_id));
    if suite == E2EE_CIPHERSUITE_AES128 {
        path
    } else {
        format!("{path}?ciphersuite={suite}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suite_is_sent_except_0x004f() {
        let mut b = json!({ "profile_ids": ["p"] });
        with_suite(&mut b, E2EE_CIPHERSUITE_AES128);
        assert_eq!(b, json!({ "profile_ids": ["p"] }));
        with_suite(&mut b, 0x004e);
        assert_eq!(b, json!({ "profile_ids": ["p"], "ciphersuite": 78 }));
        assert_eq!(
            profile_devices_path("a b", 0x004f),
            "e2ee/profiles/a%20b/devices"
        );
        assert_eq!(
            profile_devices_path("p", 0x004e),
            "e2ee/profiles/p/devices?ciphersuite=78"
        );
    }

    #[test]
    fn error_bodies_keep_only_the_structured_code_and_epoch() {
        let e = from_core(CoreError::Http {
            status: 409,
            body: r#"{"code":"E2EE_EPOCH_CONFLICT","current_epoch":12,"echo":"secret"}"#.into(),
        });
        assert_eq!(e.code.as_deref(), Some("E2EE_EPOCH_CONFLICT"));
        assert_eq!(e.current_epoch, Some(12));
        assert!(!e.to_string().contains("secret") && !e.message.contains("secret"));
        let e = from_core(CoreError::Http {
            status: 401,
            body: r#"{"code":"Bearer abc"}"#.into(),
        });
        assert_eq!(e.code, None);
        assert!(from_core(CoreError::Network("x".into())).is_networkish());
        assert!(ApiError::new(503, None, "").is_networkish());
        assert!(ApiError::new(429, None, "").is_networkish());
        assert!(!ApiError::new(409, None, "").is_networkish());
    }

    #[test]
    fn log_items_read_the_servers_shape() {
        let item: LogItem = serde_json::from_value(json!({
            "seq": 3, "type": "entry", "epoch": 1, "kind": "commit", "data": "AA==",
            "entry_hash": "0x01", "epoch_commitment": "0x02", "next_commit_key": "0x03",
            "signature": "0x04", "roster_add": ["0xaa"], "roster_remove": [],
            "epoch_fp": null, "created_at": 5
        }))
        .unwrap();
        assert_eq!(item.kind, Some(EntryKind::Commit));
        assert_eq!(item.device_json()["type"], "entry");
        let message: LogItem = serde_json::from_value(json!({
            "seq": 4, "type": "message", "epoch": 1, "kind": null, "data": "AA==",
            "entry_hash": null, "epoch_commitment": null, "next_commit_key": null,
            "signature": null, "roster_add": [], "roster_remove": [],
            "epoch_fp": "abcd", "created_at": 6
        }))
        .unwrap();
        assert_eq!(message.kind_of, LogItemType::Message);
        assert_eq!(message.device_json()["kind"], Value::Null);
    }
}
