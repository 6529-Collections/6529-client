//! Pinners: where published content is kept (R17 §6, §11 `Pinner`).
//!
//! The uploader always computes the CID itself and compares it with each
//! pinner's answer before recording anything (R17 §3). A pinner that
//! reports another CID is unpinned, and the publish fails.
//!
//! Adapters:
//! - [`KuboRpc`]: a Kubo node's RPC API, on loopback only. It either adds
//!   the file with the R17 parameters (Kubo computes the CID) or imports the
//!   CAR built here (`dag/import`, pinning the root).
//! - [`PinningServiceApi`]: the IPFS Pinning Service API (`POST /pins` by
//!   CID, with origins). It works with any service that implements the spec.
//!   No service is configured or paid for here: tests run it against a local
//!   mock.
//!
//! Private content (encrypted media) is refused by every adapter unless it
//! is explicitly allowed for that pinner: ciphertext must never be announced
//! to the public DHT or handed to a third party by default (R17 §6, P37 §5.4).

use crate::ContentError;
use crate::build::DagParams;
use crate::cid::Cid;
use crate::http::{Agents, check_base, multipart_file};
use serde_json::{Value, json};
use std::time::Duration;

/// What a pinner is asked to keep.
#[derive(Clone, Copy, Debug)]
pub struct PinItem<'a> {
    /// The CID computed here.
    pub root: Cid,
    /// The file's bytes (for pinners that compute the CID themselves).
    pub file: &'a [u8],
    /// The CAR built here (for pinners that take blocks).
    pub car: &'a [u8],
    /// The DAG parameters `root` was built with.
    pub params: DagParams,
    pub name: Option<&'a str>,
    /// Encrypted media: never announced, never sent to a third party by
    /// default.
    pub private: bool,
}

/// A pinner's state for a pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinStatus {
    Pinned,
    Queued,
    Pinning,
    Failed,
}

impl PinStatus {
    fn parse(s: &str) -> Option<PinStatus> {
        Some(match s {
            "pinned" => PinStatus::Pinned,
            "queued" => PinStatus::Queued,
            "pinning" => PinStatus::Pinning,
            "failed" => PinStatus::Failed,
            _ => return None,
        })
    }
}

/// A pinner's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinReceipt {
    pub pinner: String,
    /// The CID the pinner reports. A receipt is only returned when it equals
    /// the CID computed here.
    pub cid: Cid,
    pub status: PinStatus,
    /// The pinning service's request id, when it has one.
    pub request_id: Option<String>,
}

/// A place that keeps content.
pub trait Pinner: std::fmt::Debug + Send + Sync {
    /// A short name for receipts and logs (no secrets).
    fn id(&self) -> String;
    fn pin(&self, item: &PinItem<'_>) -> Result<PinReceipt, ContentError>;
    fn unpin(&self, cid: &Cid) -> Result<(), ContentError>;
}

fn http_err(e: impl std::fmt::Display) -> ContentError {
    ContentError::Io(e.to_string())
}

/// Refuses a mismatch: the pinner's CID must be the one computed here.
pub fn check_receipt(item: &PinItem<'_>, r: PinReceipt) -> Result<PinReceipt, ContentError> {
    if r.cid.to_v1() != item.root.to_v1() {
        return Err(ContentError::HashMismatch {
            expected: item.root.to_string(),
            got: format!("{} (from {})", r.cid, r.pinner),
        });
    }
    Ok(r)
}

/// How [`KuboRpc`] hands content to Kubo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KuboMode {
    /// `POST /api/v0/add` with the item's DAG parameters: Kubo chunks and
    /// hashes the file itself, so its CID is an independent check.
    Add,
    /// `POST /api/v0/dag/import?pin-roots=true` with the CAR built here.
    DagImport,
}

/// A Kubo node's RPC API.
#[derive(Debug, Clone)]
pub struct KuboRpc {
    api: String,
    agents: Agents,
    pub mode: KuboMode,
    /// Set only for a node that announces nothing (offline, or routing off).
    pub allow_private: bool,
}

impl KuboRpc {
    /// `api` is the RPC base, such as `http://127.0.0.1:5001`. The RPC
    /// controls the node, so only loopback is accepted.
    pub fn new(api: &str, mode: KuboMode) -> Result<KuboRpc, ContentError> {
        let api = check_base(api)?;
        if !crate::http::is_loopback_http(&api) {
            return Err(ContentError::Unsupported(
                "the Kubo RPC is reached on loopback only",
            ));
        }
        Ok(KuboRpc {
            api,
            agents: Agents::new("6529-client (kubo rpc)", Duration::from_secs(300)),
            mode,
            allow_private: false,
        })
    }

    fn post(&self, path: &str, body: Option<(String, Vec<u8>)>) -> Result<String, ContentError> {
        let url = format!("{}{path}", self.api);
        let req = self.agents.for_url(&url).post(&url);
        let mut resp = match body {
            Some((ct, bytes)) => req.header("Content-Type", &ct).send(&bytes[..]),
            None => req.send_empty(),
        }
        .map_err(http_err)?;
        resp.body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_string()
            .map_err(http_err)
    }

    /// Kubo's version (`/api/v0/version`).
    pub fn version(&self) -> Result<String, ContentError> {
        let v: Value = serde_json::from_str(&self.post("/api/v0/version", None)?)
            .map_err(|_| ContentError::Malformed("kubo version"))?;
        Ok(v["Version"].as_str().unwrap_or("?").to_string())
    }
}

/// The last JSON object of a Kubo streaming answer (newline-delimited).
fn last_json(text: &str) -> Result<Value, ContentError> {
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str(l).ok())
        .ok_or(ContentError::Malformed("kubo answer"))
}

impl Pinner for KuboRpc {
    fn id(&self) -> String {
        format!("kubo:{}", self.api)
    }

    fn pin(&self, item: &PinItem<'_>) -> Result<PinReceipt, ContentError> {
        if item.private && !self.allow_private {
            return Err(ContentError::Unsupported(
                "private content is not pinned on a node that may announce it",
            ));
        }
        let cid = match self.mode {
            KuboMode::Add => {
                let p = item.params;
                let path = format!(
                    "/api/v0/add?pin=true&quieter=true&cid-version={}&raw-leaves={}&chunker=size-{}&hash=sha2-256",
                    p.cid_version, p.raw_leaves, p.chunk_size
                );
                let answer =
                    last_json(&self.post(&path, Some(multipart_file("file", "file", item.file)))?)?;
                Cid::parse(
                    answer["Hash"]
                        .as_str()
                        .ok_or(ContentError::Malformed("kubo add"))?,
                )?
            }
            KuboMode::DagImport => {
                let answer = last_json(&self.post(
                    "/api/v0/dag/import?pin-roots=true",
                    Some(multipart_file("file", "dag.car", item.car)),
                )?)?;
                let root = &answer["Root"];
                if let Some(msg) = root["PinErrorMsg"].as_str().filter(|m| !m.is_empty()) {
                    return Err(ContentError::Io(format!("kubo dag import: {msg}")));
                }
                Cid::parse(
                    root["Cid"]["/"]
                        .as_str()
                        .ok_or(ContentError::Malformed("kubo dag import"))?,
                )?
            }
        };
        let receipt = PinReceipt {
            pinner: self.id(),
            cid,
            status: PinStatus::Pinned,
            request_id: None,
        };
        match check_receipt(item, receipt) {
            Ok(r) => Ok(r),
            Err(e) => {
                // Do not leave a pin for content we will not record.
                let _ = self.unpin(&cid);
                Err(e)
            }
        }
    }

    fn unpin(&self, cid: &Cid) -> Result<(), ContentError> {
        self.post(&format!("/api/v0/pin/rm?arg={cid}"), None)
            .map(|_| ())
    }
}

/// The IPFS Pinning Service API (v1): pins by CID, and the service fetches
/// the blocks from `origins` (the multiaddrs of a node that has them).
#[derive(Clone)]
pub struct PinningServiceApi {
    endpoint: String,
    /// The access token (from the environment for one run; never stored or
    /// printed).
    token: Option<String>,
    agents: Agents,
    pub origins: Vec<String>,
    pub allow_private: bool,
}

impl std::fmt::Debug for PinningServiceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinningServiceApi")
            .field("endpoint", &self.endpoint)
            .field("origins", &self.origins)
            .finish_non_exhaustive()
    }
}

impl PinningServiceApi {
    /// `token` is the service's access token, if it needs one.
    pub fn new(endpoint: &str, token: Option<String>) -> Result<PinningServiceApi, ContentError> {
        Ok(PinningServiceApi {
            endpoint: check_base(endpoint)?,
            token: token.filter(|t| !t.is_empty()),
            agents: Agents::new("6529-client (pinning service)", Duration::from_secs(60)),
            origins: Vec::new(),
            allow_private: false,
        })
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ContentError> {
        let url = format!("{}{path}", self.endpoint);
        let agent = self.agents.for_url(&url);
        let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
        let mut resp = match (method, body) {
            ("POST", Some(b)) => {
                let mut r = agent.post(&url).header("Content-Type", "application/json");
                if let Some(a) = &auth {
                    r = r.header("Authorization", a);
                }
                r.send(b.to_string().as_bytes())
            }
            ("DELETE", _) => {
                let mut r = agent.delete(&url);
                if let Some(a) = &auth {
                    r = r.header("Authorization", a);
                }
                r.call()
            }
            _ => {
                let mut r = agent.get(&url);
                if let Some(a) = &auth {
                    r = r.header("Authorization", a);
                }
                r.call()
            }
        }
        .map_err(http_err)?;
        let text = resp
            .body_mut()
            .with_config()
            .limit(1024 * 1024)
            .read_to_string()
            .map_err(http_err)?;
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|_| ContentError::Malformed("pinning service answer"))
    }

    fn receipt(&self, v: &Value) -> Result<PinReceipt, ContentError> {
        Ok(PinReceipt {
            pinner: self.id(),
            cid: Cid::parse(
                v["pin"]["cid"]
                    .as_str()
                    .ok_or(ContentError::Malformed("pin status: cid"))?,
            )?,
            status: v["status"]
                .as_str()
                .and_then(PinStatus::parse)
                .ok_or(ContentError::Malformed("pin status: status"))?,
            request_id: v["requestid"].as_str().map(str::to_string),
        })
    }

    /// The current status of a pin request (`GET /pins/{requestid}`).
    pub fn status(&self, request_id: &str) -> Result<PinReceipt, ContentError> {
        check_request_id(request_id)?;
        let v = self.request("GET", &format!("/pins/{request_id}"), None)?;
        self.receipt(&v)
    }

    /// Polls until the pin is `pinned` or `failed`, or `tries` run out.
    pub fn wait(
        &self,
        r: PinReceipt,
        tries: u32,
        every: Duration,
    ) -> Result<PinReceipt, ContentError> {
        let mut r = r;
        for _ in 0..tries {
            if matches!(r.status, PinStatus::Pinned | PinStatus::Failed) {
                break;
            }
            std::thread::sleep(every);
            let id = r
                .request_id
                .clone()
                .ok_or(ContentError::Malformed("no request id"))?;
            r = self.status(&id)?;
        }
        Ok(r)
    }
}

/// A request id goes into a URL path: letters, digits, `-` and `_` only.
fn check_request_id(id: &str) -> Result<(), ContentError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ContentError::Malformed("pin request id"));
    }
    Ok(())
}

impl Pinner for PinningServiceApi {
    fn id(&self) -> String {
        format!("pinning-service:{}", self.endpoint)
    }

    fn pin(&self, item: &PinItem<'_>) -> Result<PinReceipt, ContentError> {
        if item.private && !self.allow_private {
            return Err(ContentError::Unsupported(
                "private content is not handed to a pinning service",
            ));
        }
        let mut body = json!({ "cid": item.root.to_string(), "origins": self.origins });
        if let Some(n) = item.name {
            body["name"] = json!(n);
        }
        let v = self.request("POST", "/pins", Some(&body))?;
        let r = self.receipt(&v)?;
        // The request is ours: on failure or a wrong CID, delete it, so no
        // pin is left behind for content we will not record.
        let cleanup = |r: &PinReceipt| {
            if let Some(id) = &r.request_id
                && check_request_id(id).is_ok()
            {
                let _ = self.request("DELETE", &format!("/pins/{id}"), None);
            }
        };
        if r.status == PinStatus::Failed {
            cleanup(&r);
            return Err(ContentError::Io(format!("{}: pin failed", r.pinner)));
        }
        let kept = r.clone();
        check_receipt(item, r).inspect_err(|_| cleanup(&kept))
    }

    fn unpin(&self, cid: &Cid) -> Result<(), ContentError> {
        // The spec's largest page; one CID rarely has more requests.
        let list = self.request("GET", &format!("/pins?cid={cid}&limit=1000"), None)?;
        for p in list["results"].as_array().into_iter().flatten() {
            if let Some(id) = p["requestid"].as_str() {
                check_request_id(id)?;
                self.request("DELETE", &format!("/pins/{id}"), None)?;
            }
        }
        Ok(())
    }
}
