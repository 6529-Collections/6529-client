//! An in-memory delivery service with the server-side checks the engine
//! relies on, a port of the web's shared fake
//! (`tests/support/e2ee/fakeDeliveryService.cjs`) in its device and
//! KeyPackage parts, plus a world of test users whose wallets are public
//! test keys. Time is a shared virtual clock.

#![allow(dead_code)]

pub mod backup;
pub mod groups;

use client_codec::grant::{AppGrant, DEFAULT_SCOPES};
use client_codec::{eth, hex};
use client_e2ee::api::*;
use client_e2ee::at_rest::StateKey;
use client_e2ee::mls::{revoke_digest, verify_ed25519};
use client_e2ee::records::{DeviceGrant, E2EE_CIPHERSUITE, E2EE_CIPHERSUITE_AES128, Platform};
use client_e2ee::store::E2eeStore;
use client_e2ee::{Engine, EngineDeps, EngineOptions, GrantProvider, IssuedGrant};
use k256::ecdsa::SigningKey;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub const MAX_DEVICES: usize = 10;
const REVOKED_VISIBLE_MS: i64 = 90 * 86_400_000;

#[derive(Clone, Debug)]
pub struct Clock(pub Arc<AtomicI64>);

impl Clock {
    pub fn new() -> Clock {
        // A fixed, minute-aligned start: 2026-11-07T00:00:00Z.
        Clock(Arc::new(AtomicI64::new(1_762_473_600_000)))
    }
    pub fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug)]
struct StoredGrant {
    message: String,
    signature: String,
    wallet: String,
    revoked: bool,
}

#[derive(Clone, Debug)]
struct KeyPackageRow {
    data: String,
    last_resort: bool,
    expires_at: i64,
}

#[derive(Default)]
pub struct State {
    pub wallets: HashMap<String, Vec<String>>,
    grants: HashMap<String, StoredGrant>,
    pub devices: BTreeMap<String, ApiDevice>,
    key_packages: HashMap<String, Vec<KeyPackageRow>>,
    /// Profiles a claimer may not reach: (claimer, target) to a status.
    pub policy: HashMap<(String, String), PolicyStatus>,
    pub requests: Vec<(String, String)>,
    /// One-shot failures by request path (`log` label).
    pub fail_once: HashMap<String, ApiError>,
    /// Requests that succeed on the server but whose answer is lost once.
    pub lose_once: std::collections::HashSet<String>,
    /// Profiles whose next log read misses the newest items (a race).
    pub stale_log_once: std::collections::HashSet<String>,
    /// The group half of the service.
    pub groups: groups::Groups,
    /// Wake hints the service sent, by profile (devices read them in order).
    pub events: Vec<(String, client_e2ee::Wake)>,
    /// Devices whose KeyPackages are not uploaded yet: claims skip them.
    pub withheld: std::collections::HashSet<String>,
    /// `E2EE_ATTACHMENTS_ENABLED`: blob routes refuse before any state.
    pub attachments: bool,
    /// Message sends fail as if the network were down.
    pub sends_offline: bool,
    /// Log reads fail as if the network were down.
    pub log_offline: bool,
    /// The next lost send answer takes the connection with it.
    pub drop_after_loss: bool,
    /// Devices whose lookup fails as if the network were down.
    pub lookups_offline: std::collections::HashSet<String>,
    /// Encrypted attachments by blob id.
    pub blobs: HashMap<String, FakeBlob>,
    /// Answers for the next sends that reach the service: true refuses.
    pub refuse_sends: std::collections::VecDeque<bool>,
    /// How many sends actually came back `offline`.
    pub offline_hits: usize,
}

/// One blob, as the web's fake keeps it.
pub struct FakeBlob {
    pub group: String,
    pub size: u64,
    pub chunk_count: u64,
    pub complete: bool,
    pub uploader: String,
    /// Base64 chunks by index.
    pub chunks: BTreeMap<u64, String>,
}

impl FakeBlob {
    fn view(&self, id: &str) -> ApiBlob {
        ApiBlob {
            blob_id: id.into(),
            group: self.group.clone(),
            size: self.size,
            chunk_count: self.chunk_count,
            complete: self.complete,
            created_at: 0,
        }
    }
}

const MAX_BLOB_BYTES: u64 = 25 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 1024 * 1024;

impl State {
    /// A device event goes to every profile (the backend sends it to the
    /// owner and the people sharing a roster; more is harmless here).
    fn device_event(&mut self, revoked: bool, profile_id: &str, device_key: &str) {
        let profiles: Vec<String> = self.wallets.keys().cloned().collect();
        let kind = if revoked {
            "E2EE_DEVICE_REVOKED"
        } else {
            "E2EE_DEVICE_ADDED"
        };
        self.groups.hint(
            &profiles,
            kind,
            serde_json::json!({ "profile_id": profile_id, "device_key": device_key }),
        );
        for p in profiles {
            self.events.push((
                p,
                client_e2ee::Wake::Device {
                    revoked,
                    profile_id: profile_id.into(),
                    device_key: device_key.into(),
                },
            ));
        }
    }
}

/// The group half of the service.
pub trait GroupService {
    fn call(&mut self, base: &mut Base<'_>, req: GroupCall) -> Result<Value, ApiError>;
}

/// What the device half lends the group half.
pub struct Base<'a> {
    pub devices: &'a BTreeMap<String, ApiDevice>,
    pub now: i64,
}

#[derive(Debug)]
pub enum GroupCall {
    Create(String, String, String),
    Get(String, String),
    Submit(String, SubmitEntryRequest),
    Log(String, String, u64, u32),
    Send(String, SendMessageRequest),
    Repair(String, RosterRepairRequest),
    Welcomes(String),
    Ack(String, String),
    DeviceGroups(String),
}

/// The suite of a stored KeyPackage, from its MLS 1.0 header (version
/// 0x0001, then cipher_suite), as the backend reads it.
fn key_package_suite(data: &str) -> Option<u16> {
    let bytes = client_mls::codec::unb64(data, "data").ok()?;
    (bytes.len() >= 4 && bytes[..2] == [0, 1]).then(|| u16::from_be_bytes([bytes[2], bytes[3]]))
}

pub fn err(status: u16, code: &str) -> ApiError {
    ApiError::new(status, Some(code), code)
}

#[derive(Clone)]
pub struct Ds {
    pub state: Arc<Mutex<State>>,
    pub clock: Clock,
}

impl Ds {
    pub fn new(clock: Clock) -> Ds {
        Ds {
            state: Arc::new(Mutex::new(State::default())),
            clock,
        }
    }

    pub fn set_wallets(&self, profile: &str, wallets: &[String]) {
        self.state.lock().unwrap().wallets.insert(
            profile.into(),
            wallets.iter().map(|w| w.to_ascii_lowercase()).collect(),
        );
    }

    /// `POST /device-grants`: stores a signed app grant by its id.
    pub fn store_app_grant(&self, message: &str, signature: &str) -> Result<String, ApiError> {
        let g = AppGrant::parse_message(message).ok_or(err(400, "E2EE_BAD_GRANT"))?;
        let id = g.digest();
        let sig = hex::decode(signature.trim_start_matches("0x")).unwrap_or_default();
        let signer = eth::recover_prehash(&id, &sig).ok_or(err(400, "E2EE_BAD_GRANT"))?;
        if signer != g.wallet {
            return Err(err(400, "E2EE_BAD_GRANT"));
        }
        let id = hex::encode_0x(&id);
        self.state.lock().unwrap().grants.insert(
            id.clone(),
            StoredGrant {
                message: message.into(),
                signature: signature.to_ascii_lowercase(),
                wallet: eth::lower(&g.wallet),
                revoked: false,
            },
        );
        Ok(id)
    }

    pub fn lose_next_answer(&self, path: &str) {
        self.state.lock().unwrap().lose_once.insert(path.into());
    }

    pub fn stale_log_once(&self, profile: &str) {
        self.state
            .lock()
            .unwrap()
            .stale_log_once
            .insert(profile.into());
    }

    pub fn grant_ids(&self) -> Vec<String> {
        self.state.lock().unwrap().grants.keys().cloned().collect()
    }

    pub fn revoke_grant(&self, id: &str) {
        if let Some(g) = self.state.lock().unwrap().grants.get_mut(id) {
            g.revoked = true;
        }
    }

    pub fn api(&self, profile: &str) -> FakeApi {
        FakeApi {
            ds: self.clone(),
            profile: profile.into(),
        }
    }

    pub fn writes(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(m, _)| m != "GET")
            .count()
    }

    pub fn count(&self, path_part: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(_, p)| p.contains(path_part))
            .count()
    }

    pub fn one_time_available(&self, device_key: &str) -> usize {
        let now_s = self.clock.now() / 1000;
        self.state
            .lock()
            .unwrap()
            .key_packages
            .get(device_key)
            .map_or(0, |v| {
                v.iter()
                    .filter(|k| !k.last_resort && k.expires_at > now_s)
                    .count()
            })
    }
}

fn active(d: &ApiDevice, now_ms: i64) -> bool {
    d.revoked_at.is_none() && d.grant.expires_at * 1000 > now_ms
}

/// The engine's client for one profile's session.
#[derive(Clone)]
pub struct FakeApi {
    pub ds: Ds,
    pub profile: String,
}

impl FakeApi {
    fn log(&self, method: &str, path: &str) {
        self.ds
            .state
            .lock()
            .unwrap()
            .requests
            .push((method.into(), path.into()));
    }

    /// A one-shot failure a test armed for `path`.
    fn armed(&self, path: &str) -> Result<(), ApiError> {
        match self.ds.state.lock().unwrap().fail_once.remove(path) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn own_device<'a>(&self, s: &'a State, key: &str) -> Result<&'a ApiDevice, ApiError> {
        match s.devices.get(key) {
            Some(d) if d.profile_id == self.profile && d.revoked_at.is_none() => Ok(d),
            _ => Err(err(403, "E2EE_NOT_YOUR_DEVICE")),
        }
    }

    fn group(&self, req: GroupCall) -> Result<Value, ApiError> {
        let now = self.ds.clock.now();
        let mut s = self.ds.state.lock().unwrap();
        let State {
            devices, groups, ..
        } = &mut *s;
        let mut base = Base { devices, now };
        groups.call(&mut base, req)
    }
}

fn parse<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, ApiError> {
    serde_json::from_value(v).map_err(|e| ApiError::new(0, None, &e.to_string()))
}

impl E2eeApi for FakeApi {
    fn get_me(&self) -> ApiResult<ApiMe> {
        self.log("GET", "e2ee/me");
        let now = self.ds.clock.now();
        let s = self.ds.state.lock().unwrap();
        let devices: Vec<ApiDevice> = s
            .devices
            .values()
            .filter(|d| {
                d.profile_id == self.profile
                    && d.revoked_at.is_none_or(|r| now - r < REVOKED_VISIBLE_MS)
            })
            .cloned()
            .collect();
        let now_s = now / 1000;
        let key_packages = devices
            .iter()
            .map(|d| {
                let rows = s.key_packages.get(&d.device_key);
                KeyPackageStatus {
                    device_key: d.device_key.clone(),
                    one_time_available: rows.map_or(0, |v| {
                        v.iter()
                            .filter(|k| !k.last_resort && k.expires_at > now_s)
                            .count() as u64
                    }),
                    last_resort_expires_at: rows.and_then(|v| {
                        v.iter()
                            .filter(|k| k.last_resort && k.expires_at > now_s)
                            .map(|k| k.expires_at)
                            .max()
                    }),
                }
            })
            .collect();
        Ok(ApiMe {
            profile_id: self.profile.clone(),
            devices,
            key_packages,
            max_devices: MAX_DEVICES as u32,
            attachments_enabled: Some(s.attachments),
        })
    }

    fn register_device(&self, _body: &Value) -> ApiResult<ApiDevice> {
        self.log("POST", "e2ee/devices");
        Err(err(400, "E2EE_BAD_GRANT"))
    }

    fn register_login_grant_device(
        &self,
        grant_id: &str,
        label: &str,
        platform: &str,
    ) -> ApiResult<ApiDevice> {
        self.log("POST", "e2ee/devices/login-grant");
        self.armed("e2ee/devices/login-grant")?;
        let now = self.ds.clock.now();
        let mut s = self.ds.state.lock().unwrap();
        let stored = s
            .grants
            .get(&grant_id.to_ascii_lowercase())
            .cloned()
            .ok_or(err(400, "E2EE_BAD_GRANT"))?;
        if stored.revoked {
            return Err(err(400, "E2EE_BAD_GRANT"));
        }
        if !s
            .wallets
            .get(&self.profile)
            .is_some_and(|w| w.contains(&stored.wallet))
        {
            return Err(err(400, "E2EE_BAD_GRANT"));
        }
        let app = AppGrant::parse_message(&stored.message).ok_or(err(400, "E2EE_BAD_GRANT"))?;
        let (mls_key, suites) = app.mls.clone().ok_or(err(400, "E2EE_BAD_GRANT"))?;
        // The backend: version 1 only on 0x004F; version 2 needs at least one
        // accepted suite (D172).
        let accepted = match app.version {
            1 => suites == [client_e2ee::records::E2EE_CIPHERSUITE_AES128],
            _ => suites
                .iter()
                .any(|s| client_e2ee::records::is_accepted_ciphersuite(*s)),
        };
        if !accepted || app.expires_at_seconds * 1000 <= now {
            return Err(err(400, "E2EE_BAD_GRANT"));
        }
        let device_key = hex::encode_0x(&mls_key);
        if let Some(existing) = s.devices.get(&device_key)
            && (existing.profile_id != self.profile || existing.revoked_at.is_some())
        {
            return Err(err(409, "E2EE_DEVICE_EXISTS"));
        }
        let was_active = s.devices.get(&device_key).is_some_and(|d| active(d, now));
        let count = s
            .devices
            .values()
            .filter(|d| d.profile_id == self.profile && active(d, now))
            .count();
        if !was_active && count >= MAX_DEVICES {
            return Err(err(409, "E2EE_DEVICE_LIMIT"));
        }
        let created_at = s.devices.get(&device_key).map_or(now, |d| d.created_at);
        let record = ApiDevice {
            device_key: device_key.clone(),
            profile_id: self.profile.clone(),
            grant: DeviceGrant {
                version: app.version,
                wallet: stored.wallet.clone(),
                device_key: device_key.clone(),
                ciphersuite: suites[0],
                ciphersuites: if app.version == 2 {
                    suites.clone()
                } else {
                    vec![]
                },
                issued_at: app.issued_at_seconds,
                expires_at: app.expires_at_seconds,
                origin: app.origin.clone(),
            },
            grant_id: grant_id.to_ascii_lowercase(),
            wallet_signature: stored.signature.clone(),
            verified_via: "eoa".into(),
            label: label.into(),
            platform: platform.into(),
            created_at,
            last_seen_at: Some(now),
            revoked_at: None,
            revocation: None,
            grant_message: Some(stored.message.clone()),
        };
        s.devices.insert(device_key.clone(), record.clone());
        if !was_active {
            s.device_event(false, &self.profile, &device_key);
        }
        Ok(record)
    }

    fn get_device(&self, device_key: &str) -> ApiResult<ApiDevice> {
        self.log("GET", "e2ee/devices/:key");
        let key = device_key.to_ascii_lowercase();
        if self.ds.state.lock().unwrap().lookups_offline.contains(&key) {
            return Err(ApiError::new(0, None, "offline"));
        }
        self.ds
            .state
            .lock()
            .unwrap()
            .devices
            .get(&device_key.to_ascii_lowercase())
            .cloned()
            .ok_or(err(404, "E2EE_NOT_FOUND"))
    }

    fn get_profile_devices(&self, profile_id: &str, suite: u16) -> ApiResult<Vec<ApiDevice>> {
        self.log("GET", "e2ee/profiles/:id/devices");
        let now = self.ds.clock.now();
        Ok(self
            .ds
            .state
            .lock()
            .unwrap()
            .devices
            .values()
            .filter(|d| {
                d.profile_id == profile_id
                    && client_e2ee::grant::grant_admits_suite(&d.grant, suite)
                    && d.revoked_at.is_none_or(|r| now - r < REVOKED_VISIBLE_MS)
            })
            .cloned()
            .collect())
    }

    fn revoke_device(&self, device_key: &str, body: &ApiRevocation) -> ApiResult<ApiDevice> {
        self.log("POST", "e2ee/devices/:key/revoke");
        let now = self.ds.clock.now();
        let mut s = self.ds.state.lock().unwrap();
        let target = device_key.to_ascii_lowercase();
        let revoker = self.own_device(&s, &body.revoker_device_key)?.clone();
        let record = s
            .devices
            .get(&target)
            .cloned()
            .ok_or(err(404, "E2EE_NOT_FOUND"))?;
        if record.profile_id != self.profile || revoker.profile_id != self.profile {
            return Err(err(403, "E2EE_NOT_YOUR_DEVICE"));
        }
        let digest = revoke_digest(&target, &revoker.device_key, body.revoked_at as u64)
            .ok_or(err(400, "E2EE_BAD_SIGNATURE"))?;
        if !verify_ed25519(&revoker.device_key, &digest, &body.signature) {
            return Err(err(400, "E2EE_BAD_SIGNATURE"));
        }
        let d = s.devices.get_mut(&target).unwrap();
        d.revoked_at = Some(now);
        d.revocation = Some(body.clone());
        let out = d.clone();
        s.key_packages.remove(&target);
        let profile = self.profile.clone();
        s.device_event(true, &profile, &target);
        Ok(out)
    }

    fn rename_device(&self, device_key: &str, label: &str) -> ApiResult<ApiDevice> {
        self.log("POST", "e2ee/devices/:key/label");
        let mut s = self.ds.state.lock().unwrap();
        self.own_device(&s, device_key)?;
        let d = s.devices.get_mut(device_key).unwrap();
        d.label = label.into();
        Ok(d.clone())
    }

    fn upload_key_packages(
        &self,
        device_key: &str,
        packages: &[KeyPackageUpload],
    ) -> ApiResult<KeyPackageStatus> {
        self.log("POST", "e2ee/devices/:key/key-packages");
        let now_s = self.ds.clock.now() / 1000;
        let mut s = self.ds.state.lock().unwrap();
        let grant = self.own_device(&s, device_key)?.grant.clone();
        // The backend reads the suite from the MLS 1.0 KeyPackage itself
        // (version 0x0001, then cipher_suite) and takes only a suite the
        // device's grant admits.
        for p in packages {
            let ok = key_package_suite(&p.data)
                .is_some_and(|suite| client_e2ee::grant::grant_admits_suite(&grant, suite));
            if !ok {
                return Err(err(400, "E2EE_BAD_REQUEST"));
            }
        }
        let rows = s.key_packages.entry(device_key.into()).or_default();
        for p in packages {
            if p.last_resort {
                rows.retain(|k| !k.last_resort);
            }
            rows.push(KeyPackageRow {
                data: p.data.clone(),
                last_resort: p.last_resort,
                expires_at: p.expires_at,
            });
        }
        Ok(KeyPackageStatus {
            device_key: device_key.into(),
            one_time_available: rows
                .iter()
                .filter(|k| !k.last_resort && k.expires_at > now_s)
                .count() as u64,
            last_resort_expires_at: rows
                .iter()
                .filter(|k| k.last_resort)
                .map(|k| k.expires_at)
                .max(),
        })
    }

    fn claim_key_packages(
        &self,
        targets: &[ClaimTarget],
        _group: Option<&str>,
        claimer: &str,
        suite: u16,
    ) -> ApiResult<Vec<ClaimResult>> {
        self.log("POST", "e2ee/key-packages/claim");
        let now = self.ds.clock.now();
        let now_s = now / 1000;
        let mut s = self.ds.state.lock().unwrap();
        // The claimer must be able to join the suite (else 400), and only
        // devices that can are served, with KeyPackages of that suite.
        let claimer_grant = self.own_device(&s, claimer)?.grant.clone();
        if !client_e2ee::grant::grant_admits_suite(&claimer_grant, suite) {
            return Err(err(400, "E2EE_BAD_REQUEST"));
        }
        let mut out = Vec::new();
        for t in targets {
            if let Some(p) = s.policy.get(&(self.profile.clone(), t.profile_id.clone())) {
                out.push(ClaimResult {
                    profile_id: t.profile_id.clone(),
                    status: *p,
                    key_packages: vec![],
                });
                continue;
            }
            let devices: Vec<ApiDevice> = s
                .devices
                .values()
                .filter(|d| {
                    d.profile_id == t.profile_id
                        && active(d, now)
                        && d.device_key != claimer
                        && client_e2ee::grant::grant_admits_suite(&d.grant, suite)
                        && !s.withheld.contains(&d.device_key)
                        && t.device_keys
                            .as_ref()
                            .is_none_or(|k| k.contains(&d.device_key))
                })
                .cloned()
                .collect();
            let mut claimed = Vec::new();
            for d in devices {
                let rows = s.key_packages.entry(d.device_key.clone()).or_default();
                let on_suite = |k: &KeyPackageRow| key_package_suite(&k.data) == Some(suite);
                let pick = rows
                    .iter()
                    .position(|k| !k.last_resort && k.expires_at > now_s && on_suite(k))
                    .map(|i| rows.remove(i))
                    .or_else(|| {
                        rows.iter()
                            .find(|k| k.last_resort && k.expires_at > now_s && on_suite(k))
                            .cloned()
                    });
                if let Some(k) = pick {
                    claimed.push(ClaimedKeyPackage {
                        device: d,
                        key_package: k.data,
                        last_resort: k.last_resort,
                    });
                }
            }
            out.push(ClaimResult {
                profile_id: t.profile_id.clone(),
                status: if claimed.is_empty() {
                    PolicyStatus::NoDevices
                } else {
                    PolicyStatus::Ok
                },
                key_packages: claimed,
            });
        }
        Ok(out)
    }

    fn check_eligibility(
        &self,
        profile_ids: &[String],
        suite: u16,
    ) -> ApiResult<Vec<EligibilityItem>> {
        self.log("POST", "e2ee/eligibility");
        let now = self.ds.clock.now();
        let s = self.ds.state.lock().unwrap();
        Ok(profile_ids
            .iter()
            .map(|p| {
                let n = s
                    .devices
                    .values()
                    .filter(|d| {
                        d.profile_id == *p
                            && active(d, now)
                            && client_e2ee::grant::grant_admits_suite(&d.grant, suite)
                    })
                    .count() as u32;
                EligibilityItem {
                    profile_id: p.clone(),
                    status: s
                        .policy
                        .get(&(self.profile.clone(), p.clone()))
                        .copied()
                        .unwrap_or(if n > 0 {
                            PolicyStatus::Ok
                        } else {
                            PolicyStatus::NoDevices
                        }),
                    active_devices: n,
                    reason: None,
                }
            })
            .collect())
    }

    fn create_group(&self, group: &str, commit_key: &str, creator: &str) -> ApiResult<ApiGroup> {
        self.log("POST", "e2ee/groups");
        self.own_device(&self.ds.state.lock().unwrap(), creator)?;
        parse(self.group(GroupCall::Create(
            group.into(),
            commit_key.into(),
            creator.into(),
        ))?)
    }

    fn get_group(&self, group: &str, device_key: &str) -> ApiResult<ApiGroup> {
        self.log("GET", "e2ee/groups/:g");
        parse(self.group(GroupCall::Get(group.into(), device_key.into()))?)
    }

    fn submit_entry(&self, group: &str, body: &SubmitEntryRequest) -> ApiResult<LogItem> {
        self.log("POST", "e2ee/groups/:g/entries");
        self.own_device(&self.ds.state.lock().unwrap(), &body.sender_device_key)?;
        parse(self.group(GroupCall::Submit(group.into(), body.clone()))?)
    }

    fn get_log(&self, group: &str, device_key: &str, after: u64, limit: u32) -> ApiResult<LogPage> {
        self.log("GET", "e2ee/groups/:g/log");
        if self.ds.state.lock().unwrap().log_offline {
            return Err(ApiError::new(0, None, "offline"));
        }
        self.own_device(&self.ds.state.lock().unwrap(), device_key)?;
        let mut page: LogPage = parse(self.group(GroupCall::Log(
            group.into(),
            device_key.into(),
            after,
            limit,
        ))?)?;
        if self
            .ds
            .state
            .lock()
            .unwrap()
            .stale_log_once
            .remove(&self.profile)
        {
            page.items.clear();
            page.next_after_seq = None;
        }
        Ok(page)
    }

    fn send_message(
        &self,
        group: &str,
        body: &SendMessageRequest,
    ) -> ApiResult<SendMessageResponse> {
        self.log("POST", "e2ee/groups/:g/messages");
        self.armed("e2ee/groups/:g/messages")?;
        {
            let mut s = self.ds.state.lock().unwrap();
            if s.sends_offline {
                s.offline_hits += 1;
                return Err(ApiError::new(0, None, "offline"));
            }
        }
        if self.ds.state.lock().unwrap().refuse_sends.pop_front() == Some(true) {
            return Err(err(400, "E2EE_BAD_REQUEST"));
        }
        self.own_device(&self.ds.state.lock().unwrap(), &body.sender_device_key)?;
        let out = parse(self.group(GroupCall::Send(group.into(), body.clone()))?)?;
        if self
            .ds
            .state
            .lock()
            .unwrap()
            .lose_once
            .remove("e2ee/groups/:g/messages")
        {
            let mut s = self.ds.state.lock().unwrap();
            if std::mem::take(&mut s.drop_after_loss) {
                s.log_offline = true;
                s.sends_offline = true;
            }
            return Err(ApiError::new(0, None, "answer lost"));
        }
        Ok(out)
    }

    fn repair_roster(&self, group: &str, body: &RosterRepairRequest) -> ApiResult<ApiGroup> {
        self.log("POST", "e2ee/groups/:g/roster");
        parse(self.group(GroupCall::Repair(group.into(), body.clone()))?)
    }

    fn get_welcomes(&self, device_key: &str) -> ApiResult<Vec<ApiWelcome>> {
        self.log("GET", "e2ee/devices/:key/welcomes");
        self.armed("e2ee/devices/:key/welcomes")?;
        self.own_device(&self.ds.state.lock().unwrap(), device_key)?;
        match self.group(GroupCall::Welcomes(device_key.into())) {
            Err(e) if e.code_is("E2EE_NOT_IMPLEMENTED") => Ok(vec![]),
            other => parse(other?),
        }
    }

    fn ack_welcome(&self, device_key: &str, welcome_id: &str) -> ApiResult<()> {
        self.log("POST", "e2ee/devices/:key/welcomes/:id/ack");
        self.group(GroupCall::Ack(device_key.into(), welcome_id.into()))?;
        Ok(())
    }

    fn get_device_groups(&self, device_key: &str) -> ApiResult<Vec<DeviceGroup>> {
        self.log("GET", "e2ee/devices/:key/groups");
        self.own_device(&self.ds.state.lock().unwrap(), device_key)?;
        match self.group(GroupCall::DeviceGroups(device_key.into())) {
            Err(e) if e.code_is("E2EE_NOT_IMPLEMENTED") => Ok(vec![]),
            other => parse(other?),
        }
    }

    // The web fake's blob routes (`fakeDeliveryService.cjs`), with its checks.

    fn create_blob(&self, body: &CreateBlobRequest) -> ApiResult<ApiBlob> {
        self.log("POST", "e2ee/blobs");
        let mut s = self.ds.state.lock().unwrap();
        if !s.attachments {
            return Err(err(404, "E2EE_ATTACHMENTS_DISABLED"));
        }
        let uploader = self
            .own_device(&s, &body.uploader_device_key)?
            .device_key
            .clone();
        if !s.groups.is_member(&body.group, &uploader) {
            return Err(err(404, "E2EE_NOT_MEMBER"));
        }
        if body.size > MAX_BLOB_BYTES || body.chunk_count < 1 {
            return Err(err(413, "E2EE_TOO_LARGE"));
        }
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).unwrap();
        let id = hex::encode_0x(&id);
        let blob = FakeBlob {
            group: body.group.to_ascii_lowercase(),
            size: body.size,
            chunk_count: body.chunk_count,
            complete: false,
            uploader,
            chunks: BTreeMap::new(),
        };
        let view = blob.view(&id);
        s.blobs.insert(id, blob);
        Ok(view)
    }

    fn put_blob_chunk(&self, blob_id: &str, index: u64, body: &BlobChunk) -> ApiResult<()> {
        self.log("PUT", "e2ee/blobs/:id/chunks/:i");
        let mut s = self.ds.state.lock().unwrap();
        if !s.attachments {
            return Err(err(404, "E2EE_ATTACHMENTS_DISABLED"));
        }
        let uploader = s
            .blobs
            .get(&blob_id.to_ascii_lowercase())
            .ok_or(err(404, "E2EE_NOT_FOUND"))?
            .uploader
            .clone();
        self.own_device(&s, &uploader)?;
        let blob = s.blobs.get_mut(&blob_id.to_ascii_lowercase()).unwrap();
        if blob.complete || index >= blob.chunk_count {
            return Err(err(400, "E2EE_TOO_LARGE"));
        }
        let data =
            client_mls::codec::unb64(&body.data, "data").map_err(|_| err(400, "E2EE_TOO_LARGE"))?;
        if data.len() > MAX_CHUNK_BYTES {
            return Err(err(413, "E2EE_TOO_LARGE"));
        }
        blob.chunks.insert(index, body.data.clone());
        Ok(())
    }

    fn complete_blob(&self, blob_id: &str) -> ApiResult<ApiBlob> {
        self.log("POST", "e2ee/blobs/:id/complete");
        let mut s = self.ds.state.lock().unwrap();
        if !s.attachments {
            return Err(err(404, "E2EE_ATTACHMENTS_DISABLED"));
        }
        let id = blob_id.to_ascii_lowercase();
        let uploader = s
            .blobs
            .get(&id)
            .ok_or(err(404, "E2EE_NOT_FOUND"))?
            .uploader
            .clone();
        self.own_device(&s, &uploader)?;
        let blob = s.blobs.get_mut(&id).unwrap();
        let total: u64 = blob
            .chunks
            .values()
            .map(|d| client_mls::codec::unb64(d, "data").map_or(0, |b| b.len() as u64))
            .sum();
        if blob.chunks.len() as u64 != blob.chunk_count || total != blob.size {
            return Err(err(400, "E2EE_TOO_LARGE"));
        }
        blob.complete = true;
        Ok(blob.view(&id))
    }

    fn get_blob_chunk(&self, blob_id: &str, index: u64, device_key: &str) -> ApiResult<BlobChunk> {
        self.log("GET", "e2ee/blobs/:id/chunks/:i");
        let s = self.ds.state.lock().unwrap();
        if !s.attachments {
            return Err(err(404, "E2EE_ATTACHMENTS_DISABLED"));
        }
        let device = self.own_device(&s, device_key)?.device_key.clone();
        let blob = s
            .blobs
            .get(&blob_id.to_ascii_lowercase())
            .ok_or(err(404, "E2EE_NOT_FOUND"))?;
        if !s.groups.was_member(&blob.group, &device) {
            return Err(err(404, "E2EE_NOT_MEMBER"));
        }
        match blob.chunks.get(&index) {
            Some(data) if blob.complete => Ok(BlobChunk { data: data.clone() }),
            _ => Err(err(404, "E2EE_NOT_FOUND")),
        }
    }
}

/// A wallet that signs app grants for test devices (a public test key per
/// user, never a real one), and registers them with the fake service.
pub struct TestWallet {
    pub key: SigningKey,
    pub signing_device_key: [u8; 32],
    pub ds: Ds,
    pub calls: Arc<AtomicU32>,
    pub refuse: Arc<Mutex<bool>>,
}

impl TestWallet {
    pub fn address(&self) -> String {
        eth::lower(&eth::address_of(self.key.verifying_key()))
    }
}

impl GrantProvider for TestWallet {
    fn grant_mls_key(
        &mut self,
        mls_device_key: &str,
        ciphersuites: &[u16],
    ) -> Result<IssuedGrant, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if *self.refuse.lock().unwrap() {
            return Err("the user declined".into());
        }
        let mls = hex::decode_fixed::<32>(&mls_device_key.to_ascii_lowercase()).ok_or("key")?;
        let wallet = eth::address_of(self.key.verifying_key());
        let scopes: Vec<String> = DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect();
        let now_s = self.ds.clock.now() / 1000;
        // Exactly {0x004F}: a version-1 grant, as before D172.
        let g = if ciphersuites == [E2EE_CIPHERSUITE_AES128] {
            AppGrant::new_desktop(
                wallet,
                self.signing_device_key,
                scopes,
                Some((mls, ciphersuites[0])),
                now_s,
            )
        } else {
            AppGrant::new_desktop_v2(
                wallet,
                self.signing_device_key,
                scopes,
                Some((mls, ciphersuites.to_vec())),
                now_s,
            )
        };
        let id = g.digest();
        let (sig, recid) = self.key.sign_prehash_recoverable(&id);
        let mut bytes = sig.to_bytes().to_vec();
        bytes.push(27 + recid.to_byte());
        let signature = hex::encode_0x(&bytes);
        let grant_id = self
            .ds
            .store_app_grant(&g.message_text(), &signature)
            .map_err(|e| e.to_string())?;
        Ok(IssuedGrant {
            grant_id,
            wallet_signature: signature,
            grant: DeviceGrant {
                version: g.version,
                wallet: self.address(),
                device_key: mls_device_key.to_ascii_lowercase(),
                ciphersuite: ciphersuites[0],
                ciphersuites: if g.version == 2 {
                    ciphersuites.to_vec()
                } else {
                    vec![]
                },
                issued_at: g.issued_at_seconds,
                expires_at: g.expires_at_seconds,
                origin: g.origin.clone(),
            },
        })
    }
}

/// A user: a wallet (test key) and the profile it belongs to.
#[derive(Clone)]
pub struct User {
    pub profile: String,
    pub key: SigningKey,
}

impl User {
    pub fn address(&self) -> String {
        eth::lower(&eth::address_of(self.key.verifying_key()))
    }
}

/// The handles a test keeps on one device.
pub struct Device {
    pub engine: Engine,
    pub profile: String,
    /// How many of the service's wake hints this device has read.
    pub events_read: usize,
    pub calls: Arc<AtomicU32>,
    pub refuse: Arc<Mutex<bool>>,
    pub path: PathBuf,
}

pub struct World {
    pub ds: Ds,
    pub clock: Clock,
    pub dir: PathBuf,
}

impl World {
    pub fn new() -> World {
        let clock = Clock::new();
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("c6529-e2ee-test-{}", hex::encode(&nonce)));
        std::fs::create_dir_all(&dir).unwrap();
        World {
            ds: Ds::new(clock.clone()),
            clock,
            dir,
        }
    }

    pub fn user(&self, profile: &str) -> User {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = SigningKey::from_slice(&seed).unwrap();
        let user = User {
            profile: profile.into(),
            key,
        };
        self.ds.set_wallets(profile, &[user.address()]);
        user
    }

    /// Opens a device of `user` on a store file named `name` (a reopen of
    /// the same name is a restart of the same device).
    pub fn device(&self, user: &User, name: &str, key: &StateKeyFactory) -> Device {
        self.device_on(user, name, key, E2EE_CIPHERSUITE)
    }

    /// The same with `suite` as the host's current suite (D172).
    pub fn device_on(&self, user: &User, name: &str, key: &StateKeyFactory, suite: u16) -> Device {
        let path = self.dir.join(format!("{name}.sqlite"));
        let store = E2eeStore::open(&path, key.key(&user.profile)).unwrap();
        let calls = Arc::new(AtomicU32::new(0));
        let refuse = Arc::new(Mutex::new(false));
        let mut signing = [0u8; 32];
        getrandom::fill(&mut signing).unwrap();
        let wallet = TestWallet {
            key: user.key.clone(),
            signing_device_key: signing,
            ds: self.ds.clone(),
            calls: calls.clone(),
            refuse: refuse.clone(),
        };
        let clock = self.clock.clone();
        let engine = Engine::open(
            EngineOptions {
                profile_id: user.profile.clone(),
                wallet: user.address(),
                platform: Platform::Desktop,
                device_label: format!("test {name}"),
                ciphersuite: suite,
            },
            EngineDeps {
                api: Box::new(self.ds.api(&user.profile)),
                store,
                grants: Box::new(wallet),
                now: Box::new(move || clock.now()),
                random: Box::new(|| 0.5),
                is_blocked: None,
                sleep: {
                    let clock = self.clock.clone();
                    Box::new(move |ms| clock.advance(ms as i64))
                },
            },
        );
        Device {
            engine,
            profile: user.profile.clone(),
            events_read: self.ds.state.lock().unwrap().events.len(),
            calls,
            refuse,
            path,
        }
    }
}

impl Device {
    /// Delivers the wake hints the service sent this device's profile since
    /// the last call (the web harness subscribes the engine to them).
    pub fn wake(&mut self, ds: &Ds) {
        let pending: Vec<client_e2ee::Wake> = {
            let s = ds.state.lock().unwrap();
            let out = s.events[self.events_read..]
                .iter()
                .filter(|(p, _)| *p == self.profile)
                .map(|(_, w)| w.clone())
                .collect();
            self.events_read = s.events.len();
            out
        };
        for w in pending {
            if self.engine.status() == client_e2ee::EngineStatus::Ready {
                self.engine.on_wake(w).unwrap();
            }
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

/// Every device of a test shares one in-memory keystore (one machine).
pub struct StateKeyFactory {
    pub ks: client_signer::keystore::MemoryKeyStore,
}

impl StateKeyFactory {
    pub fn new() -> StateKeyFactory {
        StateKeyFactory {
            ks: client_signer::keystore::MemoryKeyStore::default(),
        }
    }

    /// One state key per profile and device file: profile ids are reused
    /// across a user's devices, so the test machine namespaces by file.
    pub fn key(&self, profile: &str) -> StateKey {
        StateKey::load_or_create(&self.ks, profile).unwrap()
    }
}
