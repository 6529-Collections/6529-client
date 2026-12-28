//! Contract 2 and 8.8: one wallet grant per device, registration, the
//! credential, and KeyPackage pool upkeep (the web's
//! `lib/e2ee/engine/enroll.ts`).
//!
//! The native engine enrolls with the combined grant: the app grant the
//! signer asks the wallet for names this device's MLS key next to its
//! signing key, so one signature turns both on, and the key registers
//! through `POST /e2ee/devices/login-grant` with no second prompt (the web's
//! NC8 path). Renewal is a new combined grant for the same MLS key.

use crate::api::{ApiDevice, ApiMe, ApiRevocation, KeyPackageStatus, KeyPackageUpload};
use crate::engine::SUITE_MOVE;
use crate::engine::{DAY_MS, DeviceInfo, Engine, Extra};
use crate::error::{E2eeError, Result};
use crate::grant::{credential_identity, grant_admits_suite};
use crate::mls::{MlsClient, revoke_digest};
use crate::records::{StoredDevice, SuiteMove};
use crate::types::EngineStatus;

const ONE_TIME_POOL: u64 = 30;
const ONE_TIME_REFILL_BELOW: u64 = 10;
const MAX_ONE_TIME: u64 = 100;
const ONE_TIME_LIFETIME_S: u64 = 30 * 86_400;
const LAST_RESORT_LIFETIME_S: u64 = 90 * 86_400;
const LAST_RESORT_ROTATE_MS: i64 = 30 * DAY_MS;
/// Reuse a stored-but-unregistered grant only while it has this much left.
const MIN_REUSABLE_GRANT_MS: i64 = 7 * DAY_MS;
/// 8.8: renewal is offered in the grant's last 14 days.
const RENEWAL_WINDOW_MS: i64 = 14 * DAY_MS;
const DEFAULT_DEVICE_LABEL: &str = "Device";

/// What `/e2ee/me` says about this device after the server refused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnRejection {
    Revoked,
    Inactive,
    Unconfirmed,
}

impl Engine {
    pub(crate) fn renewal_due(&self, device: &StoredDevice) -> bool {
        device.grant.expires_at * 1000 - self.now() <= RENEWAL_WINDOW_MS
    }

    fn grant_expired(&self, device: &StoredDevice) -> bool {
        device.grant.expires_at * 1000 <= self.now()
    }

    /// The stored device, unless its grant does not admit the current
    /// suite: then it moves over, keeping its history (`suite`), and
    /// enrolls again.
    pub(crate) fn load_current_suite_device(&mut self) -> Result<Option<StoredDevice>> {
        let stored = self.store.device()?;
        match stored {
            Some(d) if !grant_admits_suite(&d.grant, self.opts.ciphersuite) => {
                self.move_to_current_suite(d)?;
                Ok(None)
            }
            other => Ok(other),
        }
    }

    fn reusable_pending(&self, device: &StoredDevice) -> bool {
        !device.registered
            && device.wallet.eq_ignore_ascii_case(&self.opts.wallet)
            && device.grant.expires_at * 1000 - self.now() > MIN_REUSABLE_GRANT_MS
    }

    fn label(&self) -> String {
        let label: String = self.opts.device_label.trim().chars().take(48).collect();
        if label.is_empty() {
            DEFAULT_DEVICE_LABEL.into()
        } else {
            label
        }
    }

    /// Whether turning on needs a brand-new device key (no stored device
    /// that `enroll` would resume, register or renew).
    pub fn needs_new_device(&mut self) -> Result<bool> {
        let Some(stored) = self.store.device()? else {
            return Ok(true);
        };
        if stored.registered {
            return Ok(false);
        }
        Ok(!grant_admits_suite(&stored.grant, self.opts.ciphersuite)
            || !self.reusable_pending(&stored))
    }

    /// Asks the wallet for the combined grant of `mls`'s key.
    fn sign_grant(&mut self, device_key: &str) -> Result<crate::engine::IssuedGrant> {
        let suite = self.opts.ciphersuite;
        let issued = self
            .grants
            .grant_mls_key(device_key, &[suite])
            .map_err(|e| E2eeError::with("E2EE_SIGNATURE_REJECTED", e))?;
        let g = &issued.grant;
        if !g.device_key.eq_ignore_ascii_case(device_key) || !grant_admits_suite(g, suite) {
            return Err(E2eeError::code("E2EE_DEVICE_MISMATCH"));
        }
        if !g.wallet.eq_ignore_ascii_case(&self.opts.wallet) {
            return Err(E2eeError::code("E2EE_ACCOUNT_MISMATCH"));
        }
        Ok(issued)
    }

    /// Creates the device key and obtains the single wallet signature.
    fn create_device(&mut self) -> Result<()> {
        let mls = MlsClient::create()?;
        let device_key = mls.device_key();
        let issued = self.sign_grant(&device_key)?;
        self.mls = Some(mls);
        // A device that replaces one moved off an earlier suite keeps the
        // trust pins (D172).
        let carried = self
            .store
            .get_aux::<SuiteMove>(SUITE_MOVE)?
            .and_then(|m| m.trust);
        let device = StoredDevice {
            profile_id: self.opts.profile_id.clone(),
            device_key,
            wallet: issued.grant.wallet.to_ascii_lowercase(),
            grant: issued.grant,
            grant_id: issued.grant_id.to_ascii_lowercase(),
            wallet_signature: issued.wallet_signature.to_ascii_lowercase(),
            registered: false,
            login_grant_id: Some(issued.grant_id.to_ascii_lowercase()),
            provisioned: false,
            label: self.label(),
            platform: self.opts.platform,
            created_at: self.now(),
            last_resort_at: None,
            trust: carried,
        };
        self.device = Some(device);
        self.checkpoint(&mut [], Extra::device())
    }

    fn upload_key_packages(&mut self, count: u64, last_resort: bool) -> Result<KeyPackageStatus> {
        let lifetime = if last_resort {
            LAST_RESORT_LIFETIME_S
        } else {
            ONE_TIME_LIFETIME_S
        };
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        // On the current suite, which this device's grant admits (the server
        // takes a device's KeyPackages only on a suite its grant admits).
        let suite = self.opts.ciphersuite;
        let packages = self
            .mls()?
            .create_key_packages_for(suite, count, last_resort, lifetime)?;
        // Persist the private halves BEFORE the public halves leave.
        self.checkpoint(&mut [], Extra::default())?;
        let key = self.own_key()?;
        let uploads: Vec<KeyPackageUpload> = packages
            .into_iter()
            .map(|p| KeyPackageUpload {
                data: p.data,
                last_resort,
                expires_at: p.expires_at,
            })
            .collect();
        let status = self.api.upload_key_packages(&key, &uploads)?;
        if last_resort {
            let now = self.now();
            if let Some(d) = self.device.as_mut() {
                d.last_resort_at = Some(now);
            }
            self.checkpoint(&mut [], Extra::device_only())?;
        }
        Ok(status)
    }

    /// Refills one-time KeyPackages below 10 and rotates the last-resort one.
    pub(crate) fn ensure_key_packages(&mut self, status: Option<&KeyPackageStatus>) -> Result<()> {
        let available = status.map_or(0, |s| s.one_time_available);
        if available < ONE_TIME_REFILL_BELOW {
            let count = (ONE_TIME_POOL - available).min(MAX_ONE_TIME - available);
            if count > 0 {
                self.upload_key_packages(count, false)?;
            }
        }
        let missing = status.is_none_or(|s| s.last_resort_expires_at.is_none());
        let now = self.now();
        let stale = self
            .device
            .as_ref()
            .and_then(|d| d.last_resort_at)
            .is_none_or(|at| now - at >= LAST_RESORT_ROTATE_MS);
        if missing || stale {
            self.upload_key_packages(1, true)?;
        }
        Ok(())
    }

    fn submit_registration(&mut self, device: &StoredDevice) -> Result<ApiDevice> {
        let Some(grant_id) = device.login_grant_id.clone() else {
            // The native engine registers only through a combined grant.
            return Err(E2eeError::with("E2EE_NOT_READY", "no combined grant"));
        };
        match self.api.register_login_grant_device(
            &grant_id,
            &device.label,
            device.platform.as_str(),
        ) {
            Ok(r) => Ok(r),
            Err(e) => {
                // The server cannot use the grant (revoked, expired, another
                // suite, or no such route): start over with a fresh device.
                let rejected = e.code_is("E2EE_BAD_GRANT")
                    || e.code_is("E2EE_DEVICE_EXISTS")
                    || (e.status == 404 && !e.code_is("E2EE_DISABLED"));
                if rejected {
                    Err(E2eeError::with(
                        "E2EE_LOGIN_GRANT_REJECTED",
                        e.code.unwrap_or_default(),
                    ))
                } else {
                    Err(e.into())
                }
            }
        }
    }

    fn current_device(&self) -> Result<StoredDevice> {
        self.device.clone().ok_or(E2eeError::code("E2EE_NOT_READY"))
    }

    fn register(&mut self) -> Result<bool> {
        let device = self.current_device()?;
        match self.submit_registration(&device) {
            Ok(record) => {
                let now = self.now();
                self.directory.seed(&[record], now);
            }
            Err(E2eeError::Api(e)) if e.code_is("E2EE_DEVICE_LIMIT") => {
                self.status = EngineStatus::DeviceLimit;
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
        if let Some(d) = self.device.as_mut() {
            d.registered = true;
        }
        self.checkpoint(&mut [], Extra::device_only())?;
        Ok(true)
    }

    fn provision(&mut self) -> Result<()> {
        let device = self.current_device()?;
        if self.mls()?.credential_identity().is_none() {
            let identity = credential_identity(&device.wallet, &device.grant_id);
            self.mls()?.set_credential(&identity)?;
            self.checkpoint(&mut [], Extra::default())?;
        }
        self.ensure_key_packages(None)?;
        if let Some(d) = self.device.as_mut() {
            d.provisioned = true;
        }
        self.checkpoint(&mut [], Extra::device_only())?;
        Ok(())
    }

    /// 8.8: one new grant for the same device key; the server updates the
    /// grant, the credential is replaced (groups pick it up with a
    /// self-update) and fresh KeyPackages carry the new credential.
    pub(crate) fn renew_grant(&mut self) -> Result<()> {
        let device_key = self.own_key()?;
        let issued = self.sign_grant(&device_key)?;
        let record = self
            .api
            .register_login_grant_device(
                &issued.grant_id.to_ascii_lowercase(),
                &self
                    .device
                    .as_ref()
                    .map(|d| d.label.clone())
                    .unwrap_or_default(),
                self.opts.platform.as_str(),
            )
            .map_err(E2eeError::Api)?;
        let now = self.now();
        self.directory.seed(&[record], now);
        let identity = {
            let d = self
                .device
                .as_mut()
                .ok_or(E2eeError::code("E2EE_NOT_READY"))?;
            d.wallet = issued.grant.wallet.to_ascii_lowercase();
            d.grant = issued.grant;
            d.grant_id = issued.grant_id.to_ascii_lowercase();
            d.wallet_signature = issued.wallet_signature.to_ascii_lowercase();
            d.login_grant_id = Some(d.grant_id.clone());
            credential_identity(&d.wallet, &d.grant_id)
        };
        self.mls()?.set_credential(&identity)?;
        self.checkpoint(&mut [], Extra::device())?;
        self.upload_key_packages(ONE_TIME_POOL, false)?;
        self.upload_key_packages(1, true)?;
        Ok(())
    }

    /// Forgets a pending device whose grant the server will not accept.
    fn discard_pending_device(&mut self) -> Result<()> {
        self.mls = None;
        self.device = None;
        self.last_state = None;
        self.clear_stored_state()
    }

    fn register_pending(&mut self, allow_prompt: bool) -> Result<bool> {
        match self.register() {
            Ok(registered) => Ok(registered),
            Err(e) if e.is_code("E2EE_LOGIN_GRANT_REJECTED") => {
                self.discard_pending_device()?;
                if !allow_prompt {
                    return Err(e);
                }
                self.create_device()?;
                self.register()
            }
            Err(e) => Err(e),
        }
    }

    /// Enrollment: the device key, ONE wallet grant, registration,
    /// credential, KeyPackages. Resumable: a stored grant is reused instead
    /// of asking again. `allow_prompt: false` never asks the wallet. Returns
    /// true when the device is ready.
    fn enroll_device(&mut self, allow_prompt: bool) -> Result<bool> {
        match self.load_current_suite_device()? {
            Some(d) if d.registered || self.reusable_pending(&d) => {
                if self.mls.is_none() {
                    let state = self
                        .store
                        .wasm_state()?
                        .ok_or(E2eeError::with("E2EE_NOT_READY", "missing device state"))?;
                    self.mls = Some(MlsClient::load(&state)?);
                    self.last_state = Some(state);
                }
                self.device = Some(d);
            }
            _ if allow_prompt => {
                self.create_device()?;
            }
            _ => return Ok(false),
        }
        if !self.current_device()?.registered && !self.register_pending(allow_prompt)? {
            return Ok(false);
        }
        let device = self.current_device()?;
        if !device.provisioned {
            self.provision()?;
        } else if self.renewal_due(&device) {
            self.renew_grant()?;
        }
        Ok(true)
    }

    /// The single wallet prompt (contract 12 `enroll`). On a ready engine
    /// it renews the grant in its last 14 days.
    pub fn enroll(&mut self) -> Result<()> {
        self.run_enrollment(true)
    }

    /// Enrolls only with a grant already stored (no wallet prompt); the
    /// status it settles on.
    pub fn enroll_without_prompt(&mut self) -> EngineStatus {
        let _ = self.run_enrollment(false);
        self.status
    }

    fn run_enrollment(&mut self, allow_prompt: bool) -> Result<()> {
        if self.disposed {
            return Err(E2eeError::code("E2EE_DISPOSED"));
        }
        match self.status {
            EngineStatus::Ready => {
                if allow_prompt {
                    self.renew()?;
                }
                return Ok(());
            }
            EngineStatus::Enrolling | EngineStatus::Unsupported => return Ok(()),
            _ => {}
        }
        self.set_status(EngineStatus::Enrolling, None);
        let result = (|| -> Result<bool> {
            if !self.enroll_device(allow_prompt)? {
                return Ok(false);
            }
            self.load_groups()?;
            Ok(true)
        })();
        match result {
            Ok(true) => {
                // Enrolled again after a suite move: the move is done.
                self.store.put_aux::<SuiteMove>(SUITE_MOVE, None)?;
                self.set_status(EngineStatus::Ready, None);
                // Retried by the next sync pass on failure.
                let _ = self.refresh_me();
                Ok(())
            }
            Ok(false) => {
                if self.status == EngineStatus::Enrolling {
                    self.set_status(EngineStatus::NeedsEnrollment, None);
                } else {
                    // device-limit: list the profile's devices for the screen.
                    let _ = self.refresh_me_unchecked();
                }
                Ok(())
            }
            Err(e) => {
                let code = e.message();
                let status = if e.is_code("E2EE_SIGNATURE_REJECTED")
                    || e.is_code("E2EE_LOGIN_GRANT_REJECTED")
                {
                    EngineStatus::NeedsEnrollment
                } else {
                    EngineStatus::Error
                };
                self.set_status(status, Some(code));
                Err(e)
            }
        }
    }

    /// 8.8: in the grant's last 14 days, `enroll` renews it (one prompt).
    fn renew(&mut self) -> Result<()> {
        let Some(device) = self.device.clone() else {
            return Ok(());
        };
        if !self.renewal_due(&device) {
            return Ok(());
        }
        self.renew_grant()?;
        for rt in self.groups.values_mut() {
            rt.record.self_update_requested = true;
        }
        self.refresh_me()?;
        self.after_renewal()
    }

    /// `GET /e2ee/me`, refused when another profile answered.
    fn get_own_me(&self) -> Result<ApiMe> {
        let me = self.api.get_me()?;
        if me.profile_id != self.opts.profile_id {
            return Err(E2eeError::code("E2EE_ACCOUNT_MISMATCH"));
        }
        Ok(me)
    }

    /// E2EE_NOT_YOUR_DEVICE alone never justifies a wipe: `/e2ee/me` must
    /// list this device revoked ("revoked"), or expired or absent
    /// ("inactive"); anything else is "unconfirmed".
    pub(crate) fn confirm_own_rejection(&mut self) -> OwnRejection {
        let Some(device) = self.device.clone().filter(|d| d.registered) else {
            return OwnRejection::Unconfirmed;
        };
        let Ok(me) = self.get_own_me() else {
            return OwnRejection::Unconfirmed;
        };
        let own = me
            .devices
            .iter()
            .find(|r| r.device_key.eq_ignore_ascii_case(&device.device_key));
        if own.is_some_and(|r| r.revoked_at.is_some()) {
            return OwnRejection::Revoked;
        }
        if own.is_none() || self.grant_expired(&device) {
            return OwnRejection::Inactive;
        }
        OwnRejection::Unconfirmed
    }

    fn device_info(&mut self, record: &ApiDevice) -> DeviceInfo {
        let now = self.now();
        let verified = self.directory.verify(record, now, None).verified;
        DeviceInfo {
            device_key: record.device_key.to_ascii_lowercase(),
            label: record.label.clone(),
            platform: match record.platform.as_str() {
                "desktop" | "phone" => record.platform.clone(),
                _ => "web".into(),
            },
            created_at: record.created_at,
            last_seen_at: record.last_seen_at,
            expires_at: record.grant.expires_at * 1000,
            revoked_at: record.revoked_at,
            linked_author_proof: record.grant_message.is_some(),
            is_this_device: self
                .device
                .as_ref()
                .is_some_and(|d| d.device_key.eq_ignore_ascii_case(&record.device_key)),
            verified,
        }
    }

    /// `/e2ee/me` without the registered-device precondition (the
    /// device-limit screen lists the devices to revoke).
    fn refresh_me_unchecked(&mut self) -> Result<bool> {
        let me = self.get_own_me()?;
        let now = self.now();
        self.last_me_at = now;
        self.directory.seed(&me.devices, now);
        let infos: Vec<DeviceInfo> = me.devices.iter().map(|r| self.device_info(r)).collect();
        self.this_device = infos.iter().find(|i| i.is_this_device).cloned();
        self.devices = infos;
        self.attachments_enabled = me.attachments_enabled != Some(false);
        let own_key = self.device.as_ref().map(|d| d.device_key.clone());
        let own = me
            .devices
            .iter()
            .find(|r| Some(r.device_key.to_ascii_lowercase()) == own_key);
        // Only a listed revocation counts; a missing device is not proof.
        if self.device.as_ref().is_some_and(|d| d.registered)
            && own.is_some_and(|r| r.revoked_at.is_some())
        {
            return Ok(true);
        }
        if self.device.as_ref().is_some_and(|d| d.provisioned) {
            let status = me
                .key_packages
                .iter()
                .find(|s| Some(s.device_key.to_ascii_lowercase()) == own_key)
                .cloned();
            self.ensure_key_packages(status.as_ref())?;
        }
        Ok(false)
    }

    /// Refreshes the device list and the KeyPackage pool; wipes the state
    /// when `/e2ee/me` lists this device revoked.
    pub fn refresh_me(&mut self) -> Result<()> {
        if self.disposed || !self.device.as_ref().is_some_and(|d| d.registered) {
            return Ok(());
        }
        if self.refresh_me_unchecked()? {
            self.wipe()?;
        }
        Ok(())
    }

    /// This device was revoked: local state is useless; back to
    /// enrollment. The encrypted-backup state goes with it (its chunk key
    /// belongs to this device).
    pub(crate) fn wipe(&mut self) -> Result<()> {
        self.mls = None;
        self.device = None;
        self.last_state = None;
        self.groups.clear();
        self.this_device = None;
        self.untrusted.clear();
        self.clear_stored_state()?;
        self.set_status(EngineStatus::NeedsEnrollment, None);
        Ok(())
    }

    /// The server refused this device: only a revocation `/e2ee/me`
    /// confirms wipes the state; an expired or unlisted device goes back to
    /// `needs-enrollment` with its state kept (enroll renews or resumes it).
    pub(crate) fn on_own_rejected(&mut self) -> Result<()> {
        if self.disposed {
            return Ok(());
        }
        match self.confirm_own_rejection() {
            OwnRejection::Unconfirmed => Ok(()),
            OwnRejection::Revoked => self.wipe(),
            OwnRejection::Inactive => {
                self.set_status(EngineStatus::NeedsEnrollment, None);
                Ok(())
            }
        }
    }

    /// Signs and submits a revocation (2.4) with this device's MLS key.
    fn submit_revocation(&mut self, target: &str) -> Result<ApiDevice> {
        let own = self.own_key()?;
        let revoked_at = self.now().div_euclid(1000);
        let digest = revoke_digest(target, &own, u64::try_from(revoked_at).unwrap_or(0))
            .ok_or(E2eeError::with("E2EE_INVALID_INPUT", "device key"))?;
        let signature = self.mls()?.sign_digest(&digest)?;
        let record = self.api.revoke_device(
            target,
            &ApiRevocation {
                revoker_device_key: own,
                revoked_at,
                signature,
            },
        )?;
        let now = self.now();
        self.directory.seed(std::slice::from_ref(&record), now);
        Ok(record)
    }

    /// Revokes one of this profile's devices; revoking this one wipes it.
    pub fn revoke_device(&mut self, device_key: &str) -> Result<()> {
        self.require_ready()?;
        let target = device_key.to_ascii_lowercase();
        let is_this = self.device.as_ref().is_some_and(|d| d.device_key == target);
        self.submit_revocation(&target)?;
        if is_this {
            return self.wipe();
        }
        self.refresh_me()?;
        let profile = self.opts.profile_id.clone();
        self.after_device_revoked(&profile, &target)
    }

    /// Renames this device on the server.
    pub fn rename_this_device(&mut self, label: &str) -> Result<()> {
        let key = self.own_key()?;
        // A superseded process must stop before changing the account.
        self.checkpoint(&mut [], Extra::skip_wasm())?;
        self.api.rename_device(&key, label)?;
        if let Some(d) = self.device.as_mut() {
            d.label = label.chars().take(48).collect();
        }
        self.checkpoint(&mut [], Extra::device_only())?;
        self.refresh_me()
    }
}
