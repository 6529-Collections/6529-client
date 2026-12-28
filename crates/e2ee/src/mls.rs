//! A typed facade over the shared OpenMLS device (contract section 10), the
//! native twin of the web's `lib/e2ee/mls-adapter.ts`: the device returns
//! JSON, this module reads it into types. Errors carry the device's message
//! only, never plaintext.

use crate::records::{GroupMetadata, Leaf};
use client_mls::codec;
use client_mls::{Device, MlsError};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PendingProposal {
    pub proposer: Leaf,
    pub remove: Leaf,
}

/// `null` (a group this device is no longer an active member of) as "".
/// Summaries from a module before 0x004E carry no suite: theirs was 0x004F.
fn default_suite() -> u16 {
    client_mls::CIPHERSUITE
}

fn null_as_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct GroupSummary {
    pub g: String,
    /// The group's suite; it never changes.
    #[serde(default = "default_suite")]
    pub ciphersuite: u16,
    pub epoch: u64,
    /// Empty once this device is no longer an active member.
    #[serde(deserialize_with = "null_as_empty")]
    pub epoch_fp: String,
    #[serde(deserialize_with = "null_as_empty")]
    pub commit_key: String,
    pub own_device_key: String,
    pub own_leaf: u32,
    pub metadata: GroupMetadata,
    pub members: Vec<Leaf>,
    #[serde(default)]
    pub pending_proposals: Vec<PendingProposal>,
}

/// What a commit does (`WasmCommitOps`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CommitOps {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub add_key_packages: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_device_keys: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_pending_proposals: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<GroupMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_update: Option<bool>,
}

impl CommitOps {
    pub fn is_empty(&self) -> bool {
        self == &CommitOps::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct EntryOut {
    pub kind: crate::api::EntryKind,
    pub epoch: u64,
    pub data: String,
    pub entry_hash: String,
    pub epoch_commitment: String,
    pub next_commit_key: String,
    pub signature: String,
    pub padded_len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CommitResult {
    pub entry: EntryOut,
    pub welcome: Option<String>,
    #[serde(default)]
    pub ratchet_tree: Option<String>,
    pub added: Vec<Leaf>,
    pub removed: Vec<Leaf>,
    pub new_epoch: u64,
    pub new_epoch_fp: String,
}

/// Someone else's commit, staged until the engine accepts or rejects it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct StagedSummary {
    pub sender: Leaf,
    pub added: Vec<Leaf>,
    pub removed: Vec<Leaf>,
    pub metadata_before: GroupMetadata,
    pub metadata_after: GroupMetadata,
    pub self_removed: bool,
    pub new_epoch: u64,
    pub new_epoch_fp: Option<String>,
    pub declared_ok: Option<bool>,
    #[serde(default)]
    pub sender_leaf_after: Option<Leaf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ProposalSummary {
    pub sender: Leaf,
    pub remove: Option<Leaf>,
    #[serde(default)]
    pub stored: Option<bool>,
    #[serde(default)]
    pub own: Option<bool>,
}

/// What processing one entry produced.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ProcessResult {
    Commit(Box<StagedSummary>),
    Proposal(ProposalSummary),
    Own,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct WelcomeSummary {
    pub g: String,
    /// The group's suite, known before the Welcome is accepted.
    #[serde(default = "default_suite")]
    pub ciphersuite: u16,
    pub epoch: u64,
    pub epoch_fp: String,
    pub metadata: GroupMetadata,
    pub members: Vec<Leaf>,
    pub sender: Leaf,
    pub commit_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Encrypted {
    pub epoch: u64,
    pub data: String,
    pub epoch_fp: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Decrypted {
    pub sender: Leaf,
    /// Base64 body bytes.
    pub body: String,
    pub sig_ok: bool,
    pub epoch: u64,
    #[serde(default)]
    pub sig: Option<String>,
    #[serde(default)]
    pub epoch_fp: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct KeyPackage {
    pub data: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct RosterSignature {
    pub epoch: u64,
    pub signature: String,
}

/// A device failure (its code and message; never plaintext).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceError(pub String);

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DeviceError {}

impl From<MlsError> for DeviceError {
    fn from(e: MlsError) -> Self {
        DeviceError(e.to_string())
    }
}

pub type DeviceResult<T> = Result<T, DeviceError>;

fn read<T: DeserializeOwned>(json: Result<String, MlsError>) -> DeviceResult<T> {
    let json = json?;
    serde_json::from_str(&json)
        .map_err(|e| DeviceError(format!("MLS module returned unexpected JSON: {e}")))
}

fn to_json<T: Serialize>(v: &T) -> DeviceResult<String> {
    serde_json::to_string(v).map_err(|e| DeviceError(e.to_string()))
}

/// One MLS device: its Ed25519 signature key, credential and groups.
pub struct MlsClient {
    device: Device,
}

impl fmt::Debug for MlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlsClient")
            .field("device_key", &self.device.device_key())
            .finish_non_exhaustive()
    }
}

impl MlsClient {
    pub fn create() -> DeviceResult<MlsClient> {
        Ok(MlsClient {
            device: Device::create()?,
        })
    }

    pub fn load(state: &[u8]) -> DeviceResult<MlsClient> {
        Ok(MlsClient {
            device: Device::load(state)?,
        })
    }

    pub fn export_state(&self) -> DeviceResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(self.device.export_state()?))
    }

    pub fn device_key(&self) -> String {
        self.device.device_key().to_ascii_lowercase()
    }

    pub fn set_credential(&mut self, identity: &str) -> DeviceResult<()> {
        Ok(self.device.set_credential(identity)?)
    }

    pub fn credential_identity(&self) -> Option<String> {
        self.device.credential_identity()
    }

    pub fn sign_digest(&self, digest32: &[u8; 32]) -> DeviceResult<String> {
        Ok(self.device.sign_digest(digest32)?)
    }

    /// KeyPackages on `suite` (one of `client_mls::SUPPORTED_CIPHERSUITES`).
    pub fn create_key_packages_for(
        &self,
        suite: u16,
        count: u32,
        last_resort: bool,
        lifetime_secs: u64,
    ) -> DeviceResult<Vec<KeyPackage>> {
        let suite = client_mls::supported_ciphersuite(suite).map_err(DeviceError::from)?;
        read(
            self.device
                .create_key_packages_for(suite, count, last_resort, lifetime_secs),
        )
    }

    /// A new group on `suite` (one of `client_mls::SUPPORTED_CIPHERSUITES`).
    pub fn create_group_for(
        &mut self,
        suite: u16,
        g: &str,
        metadata: &GroupMetadata,
    ) -> DeviceResult<GroupSummary> {
        let suite = client_mls::supported_ciphersuite(suite).map_err(DeviceError::from)?;
        let json = to_json(metadata)?;
        read(self.device.create_group_for(suite, g, &json))
    }

    pub fn create_key_packages(
        &self,
        count: u32,
        last_resort: bool,
        lifetime_secs: u64,
    ) -> DeviceResult<Vec<KeyPackage>> {
        read(
            self.device
                .create_key_packages(count, last_resort, lifetime_secs),
        )
    }

    pub fn create_group(
        &mut self,
        g: &str,
        metadata: &GroupMetadata,
    ) -> DeviceResult<GroupSummary> {
        let json = to_json(metadata)?;
        read(self.device.create_group(g, &json))
    }

    pub fn group_summary(&self, g: &str) -> DeviceResult<GroupSummary> {
        read(self.device.group_summary(g))
    }

    pub fn has_group(&self, g: &str) -> bool {
        self.device.has_group(g)
    }

    pub fn delete_group(&mut self, g: &str) -> DeviceResult<()> {
        Ok(self.device.delete_group(g)?)
    }

    pub fn create_commit(&mut self, g: &str, ops: &CommitOps) -> DeviceResult<CommitResult> {
        let json = to_json(ops)?;
        read(self.device.create_commit(g, &json))
    }

    pub fn merge_pending(&mut self, g: &str) -> DeviceResult<GroupSummary> {
        read(self.device.merge_pending(g))
    }

    pub fn discard_pending(&mut self, g: &str) -> DeviceResult<()> {
        Ok(self.device.discard_pending(g)?)
    }

    pub fn propose_remove(
        &mut self,
        g: &str,
        device_keys: &[String],
    ) -> DeviceResult<Vec<EntryOut>> {
        let json = to_json(&device_keys)?;
        read(self.device.propose_remove(g, &json))
    }

    pub fn drop_proposals(&mut self, g: &str, device_key: &str) -> DeviceResult<u32> {
        Ok(self.device.drop_proposals(g, device_key)?)
    }

    pub fn process_entry(
        &mut self,
        g: &str,
        item: &serde_json::Value,
    ) -> DeviceResult<ProcessResult> {
        let json = to_json(item)?;
        read(self.device.process_entry(g, &json))
    }

    pub fn accept_staged(&mut self, g: &str) -> DeviceResult<GroupSummary> {
        read(self.device.accept_staged(g))
    }

    pub fn reject_staged(&mut self, g: &str) -> DeviceResult<()> {
        Ok(self.device.reject_staged(g)?)
    }

    pub fn join_welcome(
        &mut self,
        g: &str,
        welcome_b64: &str,
        ratchet_tree_b64: Option<&str>,
    ) -> DeviceResult<WelcomeSummary> {
        let welcome = codec::unb64(welcome_b64, "welcome")?;
        let tree = ratchet_tree_b64
            .map(|t| codec::unb64(t, "ratchet tree"))
            .transpose()?;
        read(self.device.join_welcome(g, &welcome, tree.as_deref()))
    }

    pub fn accept_welcome(&mut self, g: &str) -> DeviceResult<GroupSummary> {
        read(self.device.accept_welcome(g))
    }

    pub fn reject_welcome(&mut self, g: &str) -> DeviceResult<()> {
        Ok(self.device.reject_welcome(g)?)
    }

    pub fn encrypt_message(&mut self, g: &str, body: &[u8]) -> DeviceResult<Encrypted> {
        read(self.device.encrypt_message(g, body))
    }

    pub fn decrypt_message(
        &mut self,
        g: &str,
        item: &serde_json::Value,
    ) -> DeviceResult<Decrypted> {
        let json = to_json(item)?;
        read(self.device.decrypt_message(g, &json))
    }

    pub fn sign_roster(&self, g: &str, device_keys: &[String]) -> DeviceResult<RosterSignature> {
        let json = to_json(&device_keys)?;
        read(self.device.sign_roster(g, &json))
    }
}

/// Ed25519 verification of a 32-byte digest (the web's `verifyEd25519`).
pub fn verify_ed25519(public_key: &str, digest32: &[u8; 32], sig: &str) -> bool {
    let Ok(pk) = codec::parse_hex_n::<32>(public_key, "public key") else {
        return false;
    };
    let Ok(sig) = codec::parse_hex_n::<64>(sig, "signature") else {
        return false;
    };
    codec::verify32(&pk, digest32, &sig)
}

/// 2.4 revocation digest.
pub fn revoke_digest(target: &str, revoker: &str, revoked_at_secs: u64) -> Option<[u8; 32]> {
    let t = codec::parse_hex_n::<32>(target, "target").ok()?;
    let r = codec::parse_hex_n::<32>(revoker, "revoker").ok()?;
    Some(codec::revoke_digest(&t, &r, revoked_at_secs))
}

/// 4.1 roster digest over the sorted, deduplicated device keys.
pub fn roster_digest(g: &str, epoch: u64, device_keys: &[String]) -> Option<[u8; 32]> {
    let gb = codec::parse_g(g).ok()?;
    let mut keys = Vec::with_capacity(device_keys.len());
    for k in device_keys {
        keys.push(codec::parse_hex_n::<32>(k, "device key").ok()?);
    }
    keys.sort();
    keys.dedup();
    Some(codec::roster_digest(&gb, epoch, &keys))
}

/// `fp` as the safety code shows it: `abcd efgh ijkl mnop`.
pub fn safety_code(epoch_fp: &str) -> String {
    epoch_fp
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_signs_what_verify_accepts() {
        let device = MlsClient::create().unwrap();
        let digest = [7u8; 32];
        let sig = device.sign_digest(&digest).unwrap();
        assert!(verify_ed25519(&device.device_key(), &digest, &sig));
        assert!(!verify_ed25519(&device.device_key(), &[8u8; 32], &sig));
        assert!(!verify_ed25519("0x00", &digest, &sig));
    }

    #[test]
    fn state_round_trips() {
        let mut device = MlsClient::create().unwrap();
        device.set_credential("6529-e2ee-v1:0x00:0x00").unwrap();
        let state = device.export_state().unwrap();
        let back = MlsClient::load(&state).unwrap();
        assert_eq!(back.device_key(), device.device_key());
        assert_eq!(back.credential_identity(), device.credential_identity());
    }

    /// The device makes KeyPackages and groups on either suite, and says
    /// which: a KeyPackage's MLS 1.0 header (version 0x0001, then the
    /// suite) is what the server reads.
    #[test]
    fn key_packages_and_groups_on_either_suite() {
        let mut device = MlsClient::create().unwrap();
        device
            .set_credential("6529-e2ee-v1:0x0000000000000000000000000000000000000001:0x01")
            .unwrap();
        for suite in client_mls::SUPPORTED_CIPHERSUITES {
            let kp = device
                .create_key_packages_for(suite, 2, false, 86_400)
                .unwrap();
            assert_eq!(kp.len(), 2);
            let bytes = client_mls::codec::unb64(&kp[0].data, "kp").unwrap();
            assert_eq!(bytes[..4], [0, 1, (suite >> 8) as u8, suite as u8]);
            let g = format!("0x{}", hex_byte(suite as u8).repeat(32));
            let meta = GroupMetadata {
                v: 1,
                g: g.clone(),
                kind: crate::records::ConversationKind::Group,
                name: Some("suites".into()),
                admins: vec!["p".into()],
                created_by: "p".into(),
                history: "from_join".into(),
            };
            assert_eq!(
                device
                    .create_group_for(suite, &g, &meta)
                    .unwrap()
                    .ciphersuite,
                suite
            );
            assert_eq!(device.group_summary(&g).unwrap().ciphersuite, suite);
        }
        // The default is unchanged.
        let kp = device.create_key_packages(1, false, 86_400).unwrap();
        let bytes = client_mls::codec::unb64(&kp[0].data, "kp").unwrap();
        assert_eq!(bytes[2..4], client_mls::CIPHERSUITE.to_be_bytes());
        assert!(
            device
                .create_key_packages_for(0x0001, 1, false, 86_400)
                .is_err()
        );
    }

    fn hex_byte(b: u8) -> String {
        format!("{b:02x}")
    }

    #[test]
    fn roster_digest_sorts_and_dedups() {
        let g = format!("0x{}", "11".repeat(32));
        let a = format!("0x{}", "aa".repeat(32));
        let b = format!("0x{}", "bb".repeat(32));
        assert_eq!(
            roster_digest(&g, 3, &[a.clone(), b.clone()]),
            roster_digest(&g, 3, &[b, a.clone(), a])
        );
        assert_eq!(safety_code("0123456789abcdef"), "0123 4567 89ab cdef");
    }
}
