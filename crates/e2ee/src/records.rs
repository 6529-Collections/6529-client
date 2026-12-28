//! The records the engine persists per profile (the web's `lib/e2ee/records.ts`,
//! contract 8.7), with the web's field names on the wire so a record reads
//! the same on both sides (and the history backup, which carries messages,
//! is one format).
//!
//! Record format version: [`RECORD_FORMAT`]. A store refuses records of
//! another version instead of guessing.

use crate::payload::{Payload, PayloadAttachment};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The version of every record in this module, stored with each one.
pub const RECORD_FORMAT: u32 = 1;

/// 0x004F, `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (X-Wing,
/// contract 3.6): the suite encrypted messages launched on, and the suite a
/// version-1 grant is valid for.
pub const E2EE_CIPHERSUITE_AES128: u16 = 0x004f;

/// The suite this client creates devices, KeyPackages and groups on (the
/// host passes it in `EngineOptions`; this is the default): 0x004E (D172).
/// New devices enroll with a version-2 grant for {0x004E}; a stored device
/// whose grant does not admit it moves over, keeping its history. The
/// backend accepts 0x004F only until the end of 1 December 2026 (UTC).
pub const E2EE_CIPHERSUITE: u16 = E2EE_CIPHERSUITE_AES256;

/// 0x004E, `MLS_256_MLKEM768X25519_AES256GCM_SHA384_Ed25519`: X-Wing with
/// AES-256-GCM and SHA-384, the suite devices are moving to.
pub const E2EE_CIPHERSUITE_AES256: u16 = 0x004e;

/// The suites the backend accepts (D172): a device may join a group only
/// on one of these.
pub const E2EE_ACCEPTED_CIPHERSUITES: [u16; 2] = [E2EE_CIPHERSUITE_AES128, E2EE_CIPHERSUITE_AES256];

/// Whether a grant may name `suite`.
pub fn is_accepted_ciphersuite(suite: u16) -> bool {
    E2EE_ACCEPTED_CIPHERSUITES.contains(&suite)
}

fn grant_v1() -> u8 {
    1
}

fn is_v1(v: &u8) -> bool {
    *v == 1
}

/// Contract 4.1 `ApiE2eeDeviceGrant`: what a wallet granted an MLS key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrant {
    /// 1: one suite (`ciphersuite`); 2: a set (`ciphersuites`, D172).
    #[serde(default = "grant_v1", skip_serializing_if = "is_v1")]
    pub version: u8,
    pub wallet: String,
    pub device_key: String,
    /// Version 1: the suite. Version 2: the lowest of the set, for readers
    /// that predate version 2 only.
    pub ciphersuite: u16,
    /// Version 2: the signed set, canonical (1 to 4, strictly ascending).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ciphersuites: Vec<u16>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub origin: String,
}

impl DeviceGrant {
    /// The suites the wallet signed.
    pub fn signed_suites(&self) -> Vec<u16> {
        if self.version == 2 {
            self.ciphersuites.clone()
        } else {
            vec![self.ciphersuite]
        }
    }
}

/// Trust on first use for device owners (the web's `StoredTrust`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTrust {
    /// Profile id to the lowercase wallets pinned for that person.
    pub wallets: BTreeMap<String, Vec<String>>,
    /// Device keys the user added explicitly (new or unverified wallet).
    pub approved: Vec<String>,
    /// Device keys whose new-wallet notice the user dismissed.
    pub ignored: Vec<String>,
}

/// Where a device runs (contract 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Web,
    Desktop,
    Phone,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Web => "web",
            Platform::Desktop => "desktop",
            Platform::Phone => "phone",
        }
    }
}

/// This profile's device (the web's `StoredDevice`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredDevice {
    pub profile_id: String,
    pub device_key: String,
    pub wallet: String,
    pub grant: DeviceGrant,
    pub grant_id: String,
    pub wallet_signature: String,
    /// False until the server registered the device.
    pub registered: bool,
    /// The combined grant that also granted this MLS key (NC8 on the web,
    /// the EIP-712 app grant here); registration then needs no new prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_grant_id: Option<String>,
    /// True once the credential is set and the first KeyPackages uploaded.
    pub provisioned: bool,
    pub label: String,
    pub platform: Platform,
    pub created_at: i64,
    /// When the current last-resort KeyPackage was uploaded (ms).
    pub last_resort_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<StoredTrust>,
}

/// Contract 3.5 group context extension value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMetadata {
    pub v: u32,
    pub g: String,
    pub kind: ConversationKind,
    pub name: Option<String>,
    pub admins: Vec<String>,
    pub created_by: String,
    pub history: String,
}

/// A DM or a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConversationKind {
    Dm,
    Group,
}

/// One leaf of a group as the MLS device reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaf {
    pub leaf: u32,
    pub device_key: String,
    pub identity: String,
}

/// A member leaf with its owner, when known.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredMember {
    pub device_key: String,
    pub profile_id: Option<String>,
    pub leaf: u32,
    pub identity: String,
}

/// When a leaf last committed or was added.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafActivity {
    pub at: i64,
    /// False when only the join time is known (history before joining).
    pub known: bool,
}

/// This device's commit, persisted before it is submitted (8.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingCommitRecord {
    pub epoch: u64,
    pub entry_hash: String,
    pub added: Vec<Leaf>,
    pub removed: Vec<Leaf>,
    pub metadata_after: Option<GroupMetadata>,
    pub self_update: bool,
    pub new_epoch_fp: String,
    pub created_at: i64,
}

/// The state names of a conversation, as the web's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupStatus {
    Active,
    Invalid,
    Left,
    Removed,
    /// Known only from a history backup; read-only until this device joins.
    Restored,
    /// Made under an earlier MLS ciphersuite (D172): the history stays
    /// readable on this device, the MLS state is gone, and it is read-only.
    /// `restart` continues it on the current suite.
    Superseded,
}

impl GroupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupStatus::Active => "active",
            GroupStatus::Invalid => "invalid",
            GroupStatus::Left => "left",
            GroupStatus::Removed => "removed",
            GroupStatus::Restored => "restored",
            GroupStatus::Superseded => "superseded",
        }
    }
}

/// One conversation (the web's `StoredGroup`, without its UI summary).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredGroup {
    pub g: String,
    pub status: GroupStatus,
    pub metadata: GroupMetadata,
    /// Last processed log seq.
    pub cursor: u64,
    pub epoch: u64,
    pub epoch_fp: String,
    /// Recent epoch to epoch_fp (split-view detection, 8.1.3).
    pub epoch_fps: BTreeMap<String, String>,
    pub commit_key: String,
    pub members: Vec<StoredMember>,
    pub split_view: bool,
    pub invalid_reason: Option<String>,
    pub delayed: bool,
    /// Device keys whose principal proposed leaving (STRICT removals).
    pub leaving: Vec<String>,
    /// Device keys whose grant failed verification when seen (STRICT).
    pub bad_grants: Vec<String>,
    pub activity: BTreeMap<String, LeafActivity>,
    pub last_self_update_at: i64,
    pub self_update_requested: bool,
    pub roster_check_needed: bool,
    /// Seqs of this device's own messages (it cannot decrypt its own).
    pub sent_seqs: Vec<u64>,
    /// This device's own sent edits, deletes and reactions by seq, until the
    /// log reaches them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sent_changes: BTreeMap<u64, Payload>,
    /// Messages as the log has them, while this device's own changes to them
    /// are ahead of it. A refused change goes back to this.
    ///
    /// A record written before this field existed has no snapshot for a
    /// change that was already queued then: if its first send after the
    /// upgrade is refused, the old optimism stays shown until the log next
    /// brings an entry for that message (a migration limit, not repaired).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settled: BTreeMap<String, StoredMessage>,
    pub read_seq: u64,
    pub created_at: i64,
    pub joined_at: i64,
    pub updated_at: i64,
    pub pending_commit: Option<PendingCommitRecord>,
    /// The group's MLS ciphersuite; it never changes. Records written before
    /// 0x004E existed are 0x004F.
    #[serde(default = "aes128_suite")]
    pub ciphersuite: u16,
    /// The conversation that continues this one (a superseded group's
    /// restart).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<String>,
    /// The conversation this one continues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<String>,
}

fn aes128_suite() -> u16 {
    E2EE_CIPHERSUITE_AES128
}

/// What moving this device off an earlier suite left behind (D172), kept
/// until the device enrolls again: how many conversations became
/// superseded, and the trust pins the next device record carries on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteMove {
    pub superseded: usize,
    /// The suites the dropped device's grant named.
    pub from: Vec<u16>,
    pub to: u16,
    pub at: i64,
    pub trust: Option<StoredTrust>,
}

/// Timeline notice codes (contract 8.6), as the web's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeType {
    Created,
    Joined,
    Left,
    Removed,
    DeviceAdded,
    DeviceRemoved,
    Renamed,
    AdminsChanged,
    SafetyCodeChanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredNotice {
    #[serde(rename = "type")]
    pub kind: NoticeType,
    pub actor_profile_id: Option<String>,
    pub target_profile_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One signed payload exactly as received, enough for a verifiable report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedVersion {
    pub epoch: u64,
    pub body: String,
    pub sig: String,
    pub sender_device_key: String,
}

/// A message or a notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageKind {
    Message,
    Notice,
}

/// One timeline entry (the web's `StoredMessage`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredMessage {
    pub id: String,
    pub g: String,
    pub seq: u64,
    pub kind: MessageKind,
    pub sender_profile_id: Option<String>,
    pub sender_device_key: Option<String>,
    pub ts: i64,
    pub server_ts: i64,
    pub text: String,
    pub mentions: Vec<String>,
    pub reply: Option<String>,
    /// Includes the per-file key material; never leaves the engine.
    pub attachments: Vec<PayloadAttachment>,
    pub edited_at: Option<i64>,
    pub deleted: bool,
    pub reactions: BTreeMap<String, Vec<String>>,
    pub sig_ok: bool,
    pub undecryptable: bool,
    #[serde(default)]
    pub pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<StoredNotice>,
    /// Epoch, exact body bytes (base64) and sig64 for verifiable reports.
    pub epoch: Option<u64>,
    pub body: Option<String>,
    pub sig: Option<String>,
    /// The latest applied edit's own signed payload; `Some(None)` when that
    /// edit has no signed copy (this device's own edit).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub latest_edit: Option<Option<SignedVersion>>,
    /// Set when the message was moved from an unencrypted DM (D146); kept
    /// as received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported: Option<serde_json::Value>,
}

/// `Option<Option<T>>` as absent / `null` / value, like the web's
/// optional-and-nullable fields.
mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T: Serialize, S: Serializer>(
        value: &Option<Option<T>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(inner) => inner.serialize(s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Option<T>>, D::Error> {
        Option::<T>::deserialize(d).map(Some)
    }
}

/// The total order the web pages history in (`history-order.ts`): sent
/// before pending, then by seq (pending: by sender time), notices before
/// messages at the same seq, then by id.
pub fn history_key(m: &StoredMessage) -> (u8, i64, u8, String) {
    let order = if m.pending {
        m.ts
    } else {
        i64::try_from(m.seq).unwrap_or(i64::MAX)
    };
    (
        u8::from(m.pending),
        order,
        u8::from(m.kind == MessageKind::Message),
        m.id.clone(),
    )
}

/// The ciphertext last submitted for an outbox item (lets a crashed send be
/// recognized in the log).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedOutboxMessage {
    pub epoch: u64,
    pub data: String,
    pub epoch_fp: String,
}

/// A content-free notification hint (7.3): a profile id and a kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyHint {
    pub profile_id: String,
    pub kind: NotifyKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyKind {
    Message,
    Mention,
    Reply,
}

/// A payload waiting to be encrypted and sent (8.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredOutboxItem {
    pub id: String,
    pub g: String,
    pub payload: Payload,
    pub notify: Vec<NotifyHint>,
    pub created_at: i64,
    pub sealed: Option<SealedOutboxMessage>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: &str, seq: u64, pending: bool, kind: MessageKind, ts: i64) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            g: "0x00".into(),
            seq,
            kind,
            sender_profile_id: None,
            sender_device_key: None,
            ts,
            server_ts: ts,
            text: String::new(),
            mentions: vec![],
            reply: None,
            attachments: vec![],
            edited_at: None,
            deleted: false,
            reactions: BTreeMap::new(),
            sig_ok: true,
            undecryptable: false,
            pending,
            notice: None,
            epoch: None,
            body: None,
            sig: None,
            latest_edit: None,
            imported: None,
        }
    }

    #[test]
    fn history_order_matches_the_web() {
        let mut list = [
            message("b", 0, true, MessageKind::Message, 5),
            message("z", 7, false, MessageKind::Message, 1),
            message("a", 7, false, MessageKind::Notice, 9),
            message("c", 3, false, MessageKind::Message, 2),
            message("a", 0, true, MessageKind::Message, 4),
        ];
        list.sort_by_key(history_key);
        let ids: Vec<(&str, bool)> = list.iter().map(|m| (m.id.as_str(), m.pending)).collect();
        assert_eq!(
            ids,
            [
                ("c", false),
                ("a", false),
                ("z", false),
                ("a", true),
                ("b", true)
            ]
        );
    }

    #[test]
    fn latest_edit_keeps_absent_null_and_value_apart() {
        let mut m = message("a", 1, false, MessageKind::Message, 1);
        let absent = serde_json::to_value(&m).unwrap();
        assert!(absent.get("latestEdit").is_none());
        m.latest_edit = Some(None);
        let null = serde_json::to_value(&m).unwrap();
        assert!(null["latestEdit"].is_null());
        let back: StoredMessage = serde_json::from_value(null).unwrap();
        assert_eq!(back.latest_edit, Some(None));
        let back: StoredMessage = serde_json::from_value(absent).unwrap();
        assert_eq!(back.latest_edit, None);
    }

    #[test]
    fn names_on_the_wire_are_the_webs() {
        let notice = StoredNotice {
            kind: NoticeType::SafetyCodeChanged,
            actor_profile_id: None,
            target_profile_ids: vec![],
            detail: None,
        };
        assert_eq!(
            serde_json::to_string(&notice).unwrap(),
            r#"{"type":"safety_code_changed","actorProfileId":null,"targetProfileIds":[]}"#
        );
        assert_eq!(
            serde_json::to_string(&GroupStatus::Restored).unwrap(),
            "\"restored\""
        );
        assert_eq!(
            serde_json::to_string(&Platform::Desktop).unwrap(),
            "\"desktop\""
        );
    }
}
