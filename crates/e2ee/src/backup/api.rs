//! The backup routes (`/e2ee/backup*`, the web's `lib/e2ee/backup/api.ts`).

use crate::api::{ApiError, ApiResult, HttpE2eeApi};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBackup {
    pub backup_id: String,
    /// The base64 key envelope.
    pub envelope: String,
    pub active: bool,
    pub chunk_count: u64,
    #[serde(default)]
    pub size: u64,
    pub next_seq: u64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub activated_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBackupStatus {
    pub backup: Option<ApiBackup>,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub quota_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBackupChunk {
    pub seq: u64,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBackupChunkPage {
    pub items: Vec<ApiBackupChunk>,
    pub next_after_seq: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBackupChunkData {
    pub seq: u64,
    pub data: String,
}

/// Every backup endpoint the manager uses. Tests inject a fake.
pub trait E2eeBackupApi: Send {
    fn get_status(&self) -> ApiResult<ApiBackupStatus>;
    fn get_backup(&self, backup_id: &str) -> ApiResult<ApiBackup>;
    fn create_backup(
        &self,
        backup_id: &str,
        envelope: &str,
        device_key: &str,
    ) -> ApiResult<ApiBackup>;
    fn activate(&self, backup_id: &str, device_key: &str) -> ApiResult<ApiBackup>;
    /// Appends at `expected_seq`; another next seq is 409
    /// `E2EE_BACKUP_SEQ_CONFLICT` (another device appended first).
    fn append_chunk(
        &self,
        backup_id: &str,
        device_key: &str,
        data: &str,
        expected_seq: u64,
    ) -> ApiResult<ApiBackupChunk>;
    fn list_chunks(
        &self,
        backup_id: &str,
        after_seq: u64,
        limit: u32,
    ) -> ApiResult<ApiBackupChunkPage>;
    fn get_chunk(&self, backup_id: &str, seq: u64) -> ApiResult<ApiBackupChunkData>;
    fn compact(&self, backup_id: &str, device_key: &str, through_seq: u64) -> ApiResult<ApiBackup>;
    /// Deletes every backup of the profile.
    fn delete_all(&self) -> ApiResult<()>;
}

fn parse<T: serde::de::DeserializeOwned>(v: Value) -> ApiResult<T> {
    serde_json::from_value(v).map_err(|e| ApiError::new(0, None, &format!("backup response: {e}")))
}

impl E2eeBackupApi for HttpE2eeApi {
    fn get_status(&self) -> ApiResult<ApiBackupStatus> {
        parse(self.raw_get("e2ee/backup")?)
    }

    fn get_backup(&self, id: &str) -> ApiResult<ApiBackup> {
        parse(self.raw_get(&format!("e2ee/backups/{}", client_core::api::encode(id)))?)
    }

    fn create_backup(&self, id: &str, envelope: &str, device_key: &str) -> ApiResult<ApiBackup> {
        parse(self.raw_post(
            "e2ee/backups",
            &json!({ "backup_id": id, "envelope": envelope, "device_key": device_key }),
        )?)
    }

    fn activate(&self, id: &str, device_key: &str) -> ApiResult<ApiBackup> {
        parse(self.raw_post(
            &format!("e2ee/backups/{}/activate", client_core::api::encode(id)),
            &json!({ "device_key": device_key }),
        )?)
    }

    fn append_chunk(
        &self,
        id: &str,
        device_key: &str,
        data: &str,
        expected_seq: u64,
    ) -> ApiResult<ApiBackupChunk> {
        parse(self.raw_post(
            &format!("e2ee/backups/{}/chunks", client_core::api::encode(id)),
            &json!({ "device_key": device_key, "data": data, "expected_seq": expected_seq }),
        )?)
    }

    fn list_chunks(&self, id: &str, after_seq: u64, limit: u32) -> ApiResult<ApiBackupChunkPage> {
        parse(self.raw_get(&format!(
            "e2ee/backups/{}/chunks?after_seq={after_seq}&limit={limit}",
            client_core::api::encode(id)
        ))?)
    }

    fn get_chunk(&self, id: &str, seq: u64) -> ApiResult<ApiBackupChunkData> {
        parse(self.raw_get(&format!(
            "e2ee/backups/{}/chunks/{seq}",
            client_core::api::encode(id)
        ))?)
    }

    fn compact(&self, id: &str, device_key: &str, through_seq: u64) -> ApiResult<ApiBackup> {
        parse(self.raw_post(
            &format!("e2ee/backups/{}/compact", client_core::api::encode(id)),
            &json!({ "device_key": device_key, "through_seq": through_seq }),
        )?)
    }

    fn delete_all(&self) -> ApiResult<()> {
        self.raw_delete("e2ee/backup")?;
        Ok(())
    }
}
