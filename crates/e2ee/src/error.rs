//! Engine errors carry a stable code; a UI maps codes to copy (contract 12:
//! the engine never returns user-visible strings). The codes are the web's
//! (`lib/e2ee/engine/errors.ts`).

use crate::api::ApiError;
use crate::mls::DeviceError;
use crate::store::StoreError;
use std::fmt;

/// An engine failure.
#[derive(Debug)]
pub enum E2eeError {
    /// A refusal with one of the web's codes (`E2EE_NOT_READY` and so on).
    Engine {
        code: &'static str,
        detail: Option<String>,
    },
    /// A failure that should pause processing and retry later (network).
    Retryable(String),
    /// The delivery service answered with an error.
    Api(ApiError),
    /// The MLS device refused (its message only, never plaintext).
    Mls(DeviceError),
    /// Local state failed. `StoreError::Conflict` stops the engine.
    Store(StoreError),
}

impl E2eeError {
    pub fn code(code: &'static str) -> E2eeError {
        E2eeError::Engine { code, detail: None }
    }

    pub fn with(code: &'static str, detail: impl Into<String>) -> E2eeError {
        E2eeError::Engine {
            code,
            detail: Some(detail.into()),
        }
    }

    /// The web's `errorMessage`: the code, or a short description.
    pub fn message(&self) -> String {
        match self {
            E2eeError::Engine { code, .. } => (*code).to_string(),
            E2eeError::Retryable(m) => m.clone(),
            E2eeError::Api(e) => e.code.clone().unwrap_or_else(|| e.to_string()),
            E2eeError::Mls(e) => e.to_string(),
            E2eeError::Store(StoreError::Conflict) => "E2EE_STATE_CONFLICT".into(),
            E2eeError::Store(e) => e.to_string(),
        }
    }

    /// A network failure, a server error or rate limiting: retry later.
    pub fn is_networkish(&self) -> bool {
        match self {
            E2eeError::Retryable(_) => true,
            E2eeError::Api(e) => e.is_networkish(),
            _ => false,
        }
    }

    /// The API error code, when the delivery service refused.
    pub fn api_code(&self) -> Option<&str> {
        match self {
            E2eeError::Api(e) => e.code.as_deref(),
            _ => None,
        }
    }

    pub fn is_code(&self, code: &str) -> bool {
        matches!(self, E2eeError::Engine { code: c, .. } if *c == code)
    }
}

impl fmt::Display for E2eeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            E2eeError::Engine {
                code,
                detail: Some(d),
            } => write!(f, "{code} ({d})"),
            other => f.write_str(&other.message()),
        }
    }
}

impl std::error::Error for E2eeError {}

impl From<ApiError> for E2eeError {
    fn from(e: ApiError) -> Self {
        E2eeError::Api(e)
    }
}

impl From<DeviceError> for E2eeError {
    fn from(e: DeviceError) -> Self {
        E2eeError::Mls(e)
    }
}

impl From<StoreError> for E2eeError {
    fn from(e: StoreError) -> Self {
        E2eeError::Store(e)
    }
}

pub type Result<T> = std::result::Result<T, E2eeError>;
