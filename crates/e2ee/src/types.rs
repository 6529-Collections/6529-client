//! The engine's public state names (contract section 12), the same words as
//! the web's `lib/e2ee/types.ts` so a UI, a log line or a test reads the
//! same on both sides.

use serde::{Deserialize, Serialize};

/// The engine's status (`E2eeEngineStatus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineStatus {
    /// The platform lacks what the engine needs.
    Unsupported,
    Loading,
    /// No device for this profile on this machine.
    NeedsEnrollment,
    /// Waiting for the wallet's grant or the registration.
    Enrolling,
    Ready,
    /// The profile has the maximum of active devices: revoke one first.
    DeviceLimit,
    Error,
}

impl EngineStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineStatus::Unsupported => "unsupported",
            EngineStatus::Loading => "loading",
            EngineStatus::NeedsEnrollment => "needs-enrollment",
            EngineStatus::Enrolling => "enrolling",
            EngineStatus::Ready => "ready",
            EngineStatus::DeviceLimit => "device-limit",
            EngineStatus::Error => "error",
        }
    }
}

impl std::fmt::Display for EngineStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_words_are_the_webs() {
        let all = [
            (EngineStatus::Unsupported, "unsupported"),
            (EngineStatus::Loading, "loading"),
            (EngineStatus::NeedsEnrollment, "needs-enrollment"),
            (EngineStatus::Enrolling, "enrolling"),
            (EngineStatus::Ready, "ready"),
            (EngineStatus::DeviceLimit, "device-limit"),
            (EngineStatus::Error, "error"),
        ];
        for (status, word) in all {
            assert_eq!(status.as_str(), word);
            assert_eq!(
                serde_json::to_string(&status).unwrap(),
                format!("\"{word}\"")
            );
        }
    }
}
