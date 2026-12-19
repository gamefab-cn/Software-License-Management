use std::fmt;

pub mod codes {
    pub const OK: &str = "OK";
    pub const LIC_NOT_FOUND: &str = "LIC_NOT_FOUND";
    pub const LIC_EXPIRED: &str = "LIC_EXPIRED";
    pub const LIC_NOT_YET_VALID: &str = "LIC_NOT_YET_VALID";
    pub const LIC_MAINTENANCE_EXPIRED: &str = "LIC_MAINTENANCE_EXPIRED";
    pub const LIC_REVOKED: &str = "LIC_REVOKED";
    pub const LIC_SUSPENDED: &str = "LIC_SUSPENDED";
    pub const SEAT_LIMIT_EXCEEDED: &str = "SEAT_LIMIT_EXCEEDED";
    pub const REHOST_LIMIT_EXCEEDED: &str = "REHOST_LIMIT_EXCEEDED";
    pub const FINGERPRINT_MISMATCH: &str = "FINGERPRINT_MISMATCH";
    pub const CLOCK_ROLLBACK_DETECTED: &str = "CLOCK_ROLLBACK_DETECTED";
    pub const NONCE_REPLAY_OR_SIG_INVALID: &str = "NONCE_REPLAY_OR_SIG_INVALID";
    pub const TOMBSTONE_BLOCKED: &str = "LICENSE_TOMBSTONED";
    pub const QUOTA_EXCEEDED: &str = "QUOTA_EXCEEDED";
    pub const NOT_ACTIVATED: &str = "NOT_ACTIVATED";
    pub const KEY_NOT_FOUND: &str = "KEY_NOT_FOUND";
    pub const FEATURE_NOT_ENABLED: &str = "FEATURE_NOT_ENABLED";
    pub const DECRYPTION_FAILED: &str = "DECRYPTION_FAILED";
    pub const INVALID_ARGUMENT: &str = "INVALID_ARGUMENT";
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
}

#[derive(Debug, Clone)]
pub struct LicenseError {
    pub code: String,
    pub message: String,
}

impl LicenseError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for LicenseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for LicenseError {}

pub type LicenseResult<T> = Result<T, LicenseError>;
