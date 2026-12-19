use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FingerprintFactors {
    #[serde(default)]
    pub board_uuid: String,
    #[serde(default)]
    pub disk_serial: String,
    #[serde(default)]
    pub cpu_sig: String,
    #[serde(default)]
    pub mac_set: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PayloadCustomer {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PayloadProduct {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub edition: String,
}

fn is_empty_string(s: &str) -> bool {
    s.is_empty()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PayloadBinding {
    #[serde(rename = "type", default = "default_binding_type")]
    pub binding_type: String,
    #[serde(default)]
    pub max_activations: i32,
    #[serde(default, skip_serializing_if = "is_empty_string")]
    pub activation_id: String,
    #[serde(default = "default_fp_alg")]
    pub fp_algorithm: String,
    #[serde(default = "default_fp_threshold")]
    pub fp_threshold: i32,
    #[serde(default)]
    pub fp_factors: FingerprintFactors,
    #[serde(default = "default_env")]
    pub env: String,
}

fn default_binding_type() -> String {
    "NODE_LOCKED".to_string()
}
fn default_fp_alg() -> String {
    "V2_WEIGHTED".to_string()
}
fn default_fp_threshold() -> i32 {
    70
}
fn default_env() -> String {
    "PHYSICAL".to_string()
}
fn default_schema_version() -> String {
    "1.0".to_string()
}
fn default_alg() -> String {
    "Ed25519".to_string()
}
fn default_mode() -> String {
    "HYBRID".to_string()
}

fn skip_empty_opt_str(s: &Option<String>) -> bool {
    match s {
        None => true,
        Some(v) => v.is_empty(),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LicensePayload {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub lic_id: String,
    #[serde(default)]
    pub revision: i32,
    #[serde(default)]
    pub kid: String,
    #[serde(default = "default_alg")]
    pub alg: String,
    #[serde(default)]
    pub iss: String,
    #[serde(default)]
    pub iat: i64,
    #[serde(default)]
    pub nbf: i64,
    // Keep exp and maintenance_until explicitly nullable (serialize as null when None)
    // to match Go domain.LicensePayload and ed25519-v1.json canonical JSON.
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_exp: Option<i64>,
    #[serde(default)]
    pub maintenance_until: Option<i64>,
    #[serde(default)]
    pub grace_period_sec: i32,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub customer: PayloadCustomer,
    #[serde(default)]
    pub product: PayloadProduct,
    #[serde(default)]
    pub binding: PayloadBinding,
    #[serde(default)]
    pub features: BTreeMap<String, bool>,
    #[serde(default)]
    pub quotas: BTreeMap<String, i64>,
    #[serde(default)]
    pub revocation_seq: i64,
    #[serde(default, skip_serializing_if = "skip_empty_opt_str")]
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignedEnvelope {
    #[serde(default)]
    pub envelope_version: String,
    #[serde(default)]
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub server_time: i64,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub payload_b64: String,
    #[serde(default)]
    pub envelope_alg: String,
    #[serde(default)]
    pub envelope_kid: String,
    #[serde(default)]
    pub envelope_sig: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActivateResponseData {
    #[serde(default)]
    pub lic_id: String,
    #[serde(default, skip_serializing_if = "is_empty_string")]
    pub activation_id: String,
    #[serde(default)]
    pub signed_lease: String,
    #[serde(default)]
    pub next_heartbeat_sec: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeartbeatResponseData {
    #[serde(default)]
    pub lic_id: String,
    #[serde(default, skip_serializing_if = "is_empty_string")]
    pub activation_id: String,
    #[serde(default)]
    pub signed_lease: String,
    #[serde(default)]
    pub revocation_seq: i64,
    #[serde(default)]
    pub next_heartbeat_sec: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MachineRequest {
    pub schema_version: String,
    pub product_code: String,
    pub app_version: String,
    pub sdk_version: String,
    pub hostname: String,
    pub os_info: String,
    pub env: String,
    pub fp_algorithm: String,
    pub fp_factors: FingerprintFactors,
    pub generated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeactivationReceipt {
    pub schema_version: String,
    pub lic_id: String,
    pub activation_id: String,
    pub product_code: String,
    pub env: String,
    pub fp_factors: FingerprintFactors,
    pub high_water_mark: i64,
    pub deactivated_at: i64,
    pub receipt_digest: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LicenseStatus {
    pub is_valid: bool,
    pub in_grace_period: bool,
    pub lic_id: String,
    pub activation_id: String,
    pub edition: String,
    pub mode: String,
    pub revision: i32,
    pub expires_at: Option<i64>,
    pub lease_expires_at: Option<i64>,
    pub maintenance_until: Option<i64>,
    pub features: BTreeMap<String, bool>,
    pub quotas: BTreeMap<String, i64>,
    pub customer_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlatformHints {
    #[serde(default)]
    pub android_id: String,
    #[serde(default)]
    pub widevine_id: String,
    #[serde(default)]
    pub device_unique_id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os_info: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkConfig {
    pub product_code: String,
    #[serde(default = "default_app_version")]
    pub app_version: String,
    #[serde(default = "default_sdk_version")]
    pub sdk_version: String,
    #[serde(default)]
    pub app_build_time_unix: Option<i64>,
    #[serde(default = "default_env")]
    pub environment_type: String,
    #[serde(default)]
    pub public_keyring: BTreeMap<String, String>,
    pub storage_directory: String,
    #[serde(default)]
    pub hwm_secret_salt: Option<String>,
    #[serde(default = "default_skew_tolerance")]
    pub clock_skew_tolerance_seconds: i64,
    #[serde(default)]
    pub platform_hints: Option<PlatformHints>,
    #[serde(default)]
    pub strict_anti_debug: bool,
}

fn default_app_version() -> String {
    "1.0.0".to_string()
}
fn default_sdk_version() -> String {
    "1.0.0-rust".to_string()
}
fn default_skew_tolerance() -> i64 {
    600
}
