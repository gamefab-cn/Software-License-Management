use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use zeroize::Zeroizing;

use ed25519_dalek::VerifyingKey;

use crate::anti_tamper::{
    is_debugger_attached, load_app_secret, load_default_hwm_salt, load_embedded_keyring,
};
use crate::crypto::{
    build_seal_aad, decode_envelope_payload, derive_feature_key, generate_nonce_hex,
    parse_ed25519_public_key, unseal_blob, verify_license_token, verify_response_envelope,
};
use crate::error::{codes, LicenseError, LicenseResult};
use crate::fingerprint::{
    collect_factors, get_hostname, get_os_info, match_score, normalize_env_for_server,
};
use crate::hwm::{sanitize_product_code, system_now_unix, HighWaterMarkStore};
use crate::models::{
    ActivateResponseData, DeactivationReceipt, FingerprintFactors, HeartbeatResponseData,
    LicensePayload, LicenseStatus, MachineRequest, SdkConfig, SignedEnvelope,
};
use crate::tombstone::TombstoneStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingOp {
    Activate,
    Heartbeat,
    Deactivate,
}

pub struct LicenGuardEngine {
    config: SdkConfig,
    keyring: BTreeMap<String, VerifyingKey>,
    app_secret: Zeroizing<Vec<u8>>,
    hwm: HighWaterMarkStore,
    tombstones: TombstoneStore,
    local_lease_path: PathBuf,
    active_payload: Option<LicensePayload>,
    in_grace_period: bool,
    last_verified_monotonic: Option<Instant>,
    last_verified_effective_now: i64,
    pending_nonce: Option<(PendingOp, String)>,
    #[cfg(not(feature = "embedded-keys-only"))]
    test_clock_unix: Option<i64>,
    #[cfg(not(feature = "embedded-keys-only"))]
    test_fp_override: Option<FingerprintFactors>,
}

impl LicenGuardEngine {
    pub fn new(config: SdkConfig) -> LicenseResult<Self> {
        if config.product_code.trim().is_empty() {
            return Err(LicenseError::new(
                codes::INVALID_ARGUMENT,
                "product_code is required",
            ));
        }
        if config.storage_directory.trim().is_empty() {
            return Err(LicenseError::new(
                codes::INVALID_ARGUMENT,
                "storage_directory is required",
            ));
        }

        if config.strict_anti_debug && is_debugger_attached() {
            return Err(LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                "debugger detected in strict mode",
            ));
        }

        let mut keyring = load_embedded_keyring()?;
        #[cfg(not(feature = "embedded-keys-only"))]
        {
            for (kid, key_str) in &config.public_keyring {
                let vk = parse_ed25519_public_key(key_str)?;
                keyring.insert(kid.clone(), vk);
            }
        }
        #[cfg(feature = "embedded-keys-only")]
        {
            let _ = parse_ed25519_public_key;
        }

        let storage_dir = PathBuf::from(&config.storage_directory);
        fs::create_dir_all(&storage_dir).map_err(|e| {
            LicenseError::new(
                codes::INTERNAL_ERROR,
                format!("failed to create storage directory: {e}"),
            )
        })?;

        let default_salt = load_default_hwm_salt();
        let salt = config
            .hwm_secret_salt
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(default_salt.as_str());

        let hwm = HighWaterMarkStore::new(&storage_dir, &config.product_code, salt)?;
        let tombstones = TombstoneStore::new(&storage_dir, &config.product_code, salt)?;
        let safe_prod = sanitize_product_code(&config.product_code);
        let local_lease_path = storage_dir.join(format!("lease_{safe_prod}.lic"));
        let app_secret = load_app_secret();

        Ok(Self {
            config,
            keyring,
            app_secret,
            hwm,
            tombstones,
            local_lease_path,
            active_payload: None,
            in_grace_period: false,
            last_verified_monotonic: None,
            last_verified_effective_now: 0,
            pending_nonce: None,
            #[cfg(not(feature = "embedded-keys-only"))]
            test_clock_unix: None,
            #[cfg(not(feature = "embedded-keys-only"))]
            test_fp_override: None,
        })
    }

    #[cfg(not(feature = "embedded-keys-only"))]
    pub fn set_test_overrides(
        &mut self,
        clock_unix: Option<i64>,
        fp_override: Option<FingerprintFactors>,
    ) {
        self.test_clock_unix = clock_unix;
        self.test_fp_override = fp_override;
    }

    fn enforce_anti_debug(&self) -> LicenseResult<()> {
        if self.config.strict_anti_debug && is_debugger_attached() {
            return Err(LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                "debugger detected in strict mode",
            ));
        }
        Ok(())
    }

    fn current_wall_now_and_monotonic_flag(&self) -> (i64, bool) {
        #[cfg(not(feature = "embedded-keys-only"))]
        if let Some(t) = self.test_clock_unix {
            return (t, false);
        }
        (system_now_unix(), true)
    }

    fn current_factors(&self) -> FingerprintFactors {
        #[cfg(not(feature = "embedded-keys-only"))]
        if let Some(ref fp) = self.test_fp_override {
            return fp.clone();
        }
        collect_factors(
            &self.config.product_code,
            &self.config.environment_type,
            &self.config.storage_directory,
            self.config.platform_hints.as_ref(),
        )
    }

    pub fn try_load_cached_license(&mut self) -> LicenseResult<Option<LicenseStatus>> {
        if !self.local_lease_path.exists() {
            return Ok(None);
        }
        let token = match fs::read_to_string(&self.local_lease_path) {
            Ok(t) => t,
            Err(_) => return Ok(None),
        };
        match self.validate_and_load_token(&token, None, None) {
            Ok(status) => Ok(Some(status)),
            Err(_) => Ok(None),
        }
    }

    pub fn import_offline_license(&mut self, lic_content_or_pem: &str) -> LicenseResult<LicenseStatus> {
        let status = self.validate_and_load_token(lic_content_or_pem, None, None)?;
        fs::write(&self.local_lease_path, lic_content_or_pem).map_err(|e| {
            LicenseError::new(codes::INTERNAL_ERROR, format!("persist local lease: {e}"))
        })?;
        Ok(status)
    }

    pub fn export_machine_request(&self) -> LicenseResult<MachineRequest> {
        let (now, _) = self.current_wall_now_and_monotonic_flag();
        let factors = self.current_factors();
        Ok(MachineRequest {
            schema_version: "1.0".to_string(),
            product_code: self.config.product_code.clone(),
            app_version: self.config.app_version.clone(),
            sdk_version: self.config.sdk_version.clone(),
            hostname: get_hostname(self.config.platform_hints.as_ref()),
            os_info: get_os_info(self.config.platform_hints.as_ref()),
            env: normalize_env_for_server(&self.config.environment_type),
            fp_algorithm: "V2_WEIGHTED".to_string(),
            fp_factors: factors,
            generated_at: now,
        })
    }

    pub fn begin_activate_online(&mut self, license_key: &str) -> LicenseResult<serde_json::Value> {
        if license_key.trim().is_empty() {
            return Err(LicenseError::new(
                codes::INVALID_ARGUMENT,
                "license_key is required",
            ));
        }
        let nonce = generate_nonce_hex()?;
        let factors = self.current_factors();
        let env_server = normalize_env_for_server(&self.config.environment_type);
        let req = json!({
            "license_key": license_key,
            "product_code": self.config.product_code,
            "app_version": self.config.app_version,
            "sdk_version": self.config.sdk_version,
            "nonce": nonce,
            "device": {
                "hostname": get_hostname(self.config.platform_hints.as_ref()),
                "os": get_os_info(self.config.platform_hints.as_ref()),
                "env": env_server,
                "fp_algorithm": "V2_WEIGHTED",
                "fp_factors": factors,
            }
        });
        self.pending_nonce = Some((PendingOp::Activate, nonce));
        Ok(req)
    }

    pub fn complete_activate_online(&mut self, envelope_json: &str) -> LicenseResult<LicenseStatus> {
        let expected_nonce = self.take_pending_nonce(PendingOp::Activate)?;
        let envelope: SignedEnvelope = serde_json::from_str(envelope_json).map_err(|e| {
            LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                format!("invalid activation envelope JSON: {e}"),
            )
        })?;
        verify_response_envelope(&self.keyring, &envelope, &expected_nonce)?;
        if envelope.code != codes::OK {
            return Err(LicenseError::new(
                envelope.code,
                envelope.message.unwrap_or_else(|| "activation failed".to_string()),
            ));
        }
        let data: ActivateResponseData = decode_envelope_payload(&envelope)?;
        let status = self.validate_and_load_token(
            &data.signed_lease,
            Some(&expected_nonce),
            Some(envelope.server_time),
        )?;
        fs::write(&self.local_lease_path, &data.signed_lease).map_err(|e| {
            LicenseError::new(codes::INTERNAL_ERROR, format!("persist local lease: {e}"))
        })?;
        Ok(status)
    }

    pub fn begin_heartbeat(&mut self) -> LicenseResult<serde_json::Value> {
        let active = self.active_payload.as_ref().ok_or_else(|| {
            LicenseError::new(codes::NOT_ACTIVATED, "no active license loaded")
        })?;
        let nonce = generate_nonce_hex()?;
        let factors = self.current_factors();
        let req = json!({
            "lic_id": active.lic_id,
            "activation_id": active.binding.activation_id,
            "product_code": self.config.product_code,
            "revision": active.revision,
            "app_version": self.config.app_version,
            "sdk_version": self.config.sdk_version,
            "env": normalize_env_for_server(&self.config.environment_type),
            "nonce": nonce,
            "fp_factors": factors,
        });
        self.pending_nonce = Some((PendingOp::Heartbeat, nonce));
        Ok(req)
    }

    pub fn complete_heartbeat(&mut self, envelope_json: &str) -> LicenseResult<LicenseStatus> {
        let expected_nonce = self.take_pending_nonce(PendingOp::Heartbeat)?;
        let envelope: SignedEnvelope = serde_json::from_str(envelope_json).map_err(|e| {
            LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                format!("invalid heartbeat envelope JSON: {e}"),
            )
        })?;
        verify_response_envelope(&self.keyring, &envelope, &expected_nonce)?;
        if envelope.code != codes::OK {
            if matches!(
                envelope.code.as_str(),
                codes::LIC_REVOKED | codes::LIC_SUSPENDED | codes::LIC_EXPIRED
            ) {
                self.clear_local_lease();
            }
            return Err(LicenseError::new(
                envelope.code,
                envelope.message.unwrap_or_else(|| "heartbeat rejected".to_string()),
            ));
        }
        let data: HeartbeatResponseData = decode_envelope_payload(&envelope)?;
        let status = self.validate_and_load_token(
            &data.signed_lease,
            Some(&expected_nonce),
            Some(envelope.server_time),
        )?;
        fs::write(&self.local_lease_path, &data.signed_lease).map_err(|e| {
            LicenseError::new(codes::INTERNAL_ERROR, format!("persist local lease: {e}"))
        })?;
        Ok(status)
    }

    pub fn heartbeat_offline_fallback(&mut self) -> LicenseResult<LicenseStatus> {
        self.pending_nonce = None;
        let current_token = fs::read_to_string(&self.local_lease_path).map_err(|_| {
            LicenseError::new(codes::NOT_ACTIVATED, "no cached license for offline fallback")
        })?;
        self.validate_and_load_token(&current_token, None, None)
    }

    pub fn begin_deactivate_online(&mut self) -> LicenseResult<serde_json::Value> {
        let active = self.active_payload.as_ref().ok_or_else(|| {
            LicenseError::new(codes::NOT_ACTIVATED, "no active license to deactivate")
        })?;
        let nonce = generate_nonce_hex()?;
        let factors = self.current_factors();
        let req = json!({
            "lic_id": active.lic_id,
            "activation_id": active.binding.activation_id,
            "product_code": self.config.product_code,
            "env": normalize_env_for_server(&self.config.environment_type),
            "nonce": nonce,
            "fp_factors": factors,
        });
        self.pending_nonce = Some((PendingOp::Deactivate, nonce));
        Ok(req)
    }

    pub fn complete_deactivate_online(&mut self, envelope_json: &str) -> LicenseResult<()> {
        let expected_nonce = self.take_pending_nonce(PendingOp::Deactivate)?;
        let envelope: SignedEnvelope = serde_json::from_str(envelope_json).map_err(|e| {
            LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                format!("invalid deactivate envelope JSON: {e}"),
            )
        })?;
        verify_response_envelope(&self.keyring, &envelope, &expected_nonce)?;
        if envelope.code != codes::OK {
            return Err(LicenseError::new(
                envelope.code,
                envelope.message.unwrap_or_else(|| "deactivate failed".to_string()),
            ));
        }
        if let Some(active) = self.active_payload.clone() {
            self.tombstones.mark_deactivated(
                &active.lic_id,
                &active.binding.activation_id,
                active.revision,
            )?;
        }
        self.clear_local_lease();
        Ok(())
    }

    pub fn deactivate_offline(&mut self) -> LicenseResult<DeactivationReceipt> {
        let active = self.active_payload.clone().ok_or_else(|| {
            LicenseError::new(codes::NOT_ACTIVATED, "no active license to deactivate")
        })?;
        let factors = self.current_factors();
        let (now, _) = self.current_wall_now_and_monotonic_flag();
        let hwm = self.hwm.get_last_seen_timestamp()?;

        self.tombstones.mark_deactivated(
            &active.lic_id,
            &active.binding.activation_id,
            active.revision,
        )?;

        let mut hasher = Sha256::new();
        hasher.update(
            format!(
                "{}|{}|{}|{}|{}",
                active.lic_id,
                active.binding.activation_id,
                active.revision,
                now,
                factors.board_uuid
            )
            .as_bytes(),
        );
        let digest = hex::encode(hasher.finalize());

        let receipt = DeactivationReceipt {
            schema_version: "1.0".to_string(),
            lic_id: active.lic_id,
            activation_id: active.binding.activation_id,
            product_code: self.config.product_code.clone(),
            env: normalize_env_for_server(&self.config.environment_type),
            fp_factors: factors,
            high_water_mark: hwm.max(now),
            deactivated_at: now,
            receipt_digest: digest,
        };

        self.clear_local_lease();
        Ok(receipt)
    }

    /// Deterministic 6-step verification pipeline:
    /// 1) Parse LG1/PEM & product/nonce checks
    /// 2) Ed25519 signature verification against trusted keyring
    /// 3) Tombstone & revision monotonicity check
    /// 4) Time, maintenance_until, grace period & dual-anchor HWM anti-rollback
    /// 5) Weighted hardware fingerprint matching (>= fp_threshold)
    /// 6) Immutable active LicenseContext publication
    pub fn validate_and_load_token(
        &mut self,
        raw_or_pem_token: &str,
        expected_nonce: Option<&str>,
        server_now_override: Option<i64>,
    ) -> LicenseResult<LicenseStatus> {
        self.enforce_anti_debug()?;

        // Step 1 & 2
        let payload = verify_license_token(&self.keyring, raw_or_pem_token)?;
        if !payload
            .product
            .code
            .eq_ignore_ascii_case(&self.config.product_code)
        {
            return Err(LicenseError::new(
                codes::LIC_NOT_FOUND,
                format!(
                    "license product '{}' does not match '{}'",
                    payload.product.code, self.config.product_code
                ),
            ));
        }
        if let Some(exp_n) = expected_nonce {
            if !exp_n.is_empty() && payload.nonce.as_deref() != Some(exp_n) {
                return Err(LicenseError::new(
                    codes::NONCE_REPLAY_OR_SIG_INVALID,
                    "license token nonce mismatch",
                ));
            }
        }

        // Step 3: Tombstone check (dual-anchor HMAC verified)
        if self.tombstones.is_tombstoned(
            &payload.lic_id,
            &payload.binding.activation_id,
            payload.revision,
        )? {
            return Err(LicenseError::new(
                codes::TOMBSTONE_BLOCKED,
                "this certificate was permanently deactivated on this machine",
            ));
        }

        // Step 4: Time, maintenance_until, lease/grace & HWM anti-rollback
        let (wall_now, check_mono) = match server_now_override {
            Some(sn) => (sn, false),
            None => self.current_wall_now_and_monotonic_flag(),
        };
        let effective_now = self.hwm.validate_and_advance(
            wall_now,
            &payload.lic_id,
            payload.revision,
            payload.revocation_seq,
            self.config.clock_skew_tolerance_seconds,
            self.config.app_build_time_unix,
            payload.iat,
            check_mono,
        )?;

        if effective_now < payload.nbf - self.config.clock_skew_tolerance_seconds {
            return Err(LicenseError::new(
                codes::LIC_NOT_YET_VALID,
                "license not yet valid (nbf)",
            ));
        }

        if let (Some(maint), Some(build_ts)) = (payload.maintenance_until, self.config.app_build_time_unix) {
            if build_ts > maint {
                return Err(LicenseError::new(
                    codes::LIC_MAINTENANCE_EXPIRED,
                    "application build date exceeds license maintenance_until",
                ));
            }
        }

        let in_grace = Self::check_expiry_window(&payload, effective_now)?;

        // Step 5: Weighted hardware fingerprint matching
        let actual_factors = self.current_factors();
        let score = match_score(&payload.binding.env, &payload.binding.fp_factors, &actual_factors);
        let threshold = if payload.binding.fp_threshold > 0 {
            payload.binding.fp_threshold
        } else {
            70
        };
        if score < threshold {
            return Err(LicenseError::new(
                codes::FINGERPRINT_MISMATCH,
                format!("hardware fingerprint score {score} < threshold {threshold}"),
            ));
        }

        // Step 6: Publish read-only context
        let status = Self::build_status(&payload, in_grace);
        self.active_payload = Some(payload);
        self.in_grace_period = in_grace;
        self.last_verified_monotonic = Some(Instant::now());
        self.last_verified_effective_now = effective_now;
        Ok(status)
    }

    fn check_expiry_window(payload: &LicensePayload, effective_now: i64) -> LicenseResult<bool> {
        let mut in_grace = false;
        let grace = payload.grace_period_sec as i64;
        if let Some(exp) = payload.exp {
            if effective_now > exp {
                if grace > 0 && effective_now <= exp + grace {
                    in_grace = true;
                } else {
                    return Err(LicenseError::new(
                        codes::LIC_EXPIRED,
                        "license has expired",
                    ));
                }
            }
        }
        if let Some(lease_exp) = payload.lease_exp {
            if effective_now > lease_exp {
                if grace > 0 && effective_now <= lease_exp + grace {
                    in_grace = true;
                } else {
                    return Err(LicenseError::new(
                        codes::LIC_EXPIRED,
                        "online lease expired and grace period exhausted",
                    ));
                }
            }
        }
        Ok(in_grace)
    }

    /// Runtime monotonic expiry re-check so long-running Unity apps cannot stay valid
    /// past expiry/grace without re-validation.
    fn active_payload_checked(&self) -> LicenseResult<(&LicensePayload, bool)> {
        self.enforce_anti_debug()?;
        let payload = self.active_payload.as_ref().ok_or_else(|| {
            LicenseError::new(codes::NOT_ACTIVATED, "no active license")
        })?;
        let elapsed = self
            .last_verified_monotonic
            .map(|t| t.elapsed().as_secs() as i64)
            .unwrap_or(0);
        let effective_now = self.last_verified_effective_now + elapsed;
        let in_grace = Self::check_expiry_window(payload, effective_now)?;
        Ok((payload, in_grace || self.in_grace_period))
    }

    pub fn get_status(&self) -> LicenseStatus {
        match self.active_payload_checked() {
            Ok((p, in_grace)) => Self::build_status(p, in_grace),
            Err(_) => LicenseStatus::default(),
        }
    }

    pub fn has_feature(&self, feature_key: &str) -> bool {
        match self.active_payload_checked() {
            Ok((p, _)) => p.features.get(feature_key).copied().unwrap_or(false),
            Err(_) => false,
        }
    }

    pub fn try_get_quota(&self, quota_key: &str) -> Option<i64> {
        let (p, _) = self.active_payload_checked().ok()?;
        p.quotas.get(quota_key).copied()
    }

    pub fn check_quota(&self, quota_key: &str, current_usage: i64) -> LicenseResult<()> {
        let (p, _) = self.active_payload_checked()?;
        if let Some(&limit) = p.quotas.get(quota_key) {
            if current_usage > limit {
                return Err(LicenseError::new(
                    codes::QUOTA_EXCEEDED,
                    format!("quota '{quota_key}' exceeded: usage {current_usage} > limit {limit}"),
                ));
            }
        }
        Ok(())
    }

    /// Anti-patch primitive: derives a 32-byte key ONLY when the license is currently valid
    /// (passing runtime monotonic expiry check) and `feature_key` is enabled.
    pub fn derive_feature_key(
        &self,
        feature_key: &str,
        context: &str,
    ) -> LicenseResult<Zeroizing<[u8; 32]>> {
        let (p, _) = self.active_payload_checked()?;
        if !feature_key.is_empty() && !p.features.get(feature_key).copied().unwrap_or(false) {
            return Err(LicenseError::new(
                codes::FEATURE_NOT_ENABLED,
                format!("feature '{feature_key}' is not enabled by active license"),
            ));
        }
        Ok(derive_feature_key(
            &self.app_secret,
            &self.config.product_code,
            feature_key,
            context,
        ))
    }

    /// Anti-patch primitive: decrypts an LGS1 AES-256-GCM sealed asset/config blob ONLY when
    /// the license is valid and `feature_key` is enabled.
    pub fn unseal_protected_blob(
        &self,
        feature_key: &str,
        context: &str,
        sealed_blob: &[u8],
    ) -> LicenseResult<Vec<u8>> {
        let key = self.derive_feature_key(feature_key, context)?;
        let aad = build_seal_aad(&self.config.product_code, feature_key, context);
        unseal_blob(&key, &aad, sealed_blob)
    }

    fn take_pending_nonce(&mut self, expected_op: PendingOp) -> LicenseResult<String> {
        match self.pending_nonce.take() {
            Some((op, nonce)) if op == expected_op => Ok(nonce),
            _ => Err(LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                "no matching pending request nonce",
            )),
        }
    }

    fn clear_local_lease(&mut self) {
        self.active_payload = None;
        self.in_grace_period = false;
        self.last_verified_monotonic = None;
        self.last_verified_effective_now = 0;
        let _ = fs::remove_file(&self.local_lease_path);
    }

    fn build_status(p: &LicensePayload, in_grace: bool) -> LicenseStatus {
        LicenseStatus {
            is_valid: true,
            in_grace_period: in_grace,
            lic_id: p.lic_id.clone(),
            activation_id: p.binding.activation_id.clone(),
            edition: p.product.edition.clone(),
            mode: p.mode.clone(),
            revision: p.revision,
            expires_at: p.exp,
            lease_expires_at: p.lease_exp,
            maintenance_until: p.maintenance_until,
            features: p.features.clone(),
            quotas: p.quotas.clone(),
            customer_name: p.customer.name.clone(),
        }
    }
}
