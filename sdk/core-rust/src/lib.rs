pub mod anti_tamper;
pub mod canonical;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod ffi;
pub mod fingerprint;
pub mod hwm;
pub mod models;
pub mod tombstone;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        build_seal_aad, derive_feature_key, parse_ed25519_public_key, seal_blob, unseal_blob,
        verify_license_token, verify_response_envelope,
    };
    use crate::error::codes;
    use crate::fingerprint::{
        collect_android_factors_with_props, compute_factor_hash, match_score, AndroidSysProps,
    };
    use crate::models::{FingerprintFactors, LicensePayload, PlatformHints, SdkConfig, SignedEnvelope};
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    #[derive(Deserialize)]
    struct VectorFile {
        product_code: String,
        kid: String,
        public_key_raw_b64: String,
        public_key_pem: String,
        factor_inputs: BTreeMap<String, String>,
        expected_factor_hashes: BTreeMap<String, String>,
        payload: LicensePayload,
        expected_canonical_json: String,
        valid_token: String,
        valid_pem_token: String,
        tampered_token: String,
        valid_envelope: SignedEnvelope,
    }

    fn load_vector() -> VectorFile {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let path = manifest
            .parent()
            .unwrap()
            .join("test-vectors")
            .join("ed25519-v1.json");
        let text = fs::read_to_string(&path).expect("failed to read ed25519-v1.json");
        serde_json::from_str(&text).expect("failed to parse ed25519-v1.json")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "lg_rust_test_{}_{}_{}",
            name,
            std::process::id(),
            crypto::generate_nonce_hex().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn vector_canonical_json_and_factor_hashes_match() {
        let vec = load_vector();
        let canonical = String::from_utf8(canonical::canonicalize(&vec.payload).unwrap()).unwrap();
        assert_eq!(vec.expected_canonical_json, canonical);

        for (factor, raw) in &vec.factor_inputs {
            let got = compute_factor_hash(&vec.product_code, factor, raw);
            assert_eq!(vec.expected_factor_hashes[factor], got, "mismatch for {factor}");
        }
    }

    #[test]
    fn vector_ed25519_token_and_envelope_verify() {
        let vec = load_vector();
        let mut kr_raw = BTreeMap::new();
        kr_raw.insert(
            vec.kid.clone(),
            parse_ed25519_public_key(&vec.public_key_raw_b64).unwrap(),
        );
        let mut kr_pem = BTreeMap::new();
        kr_pem.insert(
            vec.kid.clone(),
            parse_ed25519_public_key(&vec.public_key_pem).unwrap(),
        );

        let p1 = verify_license_token(&kr_raw, &vec.valid_token).unwrap();
        assert_eq!(vec.payload.lic_id, p1.lic_id);
        assert_eq!(Some(&true), p1.features.get("ai_copilot"));

        let p2 = verify_license_token(&kr_pem, &vec.valid_pem_token).unwrap();
        assert_eq!(vec.payload.lic_id, p2.lic_id);

        let err = verify_license_token(&kr_raw, &vec.tampered_token).unwrap_err();
        assert_eq!(codes::NONCE_REPLAY_OR_SIG_INVALID, err.code);

        verify_response_envelope(&kr_raw, &vec.valid_envelope, &vec.valid_envelope.nonce).unwrap();
        let replay_err =
            verify_response_envelope(&kr_raw, &vec.valid_envelope, "wrong-nonce").unwrap_err();
        assert_eq!(codes::NONCE_REPLAY_OR_SIG_INVALID, replay_err.code);
    }

    #[test]
    fn engine_six_step_pipeline_and_anti_tamper() {
        let vec = load_vector();
        let dir = temp_dir("pipeline");
        let mut keyring = BTreeMap::new();
        keyring.insert(vec.kid.clone(), vec.public_key_raw_b64.clone());

        let mut engine = engine::LicenGuardEngine::new(SdkConfig {
            product_code: vec.product_code.clone(),
            app_version: "1.0.0".to_string(),
            sdk_version: "1.0.0-rust".to_string(),
            app_build_time_unix: Some(1800000000),
            environment_type: "PHYSICAL".to_string(),
            public_keyring: keyring.clone(),
            storage_directory: dir.to_string_lossy().to_string(),
            hwm_secret_salt: None,
            clock_skew_tolerance_seconds: 600,
            platform_hints: None,
            strict_anti_debug: false,
        })
        .unwrap();

        let mut fp = FingerprintFactors {
            board_uuid: vec.expected_factor_hashes["board_uuid"].clone(),
            disk_serial: vec.expected_factor_hashes["disk_serial"].clone(),
            cpu_sig: vec.expected_factor_hashes["cpu_sig"].clone(),
            mac_set: vec![vec.expected_factor_hashes["mac"].clone()],
            vm_uuid: None,
            machine_id: None,
        };
        engine.set_test_overrides(Some(1800000000), Some(fp.clone()));

        let status = engine.import_offline_license(&vec.valid_pem_token).unwrap();
        assert!(status.is_valid);
        assert!(!status.in_grace_period);
        assert!(engine.has_feature("ai_copilot"));
        assert!(!engine.has_feature("audit_export"));
        engine.check_quota("max_users", 150).unwrap();
        assert_eq!(
            codes::QUOTA_EXCEEDED,
            engine.check_quota("max_users", 201).unwrap_err().code
        );

        // Seal & unseal anti-patch test
        let secret = anti_tamper::load_app_secret();
        let key = derive_feature_key(&secret, &vec.product_code, "ai_copilot", "cfg_v1");
        let aad = build_seal_aad(&vec.product_code, "ai_copilot", "cfg_v1");
        let sealed = seal_blob(&key, &aad, b"secret-ai-model-weights").unwrap();
        assert_eq!(
            b"secret-ai-model-weights".to_vec(),
            engine
                .unseal_protected_blob("ai_copilot", "cfg_v1", &sealed)
                .unwrap()
        );
        // Disabled feature cannot unseal
        assert_eq!(
            codes::FEATURE_NOT_ENABLED,
            engine
                .unseal_protected_blob("audit_export", "cfg_v1", &sealed)
                .unwrap_err()
                .code
        );
        // Wrong context fails AAD check
        assert_eq!(
            codes::DECRYPTION_FAILED,
            engine
                .unseal_protected_blob("ai_copilot", "wrong_ctx", &sealed)
                .unwrap_err()
                .code
        );

        // NIC change only => 80 >= 70 => pass
        fp.mac_set = vec![compute_factor_hash(&vec.product_code, "mac", "11:22:33:44:55:66")];
        engine.set_test_overrides(Some(1800000000), Some(fp.clone()));
        assert!(engine.validate_and_load_token(&vec.valid_token, None, None).unwrap().is_valid);

        // Board + Disk change => 40 < 70 => fail
        let orig_board = fp.board_uuid.clone();
        fp.board_uuid = "sha256:other_board".to_string();
        fp.disk_serial = "sha256:other_disk".to_string();
        engine.set_test_overrides(Some(1800000000), Some(fp.clone()));
        assert_eq!(
            codes::FINGERPRINT_MISMATCH,
            engine
                .validate_and_load_token(&vec.valid_token, None, None)
                .unwrap_err()
                .code
        );
        fp.board_uuid = orig_board;
        fp.disk_serial = vec.expected_factor_hashes["disk_serial"].clone();

        // Grace period (+2d after exp)
        engine.set_test_overrides(Some(1893456000 + 2 * 86400), Some(fp.clone()));
        assert!(engine
            .validate_and_load_token(&vec.valid_token, None, None)
            .unwrap()
            .in_grace_period);

        // Clock rollback (-10d)
        engine.set_test_overrides(Some(1893456000 - 10 * 86400), Some(fp.clone()));
        assert_eq!(
            codes::CLOCK_ROLLBACK_DETECTED,
            engine
                .validate_and_load_token(&vec.valid_token, None, None)
                .unwrap_err()
                .code
        );

        // Past grace period (+8d)
        engine.set_test_overrides(Some(1893456000 + 8 * 86400), Some(fp.clone()));
        assert_eq!(
            codes::LIC_EXPIRED,
            engine
                .validate_and_load_token(&vec.valid_token, None, None)
                .unwrap_err()
                .code
        );

        // Tombstone & backup anchor tamper test
        let dir2 = temp_dir("tombstone");
        let mut engine2 = engine::LicenGuardEngine::new(SdkConfig {
            product_code: vec.product_code.clone(),
            app_version: "1.0.0".to_string(),
            sdk_version: "1.0.0-rust".to_string(),
            app_build_time_unix: None,
            environment_type: "PHYSICAL".to_string(),
            public_keyring: keyring,
            storage_directory: dir2.to_string_lossy().to_string(),
            hwm_secret_salt: None,
            clock_skew_tolerance_seconds: 600,
            platform_hints: None,
            strict_anti_debug: false,
        })
        .unwrap();
        engine2.set_test_overrides(Some(1800000000), Some(fp));
        engine2.import_offline_license(&vec.valid_pem_token).unwrap();
        let receipt = engine2.deactivate_offline().unwrap();
        assert!(!receipt.receipt_digest.is_empty());
        assert_eq!(
            codes::TOMBSTONE_BLOCKED,
            engine2
                .import_offline_license(&vec.valid_pem_token)
                .unwrap_err()
                .code
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn android_hints_weighted_matching_works() {
        let props = AndroidSysProps {
            board: "taro".to_string(),
            hardware: "qcom".to_string(),
            manufacturer: "Xiaomi".to_string(),
            model: "2201122C".to_string(),
            device: "zeus".to_string(),
            soc_model: "SM8450".to_string(),
            cpuinfo_sig: "Hardware=Qualcomm".to_string(),
        };
        let hints = PlatformHints {
            android_id: "9774d56d682e549c".to_string(),
            widevine_id: "WIDEVINE-BASE64-DEVICE-ID".to_string(),
            device_unique_id: "unity-uid-001".to_string(),
            hostname: "android-phone".to_string(),
            os_info: "Android 14".to_string(),
        };
        let base = collect_android_factors_with_props("GAME-X", "/data", Some(&hints), &props, Some(256_000));
        let mut drifted = hints.clone();
        drifted.android_id = "new-after-reset".to_string();
        let after = collect_android_factors_with_props("GAME-X", "/data", Some(&drifted), &props, Some(256_000));
        // Widevine + disk + CPU still match (100 total, mac_set intersects via device_unique_id)
        assert!(match_score("PHYSICAL", &base, &after) >= 80);
    }

    #[test]
    fn secret_shards_roundtrip_without_corruption() {
        let app_secret = anti_tamper::load_app_secret();
        assert!(!app_secret.is_empty());
        let salt = anti_tamper::load_default_hwm_salt();
        assert!(!salt.is_empty());
    }

    #[test]
    fn seal_blob_roundtrip_helper() {
        let key = derive_feature_key(b"secret", "PROD", "feat", "ctx");
        let aad = build_seal_aad("PROD", "feat", "ctx");
        let blob = seal_blob(&key, &aad, b"hello unity").unwrap();
        let plain = unseal_blob(&key, &aad, &blob).unwrap();
        assert_eq!(b"hello unity".to_vec(), plain);
    }
}
