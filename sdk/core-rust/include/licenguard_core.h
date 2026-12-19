#ifndef LICENGUARD_CORE_H
#define LICENGUARD_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LgClientHandle LgClientHandle;

/* Utility / memory management */
char* lg_version(void);
void lg_free_string(char* ptr);
void lg_free_bytes(uint8_t* ptr, size_t len);

/* Client lifecycle */
LgClientHandle* lg_client_create(const char* config_json, char** out_err_json);
void lg_client_destroy(LgClientHandle* handle);

/* 6-step verification pipeline & offline flow */
char* lg_try_load_cached_license(LgClientHandle* handle);
char* lg_import_offline_license(LgClientHandle* handle, const char* lic_pem_or_token);
char* lg_validate_and_load_token(
    LgClientHandle* handle,
    const char* raw_or_pem_token,
    const char* expected_nonce,
    int32_t has_server_now,
    int64_t server_now_unix);
char* lg_export_machine_request_json(LgClientHandle* handle);
char* lg_deactivate_offline_json(LgClientHandle* handle);

/* Online two-phase protocol (C#/Unity owns HTTP transport; Rust owns nonces, crypto, state) */
char* lg_begin_activate_online(LgClientHandle* handle, const char* license_key);
char* lg_complete_activate_online(LgClientHandle* handle, const char* envelope_json);
char* lg_begin_heartbeat(LgClientHandle* handle);
char* lg_complete_heartbeat(LgClientHandle* handle, const char* envelope_json);
char* lg_heartbeat_offline_fallback(LgClientHandle* handle);
char* lg_begin_deactivate_online(LgClientHandle* handle);
char* lg_complete_deactivate_online(LgClientHandle* handle, const char* envelope_json);

/* License status & entitlements */
char* lg_get_status(LgClientHandle* handle);
char* lg_has_feature(LgClientHandle* handle, const char* feature_key);
char* lg_try_get_quota(LgClientHandle* handle, const char* quota_key);
char* lg_check_quota(LgClientHandle* handle, const char* quota_key, int64_t current_usage);

/* Anti-patch cryptographic primitives */
char* lg_derive_feature_key(LgClientHandle* handle, const char* feature_key, const char* context);
char* lg_unseal_protected_blob(
    LgClientHandle* handle,
    const char* feature_key,
    const char* context,
    const uint8_t* blob_ptr,
    size_t blob_len,
    uint8_t** out_ptr,
    size_t* out_len);

/* Standalone helpers */
char* lg_compute_factor_hash(
    const char* product_code,
    const char* factor_name,
    const char* raw_value);
char* lg_verify_response_envelope_standalone(
    const char* keyring_json,
    const char* envelope_json,
    const char* expected_nonce);
char* lg_verify_token_standalone(
    const char* keyring_json,
    const char* raw_or_pem_token);

/* Present only when built WITHOUT --features embedded-keys-only */
char* lg_set_test_overrides(
    LgClientHandle* handle,
    int32_t has_clock,
    int64_t clock_unix,
    const char* fp_factors_json);

#ifdef __cplusplus
}
#endif

#endif /* LICENGUARD_CORE_H */
