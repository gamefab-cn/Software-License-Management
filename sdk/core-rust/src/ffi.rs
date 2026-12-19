use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Serialize;
use serde_json::json;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Mutex;

use crate::crypto::{verify_license_token, verify_response_envelope};
use crate::engine::LicenGuardEngine;
use crate::error::{codes, LicenseError, LicenseResult};
use crate::fingerprint::compute_factor_hash;
use crate::models::{FingerprintFactors, SdkConfig, SignedEnvelope};

pub struct LgClientHandle {
    inner: Mutex<LicenGuardEngine>,
}

fn ok_json<T: Serialize>(data: &T) -> *mut c_char {
    let payload = json!({
        "ok": true,
        "data": data,
    });
    let s = serde_json::to_string(&payload).unwrap_or_else(|_| "{\"ok\":true,\"data\":null}".to_string());
    to_c_string(s)
}

fn err_json(code: &str, message: &str) -> *mut c_char {
    let payload = json!({
        "ok": false,
        "code": code,
        "message": message,
    });
    let s = serde_json::to_string(&payload).unwrap_or_else(|_| {
        "{\"ok\":false,\"code\":\"INTERNAL_ERROR\",\"message\":\"serialization error\"}".to_string()
    });
    to_c_string(s)
}

fn result_to_c_json<T: Serialize>(res: LicenseResult<T>) -> *mut c_char {
    match res {
        Ok(data) => ok_json(&data),
        Err(e) => err_json(&e.code, &e.message),
    }
}

fn to_c_string(mut s: String) -> *mut c_char {
    if s.contains('\0') {
        s = s.replace('\0', "");
    }
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"code\":\"INTERNAL_ERROR\",\"message\":\"nul byte\"}").unwrap())
        .into_raw()
}

unsafe fn read_c_str(ptr: *const c_char, name: &str) -> LicenseResult<String> {
    if ptr.is_null() {
        return Err(LicenseError::new(
            codes::INVALID_ARGUMENT,
            format!("null pointer for argument '{name}'"),
        ));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(|s| s.to_string())
        .map_err(|e| LicenseError::new(codes::INVALID_ARGUMENT, format!("invalid UTF-8 for '{name}': {e}")))
}

fn guard_json<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> LicenseResult<serde_json::Value>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => result_to_c_json(res),
        Err(_) => err_json(codes::INTERNAL_ERROR, "native panic intercepted safely"),
    }
}

fn with_engine<T, F>(handle: *mut LgClientHandle, f: F) -> LicenseResult<T>
where
    F: FnOnce(&mut LicenGuardEngine) -> LicenseResult<T>,
{
    if handle.is_null() {
        return Err(LicenseError::new(
            codes::INVALID_ARGUMENT,
            "null client handle",
        ));
    }
    let h = unsafe { &*handle };
    let mut guard = h
        .inner
        .lock()
        .map_err(|_| LicenseError::new(codes::INTERNAL_ERROR, "client mutex poisoned"))?;
    f(&mut guard)
}

/// Returns the native library version string (caller must free with `lg_free_string`).
#[no_mangle]
pub extern "C" fn lg_version() -> *mut c_char {
    guard_json(|| Ok(json!(env!("CARGO_PKG_VERSION"))))
}

/// Frees a UTF-8 C string returned by any `lg_*` function.
#[no_mangle]
pub extern "C" fn lg_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ = CString::from_raw(ptr);
        }));
    }
}

/// Frees a binary buffer returned by `lg_unseal_protected_blob`.
#[no_mangle]
pub extern "C" fn lg_free_bytes(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let slice = ptr::slice_from_raw_parts_mut(ptr, len);
            let _ = Box::from_raw(slice);
        }));
    }
}

/// Creates a new LicenGuard native client handle from JSON `SdkConfig`.
/// On error, returns NULL and writes a JSON error payload into `*out_err_json` (free with `lg_free_string`).
#[no_mangle]
pub extern "C" fn lg_client_create(
    config_json: *const c_char,
    out_err_json: *mut *mut c_char,
) -> *mut LgClientHandle {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> LicenseResult<*mut LgClientHandle> {
        let cfg_str = unsafe { read_c_str(config_json, "config_json")? };
        let cfg: SdkConfig = serde_json::from_str(&cfg_str).map_err(|e| {
            LicenseError::new(codes::INVALID_ARGUMENT, format!("invalid config JSON: {e}"))
        })?;
        let engine = LicenGuardEngine::new(cfg)?;
        let handle = Box::new(LgClientHandle {
            inner: Mutex::new(engine),
        });
        Ok(Box::into_raw(handle))
    }));

    match outcome {
        Ok(Ok(ptr)) => {
            if !out_err_json.is_null() {
                unsafe { *out_err_json = ptr::null_mut() };
            }
            ptr
        }
        Ok(Err(e)) => {
            if !out_err_json.is_null() {
                unsafe { *out_err_json = err_json(&e.code, &e.message) };
            }
            ptr::null_mut()
        }
        Err(_) => {
            if !out_err_json.is_null() {
                unsafe {
                    *out_err_json = err_json(codes::INTERNAL_ERROR, "native panic in lg_client_create")
                };
            }
            ptr::null_mut()
        }
    }
}

/// Destroys a client handle previously created with `lg_client_create`.
#[no_mangle]
pub extern "C" fn lg_client_destroy(handle: *mut LgClientHandle) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let _ = Box::from_raw(handle);
        }));
    }
}

#[no_mangle]
pub extern "C" fn lg_try_load_cached_license(handle: *mut LgClientHandle) -> *mut c_char {
    guard_json(|| {
        let status = with_engine(handle, |eng| eng.try_load_cached_license())?;
        Ok(serde_json::to_value(status).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_import_offline_license(
    handle: *mut LgClientHandle,
    lic_pem_or_token: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let token = unsafe { read_c_str(lic_pem_or_token, "lic_pem_or_token")? };
        let status = with_engine(handle, |eng| eng.import_offline_license(&token))?;
        Ok(serde_json::to_value(status).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_validate_and_load_token(
    handle: *mut LgClientHandle,
    raw_or_pem_token: *const c_char,
    expected_nonce: *const c_char,
    has_server_now: i32,
    server_now_unix: i64,
) -> *mut c_char {
    guard_json(|| {
        let token = unsafe { read_c_str(raw_or_pem_token, "raw_or_pem_token")? };
        let nonce_opt = if expected_nonce.is_null() {
            None
        } else {
            let s = unsafe { read_c_str(expected_nonce, "expected_nonce")? };
            if s.is_empty() { None } else { Some(s) }
        };
        let sn_opt = if has_server_now != 0 {
            Some(server_now_unix)
        } else {
            None
        };
        let status = with_engine(handle, |eng| {
            eng.validate_and_load_token(&token, nonce_opt.as_deref(), sn_opt)
        })?;
        Ok(serde_json::to_value(status).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_export_machine_request_json(handle: *mut LgClientHandle) -> *mut c_char {
    guard_json(|| {
        let req = with_engine(handle, |eng| eng.export_machine_request())?;
        Ok(serde_json::to_value(req).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_begin_activate_online(
    handle: *mut LgClientHandle,
    license_key: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let key = unsafe { read_c_str(license_key, "license_key")? };
        with_engine(handle, |eng| eng.begin_activate_online(&key))
    })
}

#[no_mangle]
pub extern "C" fn lg_complete_activate_online(
    handle: *mut LgClientHandle,
    envelope_json: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let env_str = unsafe { read_c_str(envelope_json, "envelope_json")? };
        let status = with_engine(handle, |eng| eng.complete_activate_online(&env_str))?;
        Ok(serde_json::to_value(status).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_begin_heartbeat(handle: *mut LgClientHandle) -> *mut c_char {
    guard_json(|| with_engine(handle, |eng| eng.begin_heartbeat()))
}

#[no_mangle]
pub extern "C" fn lg_complete_heartbeat(
    handle: *mut LgClientHandle,
    envelope_json: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let env_str = unsafe { read_c_str(envelope_json, "envelope_json")? };
        let status = with_engine(handle, |eng| eng.complete_heartbeat(&env_str))?;
        Ok(serde_json::to_value(status).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_heartbeat_offline_fallback(handle: *mut LgClientHandle) -> *mut c_char {
    guard_json(|| {
        let status = with_engine(handle, |eng| eng.heartbeat_offline_fallback())?;
        Ok(serde_json::to_value(status).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_begin_deactivate_online(handle: *mut LgClientHandle) -> *mut c_char {
    guard_json(|| with_engine(handle, |eng| eng.begin_deactivate_online()))
}

#[no_mangle]
pub extern "C" fn lg_complete_deactivate_online(
    handle: *mut LgClientHandle,
    envelope_json: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let env_str = unsafe { read_c_str(envelope_json, "envelope_json")? };
        with_engine(handle, |eng| eng.complete_deactivate_online(&env_str))?;
        Ok(json!({ "deactivated": true }))
    })
}

#[no_mangle]
pub extern "C" fn lg_deactivate_offline_json(handle: *mut LgClientHandle) -> *mut c_char {
    guard_json(|| {
        let receipt = with_engine(handle, |eng| eng.deactivate_offline())?;
        Ok(serde_json::to_value(receipt).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_get_status(handle: *mut LgClientHandle) -> *mut c_char {
    guard_json(|| {
        let status = with_engine(handle, |eng| Ok(eng.get_status()))?;
        Ok(serde_json::to_value(status).unwrap_or(serde_json::Value::Null))
    })
}

#[no_mangle]
pub extern "C" fn lg_has_feature(
    handle: *mut LgClientHandle,
    feature_key: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let key = unsafe { read_c_str(feature_key, "feature_key")? };
        let enabled = with_engine(handle, |eng| Ok(eng.has_feature(&key)))?;
        Ok(json!(enabled))
    })
}

#[no_mangle]
pub extern "C" fn lg_try_get_quota(
    handle: *mut LgClientHandle,
    quota_key: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let key = unsafe { read_c_str(quota_key, "quota_key")? };
        let val = with_engine(handle, |eng| Ok(eng.try_get_quota(&key)))?;
        Ok(match val {
            Some(v) => json!({ "found": true, "value": v }),
            None => json!({ "found": false, "value": 0 }),
        })
    })
}

#[no_mangle]
pub extern "C" fn lg_check_quota(
    handle: *mut LgClientHandle,
    quota_key: *const c_char,
    current_usage: i64,
) -> *mut c_char {
    guard_json(|| {
        let key = unsafe { read_c_str(quota_key, "quota_key")? };
        with_engine(handle, |eng| eng.check_quota(&key, current_usage))?;
        Ok(json!(true))
    })
}

#[no_mangle]
pub extern "C" fn lg_derive_feature_key(
    handle: *mut LgClientHandle,
    feature_key: *const c_char,
    context: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let fkey = unsafe { read_c_str(feature_key, "feature_key")? };
        let ctx = unsafe { read_c_str(context, "context")? };
        let key_bytes = with_engine(handle, |eng| eng.derive_feature_key(&fkey, &ctx))?;
        Ok(json!(STANDARD.encode(&*key_bytes)))
    })
}

/// Anti-patch binary decryption primitive: unseals an LGS1 AES-256-GCM blob ONLY if the
/// active license is valid and `feature_key` is enabled.
/// On success, returns a JSON `{"ok":true,"data":{"len":N}}` AND sets `*out_ptr`/`*out_len`
/// (caller must free buffer via `lg_free_bytes`).
#[no_mangle]
pub extern "C" fn lg_unseal_protected_blob(
    handle: *mut LgClientHandle,
    feature_key: *const c_char,
    context: *const c_char,
    blob_ptr: *const u8,
    blob_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> *mut c_char {
    if !out_ptr.is_null() {
        unsafe { *out_ptr = ptr::null_mut() };
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0 };
    }
    guard_json(|| {
        let fkey = unsafe { read_c_str(feature_key, "feature_key")? };
        let ctx = unsafe { read_c_str(context, "context")? };
        if blob_ptr.is_null() || blob_len == 0 {
            return Err(LicenseError::new(
                codes::INVALID_ARGUMENT,
                "sealed blob pointer or length is empty",
            ));
        }
        let sealed = unsafe { std::slice::from_raw_parts(blob_ptr, blob_len) };
        let plain = with_engine(handle, |eng| eng.unseal_protected_blob(&fkey, &ctx, sealed))?;
        let plain_len = plain.len();
        if plain_len > 0 && !out_ptr.is_null() && !out_len.is_null() {
            let mut boxed = plain.into_boxed_slice();
            let raw = boxed.as_mut_ptr();
            let len = boxed.len();
            std::mem::forget(boxed);
            unsafe {
                *out_ptr = raw;
                *out_len = len;
            }
        }
        Ok(json!({ "len": plain_len }))
    })
}

#[no_mangle]
pub extern "C" fn lg_compute_factor_hash(
    product_code: *const c_char,
    factor_name: *const c_char,
    raw_value: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let prod = unsafe { read_c_str(product_code, "product_code")? };
        let fname = unsafe { read_c_str(factor_name, "factor_name")? };
        let raw = unsafe { read_c_str(raw_value, "raw_value")? };
        Ok(json!(compute_factor_hash(&prod, &fname, &raw)))
    })
}

#[no_mangle]
pub extern "C" fn lg_verify_response_envelope_standalone(
    keyring_json: *const c_char,
    envelope_json: *const c_char,
    expected_nonce: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let kr_str = unsafe { read_c_str(keyring_json, "keyring_json")? };
        let env_str = unsafe { read_c_str(envelope_json, "envelope_json")? };
        let nonce = unsafe { read_c_str(expected_nonce, "expected_nonce")? };
        let raw_kr: std::collections::BTreeMap<String, String> = serde_json::from_str(&kr_str)
            .map_err(|e| LicenseError::new(codes::INVALID_ARGUMENT, format!("invalid keyring JSON: {e}")))?;
        let mut keyring = std::collections::BTreeMap::new();
        for (k, v) in raw_kr {
            keyring.insert(k, crate::crypto::parse_ed25519_public_key(&v)?);
        }
        let env: SignedEnvelope = serde_json::from_str(&env_str)
            .map_err(|e| LicenseError::new(codes::INVALID_ARGUMENT, format!("invalid envelope JSON: {e}")))?;
        verify_response_envelope(&keyring, &env, &nonce)?;
        Ok(json!(true))
    })
}

#[no_mangle]
pub extern "C" fn lg_verify_token_standalone(
    keyring_json: *const c_char,
    raw_or_pem_token: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let kr_str = unsafe { read_c_str(keyring_json, "keyring_json")? };
        let token = unsafe { read_c_str(raw_or_pem_token, "raw_or_pem_token")? };
        let raw_kr: std::collections::BTreeMap<String, String> = serde_json::from_str(&kr_str)
            .map_err(|e| LicenseError::new(codes::INVALID_ARGUMENT, format!("invalid keyring JSON: {e}")))?;
        let mut keyring = std::collections::BTreeMap::new();
        for (k, v) in raw_kr {
            keyring.insert(k, crate::crypto::parse_ed25519_public_key(&v)?);
        }
        let payload = verify_license_token(&keyring, &token)?;
        Ok(serde_json::to_value(payload).unwrap_or(serde_json::Value::Null))
    })
}

/// Test-only deterministic override helper (completely stripped when compiled with `--features embedded-keys-only`).
#[cfg(not(feature = "embedded-keys-only"))]
#[no_mangle]
pub extern "C" fn lg_set_test_overrides(
    handle: *mut LgClientHandle,
    has_clock: i32,
    clock_unix: i64,
    fp_factors_json: *const c_char,
) -> *mut c_char {
    guard_json(|| {
        let clock_opt = if has_clock != 0 { Some(clock_unix) } else { None };
        let fp_opt = if fp_factors_json.is_null() {
            None
        } else {
            let s = unsafe { read_c_str(fp_factors_json, "fp_factors_json")? };
            if s.trim().is_empty() {
                None
            } else {
                Some(serde_json::from_str::<FingerprintFactors>(&s).map_err(|e| {
                    LicenseError::new(codes::INVALID_ARGUMENT, format!("invalid fp JSON: {e}"))
                })?)
            }
        };
        with_engine(handle, |eng| {
            eng.set_test_overrides(clock_opt, fp_opt);
            Ok(json!(true))
        })
    })
}
