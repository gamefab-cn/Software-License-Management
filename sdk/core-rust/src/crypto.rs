use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::canonical::canonicalize;
use crate::error::{codes, LicenseError, LicenseResult};
use crate::models::{LicensePayload, SignedEnvelope};

pub const TOKEN_PREFIX: &str = "LG1";
pub const DOMAIN_LICENSE_SIGN: &[u8] = b"licenguard.v1:";
pub const DOMAIN_ENVELOPE_SIGN: &[u8] = b"licenguard.env.v1:";
const PEM_LICENSE_BEGIN: &str = "-----BEGIN LICENGUARD LICENSE-----";
const PEM_LICENSE_END: &str = "-----END LICENGUARD LICENSE-----";

// ASN.1 DER prefix for Ed25519 SubjectPublicKeyInfo (RFC 8410)
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const SEAL_MAGIC: &[u8; 4] = b"LGS1";
const SEAL_NONCE_LEN: usize = 12;

type HmacSha256 = Hmac<Sha256>;

pub fn base64_url_decode(input: &str) -> LicenseResult<Vec<u8>> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|e| LicenseError::new(codes::NONCE_REPLAY_OR_SIG_INVALID, format!("invalid base64url: {e}")))
}

pub fn base64_url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn parse_ed25519_public_key(raw_or_pem: &str) -> LicenseResult<VerifyingKey> {
    let trimmed = raw_or_pem.trim();
    let raw_key: [u8; 32] = if trimmed.contains("BEGIN PUBLIC KEY") {
        let mut b64 = String::new();
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with("-----") {
                continue;
            }
            b64.push_str(l);
        }
        let der = STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| LicenseError::new(codes::NONCE_REPLAY_OR_SIG_INVALID, format!("invalid PEM base64: {e}")))?;
        if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
            return Err(LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                "PEM public key is not a valid Ed25519 SPKI key",
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&der[12..44]);
        arr
    } else {
        let bytes = STANDARD
            .decode(trimmed.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.as_bytes()))
            .or_else(|_| URL_SAFE.decode(trimmed.as_bytes()))
            .map_err(|e| LicenseError::new(codes::NONCE_REPLAY_OR_SIG_INVALID, format!("invalid public key encoding: {e}")))?;
        if bytes.len() != 32 {
            return Err(LicenseError::new(
                codes::NONCE_REPLAY_OR_SIG_INVALID,
                format!("invalid Ed25519 public key length: {}", bytes.len()),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        arr
    };

    VerifyingKey::from_bytes(&raw_key)
        .map_err(|e| LicenseError::new(codes::NONCE_REPLAY_OR_SIG_INVALID, format!("invalid Ed25519 public key: {e}")))
}

pub fn unwrap_pem(input: &str) -> String {
    let trimmed = input.trim();
    if !trimmed.contains(PEM_LICENSE_BEGIN) {
        return trimmed.to_string();
    }
    let mut out = String::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l == PEM_LICENSE_BEGIN || l == PEM_LICENSE_END || l.starts_with("-----") {
            continue;
        }
        out.push_str(l);
    }
    out
}

fn verify_strict(vk: &VerifyingKey, msg: &[u8], sig_bytes: &[u8]) -> LicenseResult<()> {
    if sig_bytes.len() != 64 {
        return Err(LicenseError::new(
            codes::NONCE_REPLAY_OR_SIG_INVALID,
            format!("invalid Ed25519 signature length: {}", sig_bytes.len()),
        ));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(msg, &sig).map_err(|_| {
        LicenseError::new(
            codes::NONCE_REPLAY_OR_SIG_INVALID,
            "Ed25519 signature verification failed",
        )
    })
}

pub fn verify_license_token(
    keyring: &BTreeMap<String, VerifyingKey>,
    raw_or_pem_token: &str,
) -> LicenseResult<LicensePayload> {
    let token = unwrap_pem(raw_or_pem_token);
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[0] != TOKEN_PREFIX {
        return Err(LicenseError::new(
            codes::NONCE_REPLAY_OR_SIG_INVALID,
            "malformed LG1 license token",
        ));
    }

    let payload_bytes = base64_url_decode(parts[1])?;
    let sig_bytes = base64_url_decode(parts[2])?;

    let payload: LicensePayload = serde_json::from_slice(&payload_bytes).map_err(|e| {
        LicenseError::new(
            codes::NONCE_REPLAY_OR_SIG_INVALID,
            format!("failed to deserialize license payload: {e}"),
        )
    })?;

    let vk = keyring.get(&payload.kid).ok_or_else(|| {
        LicenseError::new(
            codes::KEY_NOT_FOUND,
            format!("untrusted key id '{}'", payload.kid),
        )
    })?;

    let mut msg = Vec::with_capacity(DOMAIN_LICENSE_SIGN.len() + payload_bytes.len());
    msg.extend_from_slice(DOMAIN_LICENSE_SIGN);
    msg.extend_from_slice(&payload_bytes);

    verify_strict(vk, &msg, &sig_bytes)?;
    Ok(payload)
}

pub fn verify_response_envelope(
    keyring: &BTreeMap<String, VerifyingKey>,
    envelope: &SignedEnvelope,
    expected_nonce: &str,
) -> LicenseResult<()> {
    let nonce_eq = envelope.nonce.len() == expected_nonce.len()
        && bool::from(envelope.nonce.as_bytes().ct_eq(expected_nonce.as_bytes()));
    if !nonce_eq {
        return Err(LicenseError::new(
            codes::NONCE_REPLAY_OR_SIG_INVALID,
            "envelope nonce mismatch (possible replay or MITM)",
        ));
    }

    let vk = keyring.get(&envelope.envelope_kid).ok_or_else(|| {
        LicenseError::new(
            codes::KEY_NOT_FOUND,
            format!("untrusted envelope key id '{}'", envelope.envelope_kid),
        )
    })?;

    let mut body: BTreeMap<&str, Value> = BTreeMap::new();
    body.insert("code", json!(envelope.code));
    body.insert("envelope_alg", json!(envelope.envelope_alg));
    body.insert("envelope_kid", json!(envelope.envelope_kid));
    body.insert("envelope_version", json!(envelope.envelope_version));
    body.insert("nonce", json!(envelope.nonce));
    body.insert("payload_b64", json!(envelope.payload_b64));
    body.insert("server_time", json!(envelope.server_time));
    if let Some(ref msg) = envelope.message {
        if !msg.is_empty() {
            body.insert("message", json!(msg));
        }
    }

    let canonical_body = canonicalize(&body)?;
    let mut msg = Vec::with_capacity(DOMAIN_ENVELOPE_SIGN.len() + canonical_body.len());
    msg.extend_from_slice(DOMAIN_ENVELOPE_SIGN);
    msg.extend_from_slice(&canonical_body);

    let sig_bytes = base64_url_decode(&envelope.envelope_sig)?;
    verify_strict(vk, &msg, &sig_bytes)
}

pub fn decode_envelope_payload<T: DeserializeOwned>(envelope: &SignedEnvelope) -> LicenseResult<T> {
    let raw = base64_url_decode(&envelope.payload_b64)?;
    serde_json::from_slice(&raw).map_err(|e| {
        LicenseError::new(
            codes::NONCE_REPLAY_OR_SIG_INVALID,
            format!("invalid envelope payload: {e}"),
        )
    })
}

pub fn generate_nonce_hex() -> LicenseResult<String> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf)
        .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("CSPRNG error: {e}")))?;
    Ok(hex::encode(buf))
}

pub fn build_seal_aad(product_code: &str, feature_key: &str, context: &str) -> Vec<u8> {
    format!("{}|{}|{}", product_code.trim().to_uppercase(), feature_key, context).into_bytes()
}

/// Derives a 32-byte key bound to the compiled-in secret, product code, feature key, and context.
pub fn derive_feature_key(
    app_secret: &[u8],
    product_code: &str,
    feature_key: &str,
    context: &str,
) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(app_secret).expect("HMAC accepts any key length");
    let msg = format!(
        "lg.seal.v1|{}|{}|{}",
        product_code.trim().to_uppercase(),
        feature_key,
        context
    );
    mac.update(msg.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    out
}

/// Encrypts arbitrary bytes into wire format: "LGS1" || 12-byte random nonce || AES-256-GCM ciphertext+tag.
pub fn seal_blob(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> LicenseResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| LicenseError::new(codes::INTERNAL_ERROR, "invalid AES-256 key"))?;
    let mut nonce_bytes = [0u8; SEAL_NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("CSPRNG error: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| LicenseError::new(codes::INTERNAL_ERROR, "AES-256-GCM encryption failed"))?;
    let mut out = Vec::with_capacity(SEAL_MAGIC.len() + SEAL_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(SEAL_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts an "LGS1" AES-256-GCM blob, binding AAD so blobs cannot be transplanted across features.
pub fn unseal_blob(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> LicenseResult<Vec<u8>> {
    let header_len = SEAL_MAGIC.len() + SEAL_NONCE_LEN;
    if blob.len() < header_len + 16 || &blob[..SEAL_MAGIC.len()] != SEAL_MAGIC {
        return Err(LicenseError::new(
            codes::DECRYPTION_FAILED,
            "invalid or truncated sealed blob header",
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| LicenseError::new(codes::DECRYPTION_FAILED, "invalid AES-256 key"))?;
    let nonce = Nonce::from_slice(&blob[SEAL_MAGIC.len()..header_len]);
    let ciphertext = &blob[header_len..];
    cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| {
            LicenseError::new(
                codes::DECRYPTION_FAILED,
                "AES-256-GCM decryption failed (wrong key, feature, context, or tampered data)",
            )
        })
}
