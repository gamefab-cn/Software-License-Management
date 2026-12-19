use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::crypto::parse_ed25519_public_key;
use crate::error::LicenseResult;
use ed25519_dalek::VerifyingKey;

include!(concat!(env!("OUT_DIR"), "/embedded_secrets.rs"));

#[inline]
fn mask_byte(i: usize) -> u8 {
    ((i.wrapping_mul(131)).wrapping_add(0x5A) & 0xFF) as u8
}

/// Reconstructs XOR-split secret shards into a zeroizing buffer so plaintext bytes
/// are wiped from memory when dropped.
pub fn deobfuscate_shards(shard_a: &[u8], shard_b: &[u8]) -> Zeroizing<Vec<u8>> {
    let len = shard_a.len().min(shard_b.len());
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(shard_a[i] ^ shard_b[i] ^ mask_byte(i));
    }
    Zeroizing::new(out)
}

pub fn load_app_secret() -> Zeroizing<Vec<u8>> {
    deobfuscate_shards(EMBEDDED_APP_SECRET_A, EMBEDDED_APP_SECRET_B)
}

pub fn load_default_hwm_salt() -> Zeroizing<String> {
    let raw = deobfuscate_shards(EMBEDDED_HWM_SALT_A, EMBEDDED_HWM_SALT_B);
    let s = String::from_utf8_lossy(&raw).into_owned();
    Zeroizing::new(s)
}

pub fn load_embedded_keyring() -> LicenseResult<BTreeMap<String, VerifyingKey>> {
    let mut map = BTreeMap::new();
    for &(ka, kb, va, vb) in EMBEDDED_KEY_ENTRIES {
        let kid_bytes = deobfuscate_shards(ka, kb);
        let key_bytes = deobfuscate_shards(va, vb);
        let kid = String::from_utf8_lossy(&kid_bytes).into_owned();
        let key_str = Zeroizing::new(String::from_utf8_lossy(&key_bytes).into_owned());
        let vk = parse_ed25519_public_key(&key_str)?;
        map.insert(kid, vk);
    }
    Ok(map)
}

#[cfg(target_os = "windows")]
pub fn is_debugger_attached() -> bool {
    unsafe { windows_sys::Win32::System::Diagnostics::Debug::IsDebuggerPresent() != 0 }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn is_debugger_attached() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("TracerPid:") {
                if let Ok(pid) = rest.trim().parse::<i32>() {
                    return pid != 0;
                }
            }
        }
    }
    false
}

#[cfg(not(any(target_os = "windows", target_os = "android", target_os = "linux")))]
pub fn is_debugger_attached() -> bool {
    false
}
