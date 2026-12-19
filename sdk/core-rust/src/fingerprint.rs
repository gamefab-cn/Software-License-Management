use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeSet;

use crate::models::{FingerprintFactors, PlatformHints};

type HmacSha256 = Hmac<Sha256>;

/// Exact parity with Go `MatchFingerprintScore` / `ComputeFactorHash`:
/// "sha256:" + lowercaseHex(HMAC-SHA256(key=productCode+":"+factorName, msg=normalizedValue))
pub fn compute_factor_hash(product_code: &str, factor_name: &str, raw_value: &str) -> String {
    let normalized = raw_value.trim().to_uppercase();
    let key = format!("{product_code}:{factor_name}");
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    mac.update(normalized.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("sha256:{}", hex::encode(digest))
}

/// Normalizes environment string for server wire compatibility.
/// Unknown / Android-hint environments map to "PHYSICAL" (35/25/20/20 weighted scoring).
pub fn normalize_env_for_server(env: &str) -> String {
    match env.trim().to_uppercase().as_str() {
        "VM" => "VM".to_string(),
        "CONTAINER" => "CONTAINER".to_string(),
        _ => "PHYSICAL".to_string(),
    }
}

/// Weighted similarity score (0..100), byte-for-byte parity with Go `MatchFingerprintScore`.
pub fn match_score(env: &str, expected: &FingerprintFactors, actual: &FingerprintFactors) -> i32 {
    let normalized = env.trim().to_uppercase();
    match normalized.as_str() {
        "CONTAINER" => {
            if expected.machine_id.as_deref().map_or(false, |s| !s.is_empty())
                && expected.machine_id == actual.machine_id
            {
                return 100;
            }
            if !expected.board_uuid.is_empty() && expected.board_uuid == actual.board_uuid {
                return 100;
            }
            0
        }
        "VM" => {
            let mut score = 0;
            if expected.vm_uuid.as_deref().map_or(false, |s| !s.is_empty())
                && expected.vm_uuid == actual.vm_uuid
            {
                score += 60;
            } else if !expected.board_uuid.is_empty() && expected.board_uuid == actual.board_uuid {
                score += 60;
            }
            if !expected.disk_serial.is_empty() && expected.disk_serial == actual.disk_serial {
                score += 20;
            }
            if !expected.cpu_sig.is_empty() && expected.cpu_sig == actual.cpu_sig {
                score += 20;
            }
            score
        }
        _ => {
            let mut score = 0;
            if !expected.board_uuid.is_empty() && expected.board_uuid == actual.board_uuid {
                score += 35;
            }
            if !expected.disk_serial.is_empty() && expected.disk_serial == actual.disk_serial {
                score += 25;
            }
            if !expected.cpu_sig.is_empty() && expected.cpu_sig == actual.cpu_sig {
                score += 20;
            }
            if !expected.mac_set.is_empty() && !actual.mac_set.is_empty() {
                let set: BTreeSet<&str> = expected
                    .mac_set
                    .iter()
                    .filter(|s| !s.is_empty())
                    .map(|s| s.as_str())
                    .collect();
                if actual.mac_set.iter().any(|m| !m.is_empty() && set.contains(m.as_str())) {
                    score += 20;
                }
            }
            score
        }
    }
}

pub fn collect_factors(
    product_code: &str,
    env: &str,
    storage_dir: &str,
    hints: Option<&PlatformHints>,
) -> FingerprintFactors {
    let upper_env = env.trim().to_uppercase();

    // Allow deterministic Android hint-mode collection on host platforms when env == "ANDROID"
    #[cfg(not(target_os = "android"))]
    if upper_env == "ANDROID" {
        return collect_android_factors_with_props(
            product_code,
            storage_dir,
            hints,
            &AndroidSysProps::default(),
            None,
        );
    }

    #[cfg(target_os = "windows")]
    {
        let _ = storage_dir;
        let _ = hints;
        return windows_impl::collect(product_code, &upper_env);
    }

    #[cfg(target_os = "android")]
    {
        let _ = &upper_env;
        return android_impl::collect(product_code, storage_dir, hints);
    }

    #[cfg(all(unix, not(target_os = "android")))]
    {
        let _ = storage_dir;
        let _ = hints;
        return unix_impl::collect(product_code, &upper_env);
    }

    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = storage_dir;
        let _ = hints;
        FingerprintFactors {
            board_uuid: compute_factor_hash(product_code, "board_uuid", "UNKNOWN_BOARD"),
            disk_serial: compute_factor_hash(product_code, "disk_serial", "UNKNOWN_DISK"),
            cpu_sig: compute_factor_hash(product_code, "cpu_sig", std::env::consts::ARCH),
            mac_set: vec![compute_factor_hash(product_code, "mac", "000000000000")],
            vm_uuid: None,
            machine_id: None,
        }
    }
}

pub fn get_hostname(hints: Option<&PlatformHints>) -> String {
    if let Some(h) = hints {
        if !h.hostname.trim().is_empty() {
            return h.hostname.trim().to_string();
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        if !name.trim().is_empty() {
            return name;
        }
    }
    if let Ok(name) = std::env::var("HOSTNAME") {
        if !name.trim().is_empty() {
            return name;
        }
    }
    format!("{}-node", std::env::consts::OS)
}

pub fn get_os_info(hints: Option<&PlatformHints>) -> String {
    if let Some(h) = hints {
        if !h.os_info.trim().is_empty() {
            return h.os_info.trim().to_string();
        }
    }
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

#[derive(Debug, Clone, Default)]
pub struct AndroidSysProps {
    pub board: String,
    pub hardware: String,
    pub manufacturer: String,
    pub model: String,
    pub device: String,
    pub soc_model: String,
    pub cpuinfo_sig: String,
}

pub fn collect_android_factors_with_props(
    product_code: &str,
    _storage_dir: &str,
    hints: Option<&PlatformHints>,
    props: &AndroidSysProps,
    total_fs_bytes: Option<u64>,
) -> FingerprintFactors {
    let widevine = hints.map(|h| h.widevine_id.trim()).unwrap_or("");
    let android_id = hints.map(|h| h.android_id.trim()).unwrap_or("");
    let device_uid = hints.map(|h| h.device_unique_id.trim()).unwrap_or("");

    let board_raw = if !widevine.is_empty() {
        widevine.to_string()
    } else if !android_id.is_empty() {
        android_id.to_string()
    } else if !device_uid.is_empty() {
        device_uid.to_string()
    } else {
        format!("{}|{}|{}", props.board, props.hardware, props.model)
    };

    let fs_total = total_fs_bytes.unwrap_or(0);
    let disk_raw = format!(
        "{}|{}|{}|{}",
        props.manufacturer, props.device, props.hardware, fs_total
    );

    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let cpu_raw = format!(
        "{}|{}|{}|{}",
        std::env::consts::ARCH,
        cores,
        props.soc_model,
        props.cpuinfo_sig
    );

    let mut mac_candidates: BTreeSet<String> = BTreeSet::new();
    if !android_id.is_empty() {
        mac_candidates.insert(compute_factor_hash(product_code, "mac", android_id));
    }
    if !device_uid.is_empty() {
        mac_candidates.insert(compute_factor_hash(product_code, "mac", device_uid));
    }
    if mac_candidates.is_empty() {
        let fallback = format!("{}|{}", props.board, props.device);
        mac_candidates.insert(compute_factor_hash(product_code, "mac", &fallback));
    }

    FingerprintFactors {
        board_uuid: compute_factor_hash(product_code, "board_uuid", &board_raw),
        disk_serial: compute_factor_hash(product_code, "disk_serial", &disk_raw),
        cpu_sig: compute_factor_hash(product_code, "cpu_sig", &cpu_raw),
        mac_set: mac_candidates.into_iter().collect(),
        vm_uuid: None,
        machine_id: None,
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumeInformationW};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_64KEY, REG_SZ,
    };
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetSystemFirmwareTable,
    };

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_TUNNEL: u32 = 131;

    pub fn collect(product_code: &str, upper_env: &str) -> FingerprintFactors {
        let board_raw = read_smbios_uuid()
            .or_else(read_machine_guid)
            .unwrap_or_else(|| {
                format!(
                    "{}|{}",
                    std::env::var("COMPUTERNAME").unwrap_or_default(),
                    std::env::consts::ARCH
                )
            });

        let disk_raw = read_system_disk_id().unwrap_or_else(|| {
            format!(
                "{}|DISK_DEFAULT",
                std::env::var("COMPUTERNAME").unwrap_or_default()
            )
        });

        let cpu_raw = read_cpu_signature();

        let macs = read_physical_macs();
        let mut mac_set: BTreeSet<String> = BTreeSet::new();
        for m in macs {
            mac_set.insert(compute_factor_hash(product_code, "mac", &m));
        }

        let board_hash = compute_factor_hash(product_code, "board_uuid", &board_raw);
        let mut factors = FingerprintFactors {
            board_uuid: board_hash.clone(),
            disk_serial: compute_factor_hash(product_code, "disk_serial", &disk_raw),
            cpu_sig: compute_factor_hash(product_code, "cpu_sig", &cpu_raw),
            mac_set: mac_set.into_iter().collect(),
            vm_uuid: None,
            machine_id: None,
        };

        if upper_env == "VM" {
            factors.vm_uuid = Some(board_hash);
        } else if upper_env == "CONTAINER" {
            factors.machine_id = Some(compute_factor_hash(product_code, "machine_id", &board_raw));
        }
        factors
    }

    fn read_smbios_uuid() -> Option<String> {
        let provider = u32::from_be_bytes(*b"RSMB");
        unsafe {
            let needed = GetSystemFirmwareTable(provider, 0, ptr::null_mut(), 0);
            if needed < 8 || needed > 1024 * 1024 {
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            let written = GetSystemFirmwareTable(provider, 0, buf.as_mut_ptr(), needed);
            if written < 8 {
                return None;
            }
            let table_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
            let end = (8 + table_len).min(written as usize);
            let mut pos = 8usize;
            while pos + 4 <= end {
                let s_type = buf[pos];
                let s_len = buf[pos + 1] as usize;
                if s_len < 4 || pos + s_len > end {
                    break;
                }
                if s_type == 1 && s_len >= 24 {
                    let u = &buf[pos + 8..pos + 24];
                    if u.iter().all(|&b| b == 0x00) || u.iter().all(|&b| b == 0xFF) {
                        return None;
                    }
                    // SMBIOS UUID uses mixed-endian layout for first 3 fields
                    return Some(format!(
                        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                        u[3], u[2], u[1], u[0],
                        u[5], u[4],
                        u[7], u[6],
                        u[8], u[9],
                        u[10], u[11], u[12], u[13], u[14], u[15]
                    ));
                }
                pos += s_len;
                // Skip double-null terminated strings section
                while pos + 1 < end && !(buf[pos] == 0 && buf[pos + 1] == 0) {
                    pos += 1;
                }
                pos += 2;
            }
        }
        None
    }

    fn read_machine_guid() -> Option<String> {
        let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0".encode_utf16().collect();
        let value_name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();
        unsafe {
            let mut hkey: HKEY = ptr::null_mut();
            let status = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            );
            if status != ERROR_SUCCESS {
                return None;
            }
            let mut reg_type = 0u32;
            let mut data_len = 0u32;
            let q1 = RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                ptr::null_mut(),
                &mut data_len,
            );
            if q1 != ERROR_SUCCESS || reg_type != REG_SZ || data_len < 2 || data_len > 1024 {
                RegCloseKey(hkey);
                return None;
            }
            let mut buf = vec![0u8; data_len as usize];
            let q2 = RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut data_len,
            );
            RegCloseKey(hkey);
            if q2 != ERROR_SUCCESS {
                return None;
            }
            let u16_slice: Vec<u16> = buf[..data_len as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&ch| ch != 0)
                .collect();
            let guid = String::from_utf16_lossy(&u16_slice).trim().to_string();
            if guid.is_empty() {
                None
            } else {
                Some(guid)
            }
        }
    }

    fn read_system_disk_id() -> Option<String> {
        unsafe {
            let mut sys_buf = [0u16; 260];
            let len = GetSystemDirectoryW(sys_buf.as_mut_ptr(), sys_buf.len() as u32);
            if len < 3 {
                return None;
            }
            let sys_dir = String::from_utf16_lossy(&sys_buf[..len as usize]);
            let root = if sys_dir.len() >= 3 && sys_dir.as_bytes()[1] == b':' {
                format!("{}\\", &sys_dir[..2])
            } else {
                "C:\\".to_string()
            };
            let root_w: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();

            let mut serial = 0u32;
            let mut fs_name = [0u16; 64];
            let ok_vol = GetVolumeInformationW(
                root_w.as_ptr(),
                ptr::null_mut(),
                0,
                &mut serial,
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            );
            let fs_str = if ok_vol != 0 {
                let end = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
                String::from_utf16_lossy(&fs_name[..end])
            } else {
                String::new()
            };

            let mut free_avail = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            let ok_space = GetDiskFreeSpaceExW(
                root_w.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            );
            if ok_vol == 0 && ok_space == 0 {
                return None;
            }
            Some(format!("{root}|{fs_str}|{serial:08X}|{total_bytes}"))
        }
    }

    fn read_cpu_signature() -> String {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        #[cfg(target_arch = "x86_64")]
        {
            let fms = std::arch::x86_64::__cpuid(1).eax;
            let brand = read_cpuid_brand();
            return format!("{}|{}|{:08X}|{}", std::env::consts::ARCH, cores, fms, brand);
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let id = std::env::var("PROCESSOR_IDENTIFIER")
                .or_else(|_| std::env::var("PROCESSOR_ARCHITECTURE"))
                .unwrap_or_else(|_| std::env::consts::ARCH.to_string());
            format!("{}|{}|{}", std::env::consts::ARCH, cores, id)
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn read_cpuid_brand() -> String {
        let max_ext = std::arch::x86_64::__cpuid(0x8000_0000).eax;
        if max_ext < 0x8000_0004 {
            return String::new();
        }
        let mut bytes = [0u8; 48];
        for i in 0..3u32 {
            let r = std::arch::x86_64::__cpuid(0x8000_0002 + i);
            let offset = (i as usize) * 16;
            bytes[offset..offset + 4].copy_from_slice(&r.eax.to_le_bytes());
            bytes[offset + 4..offset + 8].copy_from_slice(&r.ebx.to_le_bytes());
            bytes[offset + 8..offset + 12].copy_from_slice(&r.ecx.to_le_bytes());
            bytes[offset + 12..offset + 16].copy_from_slice(&r.edx.to_le_bytes());
        }
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).trim().to_string()
    }

    unsafe fn pwstr_to_string(p: *mut u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 && *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }

    fn read_physical_macs() -> Vec<String> {
        let mut results = Vec::new();
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        unsafe {
            let mut size = 16 * 1024u32;
            let mut buf = vec![0u8; size as usize];
            let mut ret = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null::<c_void>(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
            if ret == ERROR_BUFFER_OVERFLOW && size > 0 && size <= 1024 * 1024 {
                buf.resize(size as usize, 0);
                ret = GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    ptr::null::<c_void>(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                );
            }
            if ret == ERROR_SUCCESS {
                let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                while !curr.is_null() {
                    let adapter = &*curr;
                    let if_type = adapter.IfType;
                    if if_type != IF_TYPE_SOFTWARE_LOOPBACK && if_type != IF_TYPE_TUNNEL {
                        let desc = format!(
                            "{} {}",
                            pwstr_to_string(adapter.Description),
                            pwstr_to_string(adapter.FriendlyName)
                        )
                        .to_lowercase();
                        let is_virtual = desc.contains("virtual")
                            || desc.contains("vmware")
                            || desc.contains("hyper-v")
                            || desc.contains("veth")
                            || desc.contains("docker")
                            || desc.contains("tailscale")
                            || desc.contains("tap-")
                            || desc.contains("tun")
                            || desc.contains("wsl")
                            || desc.contains("vethernet");
                        if !is_virtual && adapter.PhysicalAddressLength >= 6 {
                            let n = (adapter.PhysicalAddressLength as usize).min(8);
                            let mac_hex = hex::encode_upper(&adapter.PhysicalAddress[..n]);
                            if mac_hex.len() >= 12 && !mac_hex.chars().all(|c| c == '0') {
                                results.push(mac_hex);
                            }
                        }
                    }
                    curr = adapter.Next;
                }
            }
        }
        if results.is_empty() {
            results.push("000000000000".to_string());
        }
        results
    }
}

#[cfg(target_os = "android")]
mod android_impl {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int};

    extern "C" {
        fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    }

    fn get_sys_prop(name: &str) -> String {
        let Ok(cname) = CString::new(name) else {
            return String::new();
        };
        let mut buf = [0u8; 96]; // PROP_VALUE_MAX is 92
        let len = unsafe { __system_property_get(cname.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
        if len <= 0 {
            return String::new();
        }
        unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .trim()
            .to_string()
    }

    fn read_cpuinfo_sig() -> String {
        let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
            return String::new();
        };
        let mut parts = Vec::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if matches!(key, "Hardware" | "CPU implementer" | "CPU part" | "model name") {
                    parts.push(format!("{key}={}", v.trim()));
                    if parts.len() >= 6 {
                        break;
                    }
                }
            }
        }
        parts.join(";")
    }

    fn read_fs_total_bytes(path: &str) -> Option<u64> {
        let cpath = CString::new(path).ok()?;
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(cpath.as_ptr(), &mut st) == 0 {
                return Some((st.f_blocks as u64).saturating_mul(st.f_frsize as u64));
            }
        }
        None
    }

    pub fn collect(
        product_code: &str,
        storage_dir: &str,
        hints: Option<&PlatformHints>,
    ) -> FingerprintFactors {
        let props = AndroidSysProps {
            board: get_sys_prop("ro.product.board"),
            hardware: get_sys_prop("ro.hardware"),
            manufacturer: get_sys_prop("ro.product.manufacturer"),
            model: get_sys_prop("ro.product.model"),
            device: get_sys_prop("ro.product.device"),
            soc_model: get_sys_prop("ro.soc.model"),
            cpuinfo_sig: read_cpuinfo_sig(),
        };
        let total_fs = read_fs_total_bytes(storage_dir).or_else(|| read_fs_total_bytes("/data"));
        collect_android_factors_with_props(product_code, storage_dir, hints, &props, total_fs)
    }
}

#[cfg(all(unix, not(target_os = "android")))]
mod unix_impl {
    use super::*;

    pub fn collect(product_code: &str, upper_env: &str) -> FingerprintFactors {
        let board_raw = ["/sys/class/dmi/id/product_uuid", "/etc/machine-id"]
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}|{}", get_hostname(None), std::env::consts::ARCH));
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let board_hash = compute_factor_hash(product_code, "board_uuid", &board_raw);
        let mut factors = FingerprintFactors {
            board_uuid: board_hash.clone(),
            disk_serial: compute_factor_hash(product_code, "disk_serial", "UNIX_DISK"),
            cpu_sig: compute_factor_hash(
                product_code,
                "cpu_sig",
                &format!("{}|{cores}", std::env::consts::ARCH),
            ),
            mac_set: vec![compute_factor_hash(product_code, "mac", "000000000000")],
            vm_uuid: None,
            machine_id: None,
        };
        if upper_env == "VM" {
            factors.vm_uuid = Some(board_hash);
        } else if upper_env == "CONTAINER" {
            factors.machine_id = Some(compute_factor_hash(product_code, "machine_id", &board_raw));
        }
        factors
    }
}
