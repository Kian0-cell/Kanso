//! Smart Multi-Homed Name Resolution (SMHNR) inspection and opt-in hardening.

use xo_core::XoError;

/// Policy key controlling `DisableSmartNameResolution`.
pub const SMHNR_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
/// Value name disabling SMHNR when set to `1`.
pub const SMHNR_VALUE_NAME: &str = "DisableSmartNameResolution";
/// Dnscache parameters key controlling `DisableParallelAandAAAA`.
pub const DNSCACHE_PARAMS_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";
/// Optional companion value preventing parallel A/AAAA leaks.
pub const PARALLEL_AAAA_VALUE_NAME: &str = "DisableParallelAandAAAA";

/// Read current DWORD value from `HKLM\subkey\name` (`None` if absent).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn read_hklm_dword(subkey: &str, name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RegGetValueW,
    };
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut val = 0u32;
    let mut ty = 0u32;
    let mut sz = std::mem::size_of::<u32>() as u32;
    // SAFETY: Stack locals are valid and NUL-terminated UTF-16 strings outlive the call.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_DWORD,
            &mut ty,
            (&mut val as *mut u32).cast(),
            &mut sz,
        )
    };
    (rc == 0 && ty == REG_DWORD).then_some(val)
}

/// Write a DWORD value under `HKLM\subkey\name`, creating the key if absent.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn write_hklm_dword(subkey: &str, name: &str, value: u32) -> Result<(), XoError> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE, RegCloseKey,
        RegCreateKeyExW, RegSetValueExW,
    };
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `hkey` closed unconditionally before return.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            sk.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(XoError::SystemPolicy(format!("RegCreateKeyExW HKLM failed: {rc}")));
    }
    let bytes = value.to_le_bytes();
    // SAFETY: `bytes` is 4 bytes for REG_DWORD; `hkey` valid.
    let set_rc = unsafe { RegSetValueExW(hkey, vn.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
    unsafe { RegCloseKey(hkey) };
    if set_rc != 0 {
        return Err(XoError::SystemPolicy(format!("RegSetValueExW HKLM failed: {set_rc}")));
    }
    Ok(())
}

/// Delete a value under `HKLM\subkey\name` (best effort).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn delete_hklm_value(subkey: &str, name: &str) {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_SET_VALUE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
    };
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut hkey = std::ptr::null_mut();
    // SAFETY: Best-effort cleanup with immediate `RegCloseKey`.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == 0 {
            let _ = RegDeleteValueW(hkey, vn.as_ptr());
            RegCloseKey(hkey);
        }
    }
}

/// Return `true` when `DisableSmartNameResolution == 1`.
#[must_use]
pub fn is_smhnr_disabled() -> bool {
    #[cfg(windows)]
    {
        read_hklm_dword(SMHNR_POLICY_KEY, SMHNR_VALUE_NAME) == Some(1)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Query Windows OS build number (`RtlGetVersion` or registry fallback).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn query_os_build() -> u32 {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let sk: Vec<u16> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let vn: Vec<u16> = "CurrentBuildNumber".encode_utf16().chain(Some(0)).collect();
    let mut buf = [0u16; 32];
    let mut sz = (buf.len() * 2) as u32;
    // SAFETY: Fixed stack buffer of 64 bytes matches `sz`.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut sz,
        )
    };
    if rc != 0 {
        return 0;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(buf.get(..end).unwrap_or(&[]))
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

#[cfg(not(windows))]
pub fn query_os_build() -> u32 {
    0
}

#[cfg(not(windows))]
pub fn write_hklm_dword(_subkey: &str, _name: &str, _value: u32) -> Result<(), XoError> {
    Err(XoError::SystemPolicy("SMHNR registry is Windows-only".into()))
}
