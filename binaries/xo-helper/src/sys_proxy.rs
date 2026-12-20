//! Optional helper-side `HKU\<SID>` system proxy helper.
//!
//! Default ownership lives in user-space `xo-ctl` (`HKCU` + `InternetSetOptionW`).
//! This optional helper strictly **rejects** empty SIDs and built-in service account
//! SIDs (`S-1-5-18` SYSTEM, `S-1-5-19` LocalService, `S-1-5-20` NetworkService).

use xo_core::XoError;

const FORBIDDEN_SERVICE_SIDS: &[&str] = &["S-1-5-18", "S-1-5-19", "S-1-5-20"];

/// Validate that `sid` targets a real user hive rather than a Windows service account.
pub fn validate_user_sid(sid: &str) -> Result<(), XoError> {
    let trimmed = sid.trim();
    if trimmed.is_empty() || !trimmed.starts_with("S-1-") {
        return Err(XoError::SystemPolicy(format!("invalid user SID '{sid}'")));
    }
    if FORBIDDEN_SERVICE_SIDS.iter().any(|s| s.eq_ignore_ascii_case(trimmed)) {
        return Err(XoError::SystemPolicy(format!(
            "refused to modify system proxy on service account SID '{trimmed}'"
        )));
    }
    Ok(())
}

/// Apply WinINET proxy settings explicitly under `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn apply_sys_proxy_for_user_sid(
    sid: &str,
    enable: bool,
    server: &str,
    bypass_list: &str,
) -> Result<(), XoError> {
    use windows_sys::Win32::System::Registry::{
        HKEY_USERS, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey, RegOpenKeyExW, RegSetValueExW,
    };
    validate_user_sid(sid)?;
    let path = format!(r"{}\Software\Microsoft\Windows\CurrentVersion\Internet Settings", sid.trim());
    let sk: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `hkey` closed unconditionally before return.
    let rc = unsafe { RegOpenKeyExW(HKEY_USERS, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if rc != 0 {
        return Err(XoError::SystemPolicy(format!("RegOpenKeyExW HKU\\{sid} failed: {rc}")));
    }

    let en_name: Vec<u16> = "ProxyEnable".encode_utf16().chain(Some(0)).collect();
    let en_val = u32::from(enable).to_le_bytes();
    let srv_name: Vec<u16> = "ProxyServer".encode_utf16().chain(Some(0)).collect();
    let srv_val: Vec<u16> = server.encode_utf16().chain(Some(0)).collect();
    let ov_name: Vec<u16> = "ProxyOverride".encode_utf16().chain(Some(0)).collect();
    let ov_val: Vec<u16> = bypass_list.encode_utf16().chain(Some(0)).collect();

    // SAFETY: All strings are NUL-terminated UTF-16 with accurate byte sizes.
    unsafe {
        let _ = RegSetValueExW(hkey, en_name.as_ptr(), 0, REG_DWORD, en_val.as_ptr(), 4);
        let _ = RegSetValueExW(
            hkey,
            srv_name.as_ptr(),
            0,
            REG_SZ,
            srv_val.as_ptr().cast(),
            srv_val.len().saturating_mul(2) as u32,
        );
        let _ = RegSetValueExW(
            hkey,
            ov_name.as_ptr(),
            0,
            REG_SZ,
            ov_val.as_ptr().cast(),
            ov_val.len().saturating_mul(2) as u32,
        );
        RegCloseKey(hkey);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn apply_sys_proxy_for_user_sid(
    sid: &str,
    _enable: bool,
    _server: &str,
    _bypass_list: &str,
) -> Result<(), XoError> {
    validate_user_sid(sid)?;
    Err(XoError::SystemPolicy("HKU sys_proxy is Windows-only".into()))
}
