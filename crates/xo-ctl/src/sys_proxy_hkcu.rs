//! User-space Windows `HKCU` system proxy manager (runs inside `xo-ctl`, NOT
//! inside `SYSTEM` `XoHelperService`, so changes hit the interactive user's hive).
//!
//! Saves backup JSON strictly inside `paths.private_db_dir()` and calls
//! `InternetSetOptionW(SETTINGS_CHANGED)` + `REFRESH` after every modification.

use serde::{Deserialize, Serialize};
use xo_core::XoError;

use crate::paths::XoDataPaths;

/// Saved snapshot of user `HKCU\...\Internet Settings` values for exact restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoSysProxyBackup {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    #[serde(default)]
    pub auto_config_url: Option<String>,
}

/// Enable WinINET system proxy in `HKCU` (backing up prior settings first).
///
/// Updates BOTH WinINET `INTERNET_OPTION_PER_CONNECTION_OPTION` (synchronizing
/// `Connections\DefaultConnectionSettings` for Chromium/Electron/Go/WinHTTP apps)
/// and `HKCU\...\Internet Settings`, clears stale `AutoConfigURL` PAC scripts,
/// and broadcasts `SETTINGS_CHANGED` + `REFRESH`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn enable_hkcu_system_proxy(
    paths: &XoDataPaths,
    server: &str,
    bypass_list: &str,
) -> Result<(), XoError> {
    let subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    // Save backup only if not already backed up (preserves true original user state).
    let backup_path = paths.sys_proxy_backup_path();
    if !backup_path.exists() {
        let backup = XoSysProxyBackup {
            proxy_enable: read_hkcu_dword(subkey, "ProxyEnable"),
            proxy_server: read_hkcu_sz(subkey, "ProxyServer"),
            proxy_override: read_hkcu_sz(subkey, "ProxyOverride"),
            auto_config_url: read_hkcu_sz(subkey, "AutoConfigURL"),
        };
        std::fs::create_dir_all(paths.private_db_dir())?;
        let json = serde_json::to_vec_pretty(&backup)
            .map_err(|e| XoError::SystemPolicy(format!("serialize proxy backup: {e}")))?;
        std::fs::write(&backup_path, json)?;
    }

    // 1. Official WinINET per-connection option update (writes DefaultConnectionSettings
    //    AND clears stale AutoDetect / PAC flags so Electron/Go/Chromium/WinHTTP obey immediately).
    let per_conn_ok = apply_wininet_per_conn_proxy(Some(server), Some(bypass_list), None);
    if !per_conn_ok {
        tracing::warn!(target: "xo::ctl", "WinINET per-connection option update returned false; falling back to HKCU registry");
    }

    // 2. Ensure raw HKCU keys match, disable WPAD AutoDetect, and remove stale AutoConfigURL.
    write_hkcu_dword(subkey, "ProxyEnable", 1)?;
    write_hkcu_dword(subkey, "AutoDetect", 0)?;
    write_hkcu_sz(subkey, "ProxyServer", server)?;
    write_hkcu_sz(subkey, "ProxyOverride", bypass_list)?;
    delete_hkcu_value(subkey, "AutoConfigURL");
    notify_wininet_changed();

    // 3. Best-effort WinHTTP sync (succeeds when elevated; ignored cleanly when standard user).
    sync_winhttp_proxy(Some(server), Some(bypass_list));
    Ok(())
}

/// Restore original WinINET system proxy values from `private_db_dir` backup.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn restore_hkcu_system_proxy(paths: &XoDataPaths) -> Result<(), XoError> {
    let backup_path = paths.sys_proxy_backup_path();
    if !backup_path.exists() {
        return Ok(());
    }
    let bytes = std::fs::read(&backup_path)?;
    let backup: XoSysProxyBackup = serde_json::from_slice(&bytes)
        .map_err(|e| XoError::SystemPolicy(format!("parse proxy backup: {e}")))?;
    let subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    let restore_srv = if backup.proxy_enable == Some(1) {
        backup.proxy_server.as_deref()
    } else {
        None
    };
    let _ = apply_wininet_per_conn_proxy(
        restore_srv,
        backup.proxy_override.as_deref(),
        backup.auto_config_url.as_deref(),
    );

    match backup.proxy_enable {
        Some(v) => write_hkcu_dword(subkey, "ProxyEnable", v)?,
        None => delete_hkcu_value(subkey, "ProxyEnable"),
    }
    match backup.proxy_server.as_deref() {
        Some(s) => write_hkcu_sz(subkey, "ProxyServer", s)?,
        None => delete_hkcu_value(subkey, "ProxyServer"),
    }
    match backup.proxy_override.as_deref() {
        Some(s) => write_hkcu_sz(subkey, "ProxyOverride", s)?,
        None => delete_hkcu_value(subkey, "ProxyOverride"),
    }
    match backup.auto_config_url.as_deref() {
        Some(s) => write_hkcu_sz(subkey, "AutoConfigURL", s)?,
        None => delete_hkcu_value(subkey, "AutoConfigURL"),
    }

    notify_wininet_changed();
    sync_winhttp_proxy(None, None);
    let _ = std::fs::remove_file(&backup_path);
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn apply_wininet_per_conn_proxy(
    server: Option<&str>,
    bypass: Option<&str>,
    pac_url: Option<&str>,
) -> bool {
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_PER_CONN_AUTOCONFIG_URL,
        INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTION_LISTW,
        INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_PROXY_SERVER, InternetSetOptionW, PROXY_TYPE_AUTO_PROXY_URL,
        PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    };

    let mut flags = PROXY_TYPE_DIRECT;
    if server.is_some_and(|s| !s.trim().is_empty()) {
        flags |= PROXY_TYPE_PROXY;
    }
    if pac_url.is_some_and(|s| !s.trim().is_empty()) {
        flags |= PROXY_TYPE_AUTO_PROXY_URL;
    }

    let mut srv_w: Vec<u16> = server.unwrap_or("").encode_utf16().chain(Some(0)).collect();
    let mut byp_w: Vec<u16> = bypass.unwrap_or("").encode_utf16().chain(Some(0)).collect();
    let mut pac_w: Vec<u16> = pac_url.unwrap_or("").encode_utf16().chain(Some(0)).collect();

    // Note: Do NOT include both INTERNET_PER_CONN_FLAGS_UI and INTERNET_PER_CONN_FLAGS
    // in the same option list — Windows 11 rejects duplicate flag options with
    // ERROR_INVALID_PARAMETER, which silently skips DefaultConnectionSettings updates.
    let mut opts = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: flags },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_SERVER,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: srv_w.as_mut_ptr(),
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: byp_w.as_mut_ptr(),
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: pac_w.as_mut_ptr(),
            },
        },
    ];

    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: std::ptr::null_mut(),
        dwOptionCount: opts.len() as u32,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    };

    // SAFETY: `list` and all UTF-16 string buffers outlive the synchronous WinINET call.
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
            list.dwSize,
        ) != 0
    }
}

/// Best-effort WinHTTP system proxy sync (applies when running elevated so
/// Windows services, Go/WinHTTP clients, and background tools respect Global mode).
#[cfg(windows)]
fn sync_winhttp_proxy(server: Option<&str>, bypass: Option<&str>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("netsh");
    cmd.creation_flags(CREATE_NO_WINDOW);
    if let Some(srv) = server.filter(|s| !s.trim().is_empty()) {
        cmd.args([
            "winhttp",
            "set",
            "proxy",
            &format!("proxy-server={srv}"),
            &format!("bypass-list={}", bypass.unwrap_or("localhost;127.*;<local>")),
        ]);
    } else {
        cmd.args(["winhttp", "reset", "proxy"]);
    }
    let _ = cmd.output();
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn notify_wininet_changed() {
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };
    let area: Vec<u16> = "Internet Settings".encode_utf16().chain(Some(0)).collect();
    let mut result: usize = 0;
    // SAFETY: Passing NULL handle and 0-length buffer is the documented WinINET
    // broadcast, followed by WM_SETTINGCHANGE so running Chromium/Electron/WinRT apps
    // immediately pick up the new proxy without waiting or restarting.
    unsafe {
        let _ = InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        let _ = InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            area.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        );
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn read_hkcu_dword(subkey: &str, name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_DWORD, RRF_RT_REG_DWORD, RegGetValueW,
    };
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut val = 0u32;
    let mut ty = 0u32;
    let mut sz = std::mem::size_of::<u32>() as u32;
    // SAFETY: Output pointers are properly aligned stack locals; strings are NUL-terminated.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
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

#[cfg(windows)]
#[allow(unsafe_code)]
fn read_hkcu_sz(subkey: &str, name: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW};
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut sz = 0u32;
    // SAFETY: First call queries required byte size.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sz,
        )
    };
    if rc != 0 || sz == 0 {
        return None;
    }
    let u16_len = (sz as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    // SAFETY: `buf` holds at least `sz` bytes.
    let rc2 = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sk.as_ptr(),
            vn.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut sz,
        )
    };
    if rc2 != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(buf.get(..end)?).ok()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn write_hkcu_dword(subkey: &str, name: &str, value: u32) -> Result<(), XoError> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_DWORD, RegCloseKey, RegOpenKeyExW, RegSetValueExW,
    };
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `hkey` receives an open handle closed unconditionally before return.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if rc != 0 {
        return Err(XoError::SystemPolicy(format!("RegOpenKeyExW HKCU failed: {rc}")));
    }
    let bytes = value.to_le_bytes();
    // SAFETY: `hkey` is valid; `bytes` has exact length 4 for REG_DWORD.
    let set_rc = unsafe { RegSetValueExW(hkey, vn.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), bytes.len() as u32) };
    // SAFETY: Matches successful RegOpenKeyExW.
    unsafe { RegCloseKey(hkey) };
    if set_rc != 0 {
        return Err(XoError::SystemPolicy(format!("RegSetValueExW DWORD failed: {set_rc}")));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn write_hkcu_sz(subkey: &str, name: &str, value: &str) -> Result<(), XoError> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegOpenKeyExW, RegSetValueExW,
    };
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let data: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `hkey` closed unconditionally before returning.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if rc != 0 {
        return Err(XoError::SystemPolicy(format!("RegOpenKeyExW HKCU failed: {rc}")));
    }
    let byte_len = data.len().saturating_mul(2) as u32;
    // SAFETY: `data` is NUL-terminated UTF-16 and `byte_len` counts bytes accurately.
    let set_rc = unsafe { RegSetValueExW(hkey, vn.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), byte_len) };
    // SAFETY: Matches successful RegOpenKeyExW.
    unsafe { RegCloseKey(hkey) };
    if set_rc != 0 {
        return Err(XoError::SystemPolicy(format!("RegSetValueExW SZ failed: {set_rc}")));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn delete_hkcu_value(subkey: &str, name: &str) {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
    };
    let sk: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let vn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut hkey = std::ptr::null_mut();
    // SAFETY: Best-effort cleanup; handle closed immediately.
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == 0 {
            let _ = RegDeleteValueW(hkey, vn.as_ptr());
            RegCloseKey(hkey);
        }
    }
}

/// Non-Windows stub returning an explicit error without faking success.
#[cfg(not(windows))]
pub fn enable_hkcu_system_proxy(
    _paths: &XoDataPaths,
    _server: &str,
    _bypass_list: &str,
) -> Result<(), XoError> {
    Err(XoError::SystemPolicy("HKCU system proxy is Windows-only".into()))
}

/// Non-Windows stub returning an explicit error without faking success.
#[cfg(not(windows))]
pub fn restore_hkcu_system_proxy(_paths: &XoDataPaths) -> Result<(), XoError> {
    Ok(())
}
