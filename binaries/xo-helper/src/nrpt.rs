//! Windows NRPT (`DnsPolicyConfig`) rule builder, GPO shadowing detector,
//! and Win10 Build `<= 17763` Event ID 1023 workaround.
//!
//! Strictly creates and removes only subkeys prefixed with **`Xo-`**.

use xo_core::XoError;

/// Local NRPT registry store path (`HKLM\...`).
pub const NRPT_LOCAL_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// Group Policy NRPT registry path (`HKLM\...`).
///
/// If this key **exists** (even when empty!), Windows shadows the local NRPT store.
pub const NRPT_GPO_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// One planned NRPT registry subkey (`Xo-*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoNrptRuleEntry {
    pub key_name: String,
    pub namespaces: Vec<String>,
    pub dns_servers: String,
}

/// Build NRPT rule entries, automatically splitting multi-namespace lists into
/// single-namespace keys on Windows 10 builds `<= 17763` (prevents Event ID 1023).
#[must_use]
pub fn plan_nrpt_entries(
    namespaces: &[String],
    dns_servers: &str,
    os_build: u32,
) -> Vec<XoNrptRuleEntry> {
    if namespaces.is_empty() {
        return Vec::new();
    }
    if os_build <= 17_763 && namespaces.len() > 1 {
        namespaces
            .iter()
            .enumerate()
            .map(|(i, ns)| XoNrptRuleEntry {
                key_name: format!("Xo-rule-{i}"),
                namespaces: vec![ns.clone()],
                dns_servers: dns_servers.to_owned(),
            })
            .collect()
    } else {
        vec![XoNrptRuleEntry {
            key_name: "Xo-primary".to_owned(),
            namespaces: namespaces.to_vec(),
            dns_servers: dns_servers.to_owned(),
        }]
    }
}

/// Check whether `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
/// **exists** (reports `true` even if the key contains zero values/subkeys).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn detect_nrpt_gpo_shadowing() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW};
    let sk: Vec<u16> = NRPT_GPO_POLICY_KEY.encode_utf16().chain(Some(0)).collect();
    let mut hkey = std::ptr::null_mut();
    // SAFETY: `hkey` closed immediately on success; strictly read-only probe.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sk.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == 0 {
        unsafe { RegCloseKey(hkey) };
        true
    } else {
        false
    }
}

#[cfg(not(windows))]
pub fn detect_nrpt_gpo_shadowing() -> bool {
    false
}

/// Install planned `Xo-*` NRPT entries into `HKLM\...\Dnscache\Parameters\DnsPolicyConfig`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn install_nrpt_entries(entries: &[XoNrptRuleEntry]) -> Result<Vec<String>, XoError> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegSetValueExW,
    };

    let mut created = Vec::with_capacity(entries.len());
    for entry in entries {
        if !entry.key_name.starts_with("Xo-") {
            return Err(XoError::SystemPolicy(
                "refused to write NRPT key without Xo- prefix".into(),
            ));
        }
        let full_path = format!(r"{NRPT_LOCAL_KEY}\{}", entry.key_name);
        let sk: Vec<u16> = full_path.encode_utf16().chain(Some(0)).collect();
        let mut hkey = std::ptr::null_mut();
        // SAFETY: `sk` is NUL-terminated UTF-16; `hkey` is closed before continuing.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                sk.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(XoError::SystemPolicy(format!("RegCreateKeyExW NRPT failed: {rc}")));
        }

        let ver_name: Vec<u16> = "Version".encode_utf16().chain(Some(0)).collect();
        let ver_val = 2u32.to_le_bytes();
        let opt_name: Vec<u16> = "ConfigOptions".encode_utf16().chain(Some(0)).collect();
        let opt_val = 0x08u32.to_le_bytes(); // Generic DNS Server
        let srv_name: Vec<u16> = "GenericDNSServers".encode_utf16().chain(Some(0)).collect();
        let srv_val: Vec<u16> = entry.dns_servers.encode_utf16().chain(Some(0)).collect();
        let ns_name: Vec<u16> = "Name".encode_utf16().chain(Some(0)).collect();
        let mut ns_multi = Vec::<u16>::new();
        for ns in &entry.namespaces {
            ns_multi.extend(ns.encode_utf16());
            ns_multi.push(0);
        }
        ns_multi.push(0); // double-NUL terminator for REG_MULTI_SZ

        // SAFETY: All buffers are properly NUL-terminated UTF-16 / 4-byte DWORDs with byte lengths.
        unsafe {
            let _ = RegSetValueExW(hkey, ver_name.as_ptr(), 0, REG_DWORD, ver_val.as_ptr(), 4);
            let _ = RegSetValueExW(hkey, opt_name.as_ptr(), 0, REG_DWORD, opt_val.as_ptr(), 4);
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
                ns_name.as_ptr(),
                0,
                REG_MULTI_SZ,
                ns_multi.as_ptr().cast(),
                ns_multi.len().saturating_mul(2) as u32,
            );
            RegCloseKey(hkey);
        }
        created.push(entry.key_name.clone());
    }
    Ok(created)
}

/// Remove ONLY `Xo-*` NRPT subkeys recorded in `RecoveryJournal`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn remove_nrpt_entries(keys: &[String]) {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RegDeleteTreeW};
    for name in keys {
        if !name.starts_with("Xo-") {
            continue;
        }
        let full_path = format!(r"{NRPT_LOCAL_KEY}\{name}");
        let sk: Vec<u16> = full_path.encode_utf16().chain(Some(0)).collect();
        // SAFETY: Strictly removes our own `Xo-*` leaf subkey under DnsPolicyConfig.
        unsafe {
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, sk.as_ptr());
        }
    }
}

#[cfg(not(windows))]
pub fn install_nrpt_entries(_entries: &[XoNrptRuleEntry]) -> Result<Vec<String>, XoError> {
    Err(XoError::SystemPolicy("NRPT is Windows-only".into()))
}

#[cfg(not(windows))]
pub fn remove_nrpt_entries(_keys: &[String]) {}
