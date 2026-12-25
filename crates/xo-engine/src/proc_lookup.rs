//! Fast, zero-elevation local TCP client process attribution.
//!
//! On Windows, resolves the owning executable basename (e.g. `chrome.exe`,
//! `Weixin.exe`, `Antigravity.exe`) for loopback connections accepted by the
//! local HTTP / SOCKS5 proxy via `GetExtendedTcpTable` +
//! `QueryFullProcessImageNameW`. On non-Windows targets (iOS/macOS/Linux),
//! returns `None` with zero overhead.

use std::net::SocketAddr;

/// Resolve the local executable basename owning TCP client `peer` (loopback).
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn resolve_local_tcp_process(peer: SocketAddr) -> Option<String> {
    if !peer.ip().is_loopback() {
        return None;
    }
    let pid = match peer {
        SocketAddr::V4(v4) => find_ipv4_owner_pid(*v4.ip(), v4.port())?,
        SocketAddr::V6(v6) => find_ipv6_owner_pid(*v6.ip(), v6.port())?,
    };
    if pid <= 4 {
        return None;
    }
    resolve_pid_basename(pid)
}

#[cfg(not(windows))]
pub fn resolve_local_tcp_process(_peer: SocketAddr) -> Option<String> {
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn find_ipv4_owner_pid(ip: std::net::Ipv4Addr, port: u16) -> Option<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let want_ip = u32::from_ne_bytes(ip.octets());
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size with null pointer is documented by Win32.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut cap = buf.len() as u32;
    // SAFETY: `buf` is valid writable memory of length `cap`.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut cap,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != NO_ERROR || (cap as usize) < std::mem::size_of::<u32>() {
        return None;
    }
    // SAFETY: Buffer starts with `MIB_TCPTABLE_OWNER_PID` header (`dwNumEntries: u32`)
    // followed by `dwNumEntries` contiguous `MIB_TCPROW_OWNER_PID` structs.
    unsafe {
        let table = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let count = (*table).dwNumEntries as usize;
        let max_rows = (cap as usize)
            .saturating_sub(std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let n = count.min(max_rows);
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), n);
        for row in rows {
            let local_port = u16::from_be(row.dwLocalPort as u16);
            if local_port == port && row.dwLocalAddr == want_ip {
                return Some(row.dwOwningPid);
            }
        }
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn find_ipv6_owner_pid(ip: std::net::Ipv6Addr, port: u16) -> Option<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let want_ip = ip.octets();
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size with null pointer.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
    let mut cap = buf.len() as u32;
    // SAFETY: `buf` is valid writable memory of length `cap`.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut cap,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != NO_ERROR || (cap as usize) < std::mem::size_of::<u32>() {
        return None;
    }
    // SAFETY: Buffer starts with `MIB_TCP6TABLE_OWNER_PID` header followed by rows.
    unsafe {
        let table = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        let count = (*table).dwNumEntries as usize;
        let max_rows = (cap as usize)
            .saturating_sub(std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        let n = count.min(max_rows);
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), n);
        for row in rows {
            let local_port = u16::from_be(row.dwLocalPort as u16);
            if local_port == port && row.ucLocalAddr == want_ip {
                return Some(row.dwOwningPid);
            }
        }
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn resolve_pid_basename(pid: u32) -> Option<String> {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    static CACHE: OnceLock<Mutex<HashMap<u32, String>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(name) = guard.get(&pid)
    {
        return Some(name.clone());
    }

    // SAFETY: Standard Win32 limited-information process image query; handle is always closed.
    let name = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let slice = buf.get(..len as usize)?;
        let full = String::from_utf16_lossy(slice);
        Path::new(&full)
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned)
    }?;

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(pid, name.clone());
    }
    Some(name)
}
