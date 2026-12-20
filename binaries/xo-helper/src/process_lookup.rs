//! Real Windows process attribution via `GetExtendedTcpTable` / `GetExtendedUdpTable`,
//! `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, and `QueryFullProcessImageNameW`,
//! with a bounded short-TTL LRU cache and case-insensitive game bypass matching.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;

/// Resolved process identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoProcessInfo {
    pub pid: u32,
    pub exe_path: String,
    pub exe_name: String,
}

type ProcessCacheMap = LruCache<(u8, SocketAddr), (Option<XoProcessInfo>, Instant)>;

/// Bounded LRU cache avoiding repeated full-table enumerations on every packet.
pub struct XoProcessLookup {
    cache: Mutex<ProcessCacheMap>,
    ttl: Duration,
    bypass_names: Vec<String>,
}

impl XoProcessLookup {
    /// Create a process lookup cache (`256` entries, `2s` TTL).
    #[must_use]
    pub fn new(bypass_names: Vec<String>) -> Self {
        let cap = NonZeroUsize::new(256).unwrap_or(NonZeroUsize::MIN);
        let normalized = bypass_names
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            cache: Mutex::new(LruCache::new(cap)),
            ttl: Duration::from_secs(2),
            bypass_names: normalized,
        }
    }

    /// Update the process bypass executable list dynamically (`SetProcessBypass`).
    pub fn set_bypass_names(&mut self, names: Vec<String>) {
        self.bypass_names = names
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }

    /// Check if `exe_name` matches the configured game/process bypass list.
    #[must_use]
    pub fn is_bypassed(&self, exe_name: &str) -> bool {
        let lower = exe_name.trim().to_ascii_lowercase();
        self.bypass_names.iter().any(|b| b == &lower)
    }

    /// Resolve owning process for a local `(is_udp, local_addr)` tuple.
    #[must_use]
    pub fn lookup(&self, is_udp: bool, local_addr: SocketAddr) -> Option<XoProcessInfo> {
        let key = (u8::from(is_udp), local_addr);
        let now = Instant::now();
        if let Ok(mut cache) = self.cache.lock()
            && let Some((cached, ts)) = cache.get(&key)
            && now.duration_since(*ts) < self.ttl
        {
            return cached.clone();
        }

        let found = query_owner_process(is_udp, local_addr);
        if let Ok(mut cache) = self.cache.lock() {
            cache.put(key, (found.clone(), now));
        }
        found
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn query_owner_process(is_udp: bool, local: SocketAddr) -> Option<XoProcessInfo> {
    let pid = if is_udp {
        lookup_udp_pid(local)?
    } else {
        lookup_tcp_pid(local)?
    };
    let exe_path = query_process_image_path(pid)?;
    let exe_name = std::path::Path::new(&exe_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| exe_path.clone());
    Some(XoProcessInfo {
        pid,
        exe_path,
        exe_name,
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn lookup_tcp_pid(local: SocketAddr) -> Option<u32> {
    use std::net::{IpAddr, Ipv4Addr};
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let IpAddr::V4(want_ip) = local.ip() else {
        return None;
    };
    let want_port = local.port();
    let mut size = 0u32;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        // SAFETY: First call queries required size; subsequent calls pass sized `buf`.
        let rc = unsafe {
            GetExtendedTcpTable(
                if buf.is_empty() {
                    std::ptr::null_mut()
                } else {
                    buf.as_mut_ptr().cast()
                },
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == 0 {
            break;
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        buf.resize(size as usize, 0);
    }
    if buf.len() < std::mem::size_of::<u32>() {
        return None;
    }
    // SAFETY: Buffer was filled by `GetExtendedTcpTable` with `MIB_TCPTABLE_OWNER_PID`.
    let table = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let count = unsafe { (*table).dwNumEntries as usize };
    let row_size = std::mem::size_of::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID>();
    let base_off = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    for i in 0..count {
        let end = base_off.checked_add(i.checked_add(1)?.checked_mul(row_size)?)?;
        if end > buf.len() {
            break;
        }
        // SAFETY: Bounds checked above against `buf.len()`.
        let row = unsafe { &*(*table).table.as_ptr().add(i) };
        let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        let port = u16::from_be(row.dwLocalPort as u16);
        if (ip == want_ip || ip.is_unspecified()) && port == want_port {
            return Some(row.dwOwningPid);
        }
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn lookup_udp_pid(local: SocketAddr) -> Option<u32> {
    use std::net::{IpAddr, Ipv4Addr};
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let IpAddr::V4(want_ip) = local.ip() else {
        return None;
    };
    let want_port = local.port();
    let mut size = 0u32;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        // SAFETY: Standard resize loop handling ERROR_INSUFFICIENT_BUFFER.
        let rc = unsafe {
            GetExtendedUdpTable(
                if buf.is_empty() {
                    std::ptr::null_mut()
                } else {
                    buf.as_mut_ptr().cast()
                },
                &mut size,
                0,
                u32::from(AF_INET),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == 0 {
            break;
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        buf.resize(size as usize, 0);
    }
    if buf.len() < std::mem::size_of::<u32>() {
        return None;
    }
    let table = buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
    let count = unsafe { (*table).dwNumEntries as usize };
    let row_size = std::mem::size_of::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_UDPROW_OWNER_PID>();
    let base_off = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    for i in 0..count {
        let end = base_off.checked_add(i.checked_add(1)?.checked_mul(row_size)?)?;
        if end > buf.len() {
            break;
        }
        // SAFETY: Bounds checked above against `buf.len()`.
        let row = unsafe { &*(*table).table.as_ptr().add(i) };
        let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        let port = u16::from_be(row.dwLocalPort as u16);
        if (ip == want_ip || ip.is_unspecified()) && port == want_port {
            return Some(row.dwOwningPid);
        }
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn query_process_image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use crate::win_raii::win::XoWinHandle;

    if pid == 0 || pid == 4 {
        return Some("System".into());
    }
    // SAFETY: Least-privilege open; wrapped in XoWinHandle for guaranteed CloseHandle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = XoWinHandle::new(raw)?;

    let mut buf = vec![0u16; 1_024];
    // IMPORTANT: `lpdwSize` is in UTF-16 code units, NOT bytes!
    let mut chars = buf.len() as u32;
    // SAFETY: `buf` has capacity `chars` UTF-16 code units.
    let ok = unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut chars) != 0 };
    if !ok || chars == 0 {
        return None;
    }
    let slice = buf.get(..chars as usize)?;
    String::from_utf16(slice).ok()
}

#[cfg(not(windows))]
fn query_owner_process(_is_udp: bool, _local: SocketAddr) -> Option<XoProcessInfo> {
    None
}
