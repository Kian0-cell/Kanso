//! Wintun adapter creation, protected absolute-path DLL verification,
//! `ConvertInterfaceLuidToGuid` + `SetInterfaceDnsSettings`, and `xo_tun::XoPacketDevice` adapter.

use std::path::Path;

use xo_core::XoError;
use xo_tun::validate_wintun_ring_capacity;

/// Strictly validate `wintun.dll` path (must be absolute and outside writable `%TEMP%`/`%TMP%`).
pub fn validate_wintun_dll_path(path: &Path) -> Result<(), XoError> {
    if !path.is_absolute() {
        return Err(XoError::Wintun(
            "wintun.dll path must be an absolute path inside a protected install directory".into(),
        ));
    }
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains(r"\appdata\local\temp\") || lower.contains(r"\windows\temp\") {
        return Err(XoError::Wintun(
            "refused to load wintun.dll from a user-writable temp directory".into(),
        ));
    }
    Ok(())
}

/// Validate both Wintun DLL path and ring buffer capacity (`0x20000..=0x4000000`, power of two).
pub fn validate_wintun_params(dll_path: Option<&Path>, ring_bytes: u32) -> Result<u32, XoError> {
    if let Some(p) = dll_path {
        validate_wintun_dll_path(p)?;
    }
    validate_wintun_ring_capacity(ring_bytes)
}

/// Check whether a signed `wintun.dll` is present at the configured protected absolute path.
#[must_use]
pub fn is_wintun_ready(dll_path: Option<&Path>) -> bool {
    let Some(p) = dll_path else {
        return false;
    };
    validate_wintun_dll_path(p).is_ok() && p.is_file()
}

/// Configure per-interface DNS servers via `SetInterfaceDnsSettings` (Win10 Build >= 19041)
/// converting `NET_LUID` to `GUID` first via `ConvertInterfaceLuidToGuid`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn set_interface_dns_via_luid(luid_value: u64, dns_servers_csv: &str) -> Result<(), XoError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
        DNS_SETTING_NAMESERVER, SetInterfaceDnsSettings,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    if crate::smhnr::query_os_build() < 19_041 {
        return Err(XoError::SystemPolicy(
            "SetInterfaceDnsSettings requires Windows 10 Build >= 19041; use NRPT fallback".into(),
        ));
    }

    let luid = NET_LUID_LH { Value: luid_value };
    let mut guid = windows_sys::core::GUID {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    // SAFETY: `luid` and `guid` are properly initialized stack locals.
    let cv_rc = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if cv_rc != 0 {
        return Err(XoError::Wintun(format!("ConvertInterfaceLuidToGuid failed: {cv_rc}")));
    }

    let mut ns_wide: Vec<u16> = dns_servers_csv.encode_utf16().chain(Some(0)).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER),
        Domain: std::ptr::null_mut(),
        NameServer: ns_wide.as_mut_ptr(),
        SearchList: std::ptr::null_mut(),
        RegistrationEnabled: 0,
        RegisterAdapterName: 0,
        EnableLLMNR: 0,
        QueryAdapterName: 0,
        ProfileNameServer: std::ptr::null_mut(),
    };

    // SAFETY: `ns_wide` outlives `SetInterfaceDnsSettings`; `guid` comes directly from `ConvertInterfaceLuidToGuid`.
    let rc = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if rc != 0 {
        return Err(XoError::Wintun(format!("SetInterfaceDnsSettings failed: {rc}")));
    }
    Ok(())
}

/// Assign static IPv4 (`198.18.0.1/16`), MTU, physical bypass host-route for the
/// proxy server (preventing routing loops), and split-default routes
/// (`0.0.0.0/1` + `128.0.0.0/1`) onto the active Wintun interface.
///
/// Returns the resolved IPv4 proxy bypass host route (if installed) so
/// `cleanup_wintun_routes` can remove it cleanly on shutdown.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn configure_wintun_ipv4_and_routes(
    if_index: u32,
    proxy_server_host: Option<&str>,
    mtu: usize,
) -> Result<Option<String>, XoError> {
    use std::net::{Ipv4Addr, ToSocketAddrs};
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if if_index == 0 {
        return Err(XoError::Wintun(
            "Wintun interface index is 0; cannot assign IPv4 routes".into(),
        ));
    }

    // 1. Discover current physical default gateway BEFORE adding split-default routes.
    let mut best_row: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
    // Destination 1.1.1.1 in network byte order (big endian u32 in Win32 IPAddr).
    let probe_dst = u32::from_ne_bytes([1, 1, 1, 1]);
    let phys_route = unsafe { GetBestRoute(probe_dst, 0, &mut best_row) == 0 }.then(|| {
        let gw_ip = Ipv4Addr::from(best_row.dwForwardNextHop.to_ne_bytes());
        let phys_if = best_row.dwForwardIfIndex;
        (gw_ip, phys_if)
    });

    // 2. Assign 198.18.0.1/16 + MTU to the Wintun adapter.
    let if_str = if_index.to_string();
    let addr_out = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={if_str}"),
            "static",
            "198.18.0.1",
            "255.255.0.0",
        ])
        .output()?;
    if !addr_out.status.success() {
        let stderr = String::from_utf8_lossy(&addr_out.stderr);
        return Err(XoError::Wintun(format!(
            "netsh set Wintun IPv4 failed: {}",
            stderr.trim()
        )));
    }

    let _ = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &if_str,
            &format!("mtu={mtu}"),
            "store=active",
        ])
        .output();

    // 3. Pin proxy server IPv4 directly to physical gateway so proxy packets never loop into TUN.
    let mut installed_bypass: Option<String> = None;
    if let (Some(host), Some((gw_ip, phys_if))) = (proxy_server_host, phys_route)
        && phys_if != if_index
    {
        let resolved_v4: Option<Ipv4Addr> = host
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
            .or_else(|| {
                (host.trim(), 443)
                    .to_socket_addrs()
                    .ok()?
                    .find_map(|sa| match sa.ip() {
                        std::net::IpAddr::V4(v4) => Some(v4),
                        std::net::IpAddr::V6(_) => None,
                    })
            });
        if let Some(srv_v4) = resolved_v4
            && !srv_v4.is_loopback()
            && !srv_v4.is_private()
        {
            let srv_str = srv_v4.to_string();
            let gw_str = gw_ip.to_string();
            let phys_if_str = phys_if.to_string();
            let _ = std::process::Command::new("route")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "add",
                    &srv_str,
                    "mask",
                    "255.255.255.255",
                    &gw_str,
                    "metric",
                    "1",
                    "if",
                    &phys_if_str,
                ])
                .output();
            installed_bypass = Some(srv_str);
        }
    }

    // 4. Install safe split-default routes (0.0.0.0/1 + 128.0.0.0/1) via Wintun so
    //    Windows' original 0.0.0.0/0 physical route stays intact as automatic fallback.
    for prefix in ["0.0.0.0", "128.0.0.0"] {
        let out = std::process::Command::new("route")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "add",
                prefix,
                "mask",
                "128.0.0.0",
                "198.18.0.1",
                "metric",
                "5",
                "if",
                &if_str,
            ])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            cleanup_wintun_routes(installed_bypass.as_deref());
            return Err(XoError::Wintun(format!(
                "route add {prefix}/1 failed: {}",
                stderr.trim()
            )));
        }
    }
    Ok(installed_bypass)
}

/// Remove split-default Wintun routes and any proxy bypass host route cleanly.
#[cfg(windows)]
pub fn cleanup_wintun_routes(proxy_bypass_ipv4: Option<&str>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    for prefix in ["0.0.0.0", "128.0.0.0"] {
        let _ = std::process::Command::new("route")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["delete", prefix, "mask", "128.0.0.0", "198.18.0.1"])
            .output();
    }
    if let Some(ip) = proxy_bypass_ipv4 {
        let _ = std::process::Command::new("route")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["delete", ip, "mask", "255.255.255.255"])
            .output();
    }
}

/// Real Wintun session wrapped as `xo_tun::XoPacketDevice`.
#[cfg(windows)]
pub struct XoWintunDevice {
    session: std::sync::Arc<wintun_bindings::Session>,
    mtu: usize,
    luid: u64,
    if_index: u32,
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl XoWintunDevice {
    /// Load signed `wintun.dll` from an absolute protected path, create/open adapter, and start session.
    pub fn open_or_create(
        dll_path: &Path,
        adapter_name: &str,
        ring_bytes: u32,
        mtu: usize,
    ) -> Result<Self, XoError> {
        let valid_ring = validate_wintun_params(Some(dll_path), ring_bytes)?;
        // SAFETY: `dll_path` has been validated absolute & outside temp; `verify_binary_signature`
        // feature is enabled in `Cargo.toml` so wintun-bindings validates Authenticode signature.
        let wintun = unsafe { wintun_bindings::load_from_path(dll_path) }
            .map_err(|e| XoError::Wintun(format!("load wintun.dll failed: {e}")))?;

        let adapter = match wintun_bindings::Adapter::open(&wintun, adapter_name) {
            Ok(a) => a,
            Err(_) => wintun_bindings::Adapter::create(&wintun, adapter_name, "XoTun", None)
                .map_err(|e| XoError::Wintun(format!("create wintun adapter failed: {e}")))?,
        };
        let luid = adapter.get_luid();
        let if_index = adapter.get_adapter_index().unwrap_or(0);
        let session = adapter
            .start_session(valid_ring)
            .map_err(|e| XoError::Wintun(format!("start wintun session failed: {e}")))?;

        Ok(Self {
            session,
            mtu,
            luid: unsafe { std::mem::transmute_copy(&luid) },
            if_index,
        })
    }

    /// Underlying `NET_LUID` value (`u64`) for WFP `FWPM_CONDITION_IP_LOCAL_INTERFACE`.
    #[must_use]
    pub const fn luid(&self) -> u64 {
        self.luid
    }

    /// Interface index.
    #[must_use]
    pub const fn if_index(&self) -> u32 {
        self.if_index
    }
}

#[cfg(windows)]
impl xo_tun::XoPacketDevice for XoWintunDevice {
    fn recv_batch<'a>(
        &'a mut self,
        out: &'a mut Vec<xo_tun::XoPacketBuf>,
        max: usize,
    ) -> xo_proto::XoBoxFuture<'a, Result<usize, XoError>> {
        let session = std::sync::Arc::clone(&self.session);
        Box::pin(async move {
            let mut count = 0usize;
            while count < max.max(1) {
                match session.try_receive() {
                    Ok(Some(pkt)) => {
                        out.push(xo_tun::XoPacketBuf::from_vec(pkt.bytes().to_vec()));
                        count = count.saturating_add(1);
                    }
                    Ok(None) => {
                        if count == 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                            continue;
                        }
                        break;
                    }
                    Err(e) => {
                        return Err(XoError::Wintun(format!("wintun try_receive: {e}")));
                    }
                }
            }
            Ok(count)
        })
    }

    fn send_batch<'a>(
        &'a mut self,
        pkts: &'a [xo_tun::XoPacketBuf],
    ) -> xo_proto::XoBoxFuture<'a, Result<usize, XoError>> {
        let session = std::sync::Arc::clone(&self.session);
        Box::pin(async move {
            let mut sent = 0usize;
            for pkt in pkts {
                let Ok(len_u16) = u16::try_from(pkt.len()) else {
                    continue;
                };
                match session.allocate_send_packet(len_u16) {
                    Ok(mut slot) => {
                        let dst = slot.bytes_mut();
                        let take = dst.len().min(pkt.len());
                        if let (Some(d), Some(s)) = (dst.get_mut(..take), pkt.as_slice().get(..take))
                        {
                            d.copy_from_slice(s);
                        }
                        // Always call send_packet once allocated so ring buffer never stalls.
                        session.send_packet(slot);
                        sent = sent.saturating_add(1);
                    }
                    Err(_) => break,
                }
            }
            Ok(sent)
        })
    }

    fn mtu(&self) -> usize {
        self.mtu
    }
}
