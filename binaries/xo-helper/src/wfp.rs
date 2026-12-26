//! Dynamic-session WFP Kill Switch (`FWPM_SESSION_FLAG_DYNAMIC`).
//!
//! If `XoHelperService` is force-killed (`taskkill /F`) or crashes, BFE automatically
//! tears down all filters in the dynamic session so the host is never stranded offline.
//!
//! Rule priority (`FWP_UINT64` explicit weights, highest to lowest):
//! 1. `0xFFFF` PERMIT: `XoHelperService` own process (`FWPM_CONDITION_ALE_APP_ID`)
//! 2. `0xFFFE` PERMIT: Loopback (`FWPM_CONDITION_FLAGS` & `FWP_CONDITION_FLAG_IS_LOOPBACK`)
//! 3. `0xFFFD` PERMIT: Wintun adapter (`FWPM_CONDITION_IP_LOCAL_INTERFACE` = `NET_LUID`)
//! 4. `0xFFFC` PERMIT: DHCP v4 (`68 -> 67`) and DHCP v6 (`546 -> 547`) — **separate filters**
//! 5. `0xFFFB` PERMIT (optional `allow_lan`): RFC1918 / link-local / ULA
//! 6. `0x0001` BLOCK: Catch-all outbound V4 + V6 (blocks direct UDP/53 and IPv6 leaks)

use xo_core::XoError;

/// Active WFP dynamic session handle (dropping closes engine & removes all filters).
#[cfg(windows)]
pub struct XoWfpKillSwitch {
    _engine: crate::win_raii::win::XoFwpmEngine,
}

// SAFETY: Win32 WFP engine handles (`HANDLE` returned by `FwpmEngineOpen0`) are
// process-wide kernel handles safe to move across threads and close via `FwpmEngineClose0`.
#[cfg(windows)]
#[allow(unsafe_code)]
unsafe impl Send for XoWfpKillSwitch {}

#[cfg(not(windows))]
pub struct XoWfpKillSwitch;

#[cfg(windows)]
#[allow(unsafe_code)]
impl XoWfpKillSwitch {
    /// Install dynamic V4 + V6 Kill Switch filters inside a single WFP transaction.
    pub fn enable(wintun_luid: u64, allow_lan: bool) -> Result<Self, XoError> {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_CONDITION_FLAG_IS_LOOPBACK,
            FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, FWP_UINT64,
            FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK, FWPM_CONDITION_ALE_APP_ID,
            FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
            FWPM_SUBLAYER0, FwpmEngineOpen0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0,
            FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        };
        use windows_sys::Win32::Networking::WinSock::IPPROTO_UDP;
        use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

        use crate::win_raii::win::{XoFwpmEngine, XoFwpmMem};

        let mut session = FWPM_SESSION0 {
            sessionKey: zero_guid(),
            displayData: empty_display(),
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 15_000,
            processId: 0,
            sid: std::ptr::null_mut(),
            username: std::ptr::null_mut(),
            kernelMode: 0,
        };
        let mut engine_raw = std::ptr::null_mut();
        // SAFETY: Opens a dynamic local BFE session; closed automatically by `XoFwpmEngine`.
        let rc = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut engine_raw,
            )
        };
        if rc != 0 || engine_raw.is_null() {
            return Err(XoError::SystemPolicy(format!("FwpmEngineOpen0 failed: {rc:#x}")));
        }
        let engine = XoFwpmEngine(engine_raw);
        let _ = &mut session;

        // SAFETY: Begin atomic transaction; any error aborts cleanly before dropping engine.
        let tx_rc = unsafe { FwpmTransactionBegin0(engine.0, 0) };
        if tx_rc != 0 {
            return Err(XoError::SystemPolicy(format!("FwpmTransactionBegin0 failed: {tx_rc:#x}")));
        }

        let res = (|| -> Result<(), XoError> {
            // Stable GUID for `XoKillSwitchSubLayer` with high u16 weight.
            let sublayer_key = windows_sys::core::GUID {
                data1: 0x786f_4b53,
                data2: 0x5749,
                data3: 0x4348,
                data4: [0x58, 0x4f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
            };
            let mut sub_name: Vec<u16> = "XoKillSwitchSubLayer".encode_utf16().chain(Some(0)).collect();
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: sublayer_key,
                displayData: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                    name: sub_name.as_mut_ptr(),
                    description: std::ptr::null_mut(),
                },
                flags: 0,
                providerKey: std::ptr::null_mut(),
                providerData: FWP_BYTE_BLOB {
                    size: 0,
                    data: std::ptr::null_mut(),
                },
                weight: u16::MAX,
            };
            // Ignore FWP_E_ALREADY_EXISTS (0x80320009).
            let sl_rc = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, std::ptr::null_mut()) };
            if sl_rc != 0 && sl_rc != 0x8032_0009 {
                return Err(XoError::SystemPolicy(format!("FwpmSubLayerAdd0 failed: {sl_rc:#x}")));
            }

            // 1) Permit XoHelperService itself (highest weight 0xFFFF).
            let exe = std::env::current_exe()
                .map_err(|e| XoError::SystemPolicy(format!("current_exe failed: {e}")))?;
            let exe_w: Vec<u16> = exe.to_string_lossy().encode_utf16().chain(Some(0)).collect();
            let mut app_id_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            let app_rc = unsafe { FwpmGetAppIdFromFileName0(exe_w.as_ptr(), &mut app_id_ptr) };
            if app_rc != 0 || app_id_ptr.is_null() {
                return Err(XoError::SystemPolicy(format!(
                    "FwpmGetAppIdFromFileName0 failed: {app_rc:#x}"
                )));
            }
            let _app_id_guard = XoFwpmMem(app_id_ptr.cast());

            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let mut cond = zero_cond();
                cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type =
                    windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB_TYPE;
                cond.conditionValue.Anonymous.byteBlob = app_id_ptr;
                add_filter(engine.0, layer, sublayer_key, "Xo-Permit-Self", 0xFFFF, FWP_ACTION_PERMIT, &[cond])?;
            }

            // 2) Permit loopback (0xFFFE) via FWPM_CONDITION_FLAGS + FWP_CONDITION_FLAG_IS_LOOPBACK.
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let mut cond = zero_cond();
                cond.fieldKey = FWPM_CONDITION_FLAGS;
                cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
                cond.conditionValue.r#type = FWP_UINT32;
                cond.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                add_filter(engine.0, layer, sublayer_key, "Xo-Permit-Loopback", 0xFFFE, FWP_ACTION_PERMIT, &[cond])?;
            }

            // 3) Permit Wintun interface outbound via FWPM_CONDITION_IP_LOCAL_INTERFACE (NET_LUID / FWP_UINT64).
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let mut luid_val = wintun_luid;
                let mut cond = zero_cond();
                cond.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_UINT64;
                cond.conditionValue.Anonymous.uint64 = &mut luid_val;
                add_filter(engine.0, layer, sublayer_key, "Xo-Permit-Wintun", 0xFFFD, FWP_ACTION_PERMIT, &[cond])?;
            }

            // 4) Permit DHCP v4 (68->67) and DHCP v6 (546->547) as SEPARATE independent filters (0xFFFC).
            if allow_lan {
                add_dhcp_rule(
                    engine.0,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    sublayer_key,
                    "Xo-Permit-DHCPv4",
                    68,
                    67,
                    IPPROTO_UDP as u8,
                    0xFFFC,
                )?;
                add_dhcp_rule(
                    engine.0,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    sublayer_key,
                    "Xo-Permit-DHCPv6",
                    546,
                    547,
                    IPPROTO_UDP as u8,
                    0xFFFC,
                )?;

                // 5) Permit RFC1918 & link-local LAN subnets (0xFFFB).
                for (name, addr, mask) in [
                    ("Xo-Permit-LAN-10", 0x0a00_0000u32, 0xff00_0000u32),
                    ("Xo-Permit-LAN-172", 0xac10_0000u32, 0xfff0_0000u32),
                    ("Xo-Permit-LAN-192", 0xc0a8_0000u32, 0xffff_0000u32),
                    ("Xo-Permit-LAN-169", 0xa9fe_0000u32, 0xffff_0000u32),
                ] {
                    let mut v4_mask = FWP_V4_ADDR_AND_MASK { addr, mask };
                    let mut cond = zero_cond();
                    cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.r#type =
                        windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_V4_ADDR_MASK;
                    cond.conditionValue.Anonymous.v4AddrMask = &mut v4_mask;
                    add_filter(
                        engine.0,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        sublayer_key,
                        name,
                        0xFFFB,
                        FWP_ACTION_PERMIT,
                        &[cond],
                    )?;
                }

                // IPv6 link-local fe80::/10 and ULA fc00::/7.
                for (name, prefix, prefix_len) in [
                    ("Xo-Permit-LAN-fe80", [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10u8),
                    ("Xo-Permit-LAN-fc00", [0xfc, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7u8),
                ] {
                    let mut v6_mask = FWP_V6_ADDR_AND_MASK {
                        addr: prefix,
                        prefixLength: prefix_len,
                    };
                    let mut cond = zero_cond();
                    cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.r#type =
                        windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_V6_ADDR_MASK;
                    cond.conditionValue.Anonymous.v6AddrMask = &mut v6_mask;
                    add_filter(
                        engine.0,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        sublayer_key,
                        name,
                        0xFFFB,
                        FWP_ACTION_PERMIT,
                        &[cond],
                    )?;
                }
            }

            // 6) Catch-all BLOCK for remaining outbound IPv4 + IPv6 (lowest weight 0x0001).
            add_filter(
                engine.0,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                sublayer_key,
                "Xo-Block-All-V4",
                0x0001,
                FWP_ACTION_BLOCK,
                &[],
            )?;
            add_filter(
                engine.0,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                sublayer_key,
                "Xo-Block-All-V6",
                0x0001,
                FWP_ACTION_BLOCK,
                &[],
            )?;

            Ok(())
        })();

        match res {
            Ok(()) => {
                let c_rc = unsafe { FwpmTransactionCommit0(engine.0) };
                if c_rc != 0 {
                    unsafe { let _ = FwpmTransactionAbort0(engine.0); }
                    return Err(XoError::SystemPolicy(format!("FwpmTransactionCommit0 failed: {c_rc:#x}")));
                }
                Ok(Self { _engine: engine })
            }
            Err(e) => {
                unsafe { let _ = FwpmTransactionAbort0(engine.0); }
                Err(e)
            }
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code, clippy::too_many_arguments)]
fn add_dhcp_rule(
    engine: windows_sys::Win32::Foundation::HANDLE,
    layer: windows_sys::core::GUID,
    sublayer: windows_sys::core::GUID,
    name: &str,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    weight: u64,
) -> Result<(), XoError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_PERMIT, FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWPM_CONDITION_IP_LOCAL_PORT,
        FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_PORT,
    };
    let mut c_proto = zero_cond();
    c_proto.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    c_proto.matchType = FWP_MATCH_EQUAL;
    c_proto.conditionValue.r#type = FWP_UINT8;
    c_proto.conditionValue.Anonymous.uint8 = proto;

    let mut c_lp = zero_cond();
    c_lp.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    c_lp.matchType = FWP_MATCH_EQUAL;
    c_lp.conditionValue.r#type = FWP_UINT16;
    c_lp.conditionValue.Anonymous.uint16 = local_port;

    let mut c_rp = zero_cond();
    c_rp.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    c_rp.matchType = FWP_MATCH_EQUAL;
    c_rp.conditionValue.r#type = FWP_UINT16;
    c_rp.conditionValue.Anonymous.uint16 = remote_port;

    add_filter(engine, layer, sublayer, name, weight, FWP_ACTION_PERMIT, &[c_proto, c_lp, c_rp])
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn add_filter(
    engine: windows_sys::Win32::Foundation::HANDLE,
    layer: windows_sys::core::GUID,
    sublayer: windows_sys::core::GUID,
    name: &str,
    weight_val: u64,
    action_type: u32,
    conds: &[windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_CONDITION0],
) -> Result<(), XoError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_UINT64, FWPM_FILTER0, FwpmFilterAdd0,
    };

    let mut w_name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // Explicit stack `u64` kept alive until `FwpmFilterAdd0` returns.
    let mut w = weight_val;
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData.name = w_name.as_mut_ptr();
    filter.layerKey = layer;
    filter.subLayerKey = sublayer;
    filter.weight.r#type = FWP_UINT64;
    filter.weight.Anonymous.uint64 = &mut w;
    filter.action.r#type = action_type;
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = if conds.is_empty() {
        std::ptr::null_mut()
    } else {
        conds.as_ptr().cast_mut()
    };

    let mut id = 0u64;
    // SAFETY: All pointers inside `filter` (`w_name`, `&mut w`, `conds`) remain valid until return.
    let rc = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut id) };
    if rc != 0 {
        return Err(XoError::SystemPolicy(format!("FwpmFilterAdd0 '{name}' failed: {rc:#x}")));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn zero_cond() -> windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_CONDITION0 {
    // SAFETY: FWPM_FILTER_CONDITION0 is a plain C struct where zero is valid baseline.
    unsafe { std::mem::zeroed() }
}

#[cfg(windows)]
fn zero_guid() -> windows_sys::core::GUID {
    windows_sys::core::GUID {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    }
}

#[cfg(windows)]
fn empty_display() -> windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
    windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
        name: std::ptr::null_mut(),
        description: std::ptr::null_mut(),
    }
}

#[cfg(not(windows))]
impl XoWfpKillSwitch {
    pub fn enable(_wintun_luid: u64, _allow_lan: bool) -> Result<Self, XoError> {
        Err(XoError::SystemPolicy("WFP Kill Switch is Windows-only".into()))
    }
}
