//! All `#[unsafe(no_mangle)] pub extern "C" fn xo_ffi_*` entry points.
//!
//! Every function checks for null pointers, validates slice bounds/UTF-8, and
//! executes inside `ffi_guard` (`catch_unwind`) so panics never cross the C ABI.

use std::path::PathBuf;

use xo_core::XoRunMode;
use xo_tun::XoPacketBuf;

use crate::abi::{
    XO_FFI_ABI_VERSION, XoFfiCallbacks, XoFfiOwnedBytes, XoFfiPacketView, XoFfiPressureLevel,
    XoFfiRuntimeStats, XoFfiStartConfig, XoFfiStatus,
};
use crate::mem_watchdog::XoMemThresholds;
use crate::runtime::{XoFfiRuntime, XoValidatedStartConfig};
use crate::safety::{ffi_guard, raw_slice, slice_to_str};

/// Opaque C handle type (`XoFfiHandle*`).
pub struct XoFfiHandle(XoFfiRuntime);

/// Return compiled C ABI version (`XO_FFI_ABI_VERSION`).
// SAFETY: Symbol name is uniquely prefixed `xo_ffi_` and has no side effects.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn xo_ffi_abi_version() -> u32 {
    XO_FFI_ABI_VERSION
}

/// Allocate a new stopped `XoFfiHandle`.
///
/// # Safety
/// `cbs` and `out_handle` must be valid, properly aligned, non-null pointers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_create(
    cbs: *const XoFfiCallbacks,
    out_handle: *mut *mut XoFfiHandle,
) -> XoFfiStatus {
    ffi_guard(|| {
        if cbs.is_null() || out_handle.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        // SAFETY: Checked non-null; caller guarantees `cbs` points to initialized `XoFfiCallbacks`.
        let cb_val = unsafe { *cbs };
        let boxed = Box::new(XoFfiHandle(XoFfiRuntime::new(cb_val)));
        // SAFETY: Checked non-null; transfers ownership to caller (freed in `xo_ffi_destroy`).
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        XoFfiStatus::Ok
    })
}

/// Start the embedded `Xo` tunnel runtime (`ios-low-mem` defaults).
///
/// # Safety
/// `handle` and `cfg` must be valid non-null pointers; slice pointers inside `cfg`
/// must remain readable for the duration of this call.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_start(
    handle: *mut XoFfiHandle,
    cfg: *const XoFfiStartConfig,
) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() || cfg.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        // SAFETY: Non-null checks passed; `cfg` borrowed only inside this call.
        let rt = unsafe { &(*handle).0 };
        let c = unsafe { &*cfg };

        let shared_dir = match unsafe { slice_to_str(c.shared_dir_ptr, c.shared_dir_len) } {
            Ok(s) if !s.is_empty() => PathBuf::from(s),
            Ok(_) => return XoFfiStatus::ErrInvalidArg,
            Err(e) => return e,
        };
        let socket_name = match unsafe { slice_to_str(c.socket_name_ptr, c.socket_name_len) } {
            Ok(s) if !s.is_empty() => s.to_owned(),
            Ok(_) => xo_ipc::XO_IOS_UDS_FILENAME.to_owned(),
            Err(e) => return e,
        };
        let manifest_path = match unsafe { slice_to_str(c.manifest_path_ptr, c.manifest_path_len) } {
            Ok(s) if !s.is_empty() => PathBuf::from(s),
            Ok(_) => shared_dir.join("xo-runtime-1.bin"),
            Err(e) => return e,
        };
        let run_mode = match c.run_mode {
            0 => XoRunMode::Rule,
            1 => XoRunMode::Global,
            2 => XoRunMode::Direct,
            _ => return XoFfiStatus::ErrInvalidArg,
        };
        let defaults = XoMemThresholds::default();
        let validated = XoValidatedStartConfig {
            shared_dir,
            socket_name,
            manifest_path,
            run_mode,
            mtu: c.mtu as usize,
            enable_ipv6: c.enable_ipv6,
            tokio_workers: usize::from(c.tokio_workers.clamp(1, 2)),
            thresholds: XoMemThresholds {
                warn_mem_bytes: if c.warn_mem_bytes == 0 {
                    defaults.warn_mem_bytes
                } else {
                    c.warn_mem_bytes
                },
                critical_mem_bytes: if c.critical_mem_bytes == 0 {
                    defaults.critical_mem_bytes
                } else {
                    c.critical_mem_bytes
                },
                min_reload_headroom_bytes: if c.min_reload_headroom_bytes == 0 {
                    defaults.min_reload_headroom_bytes
                } else {
                    c.min_reload_headroom_bytes
                },
            },
        };

        match rt.start(validated) {
            Ok(()) => XoFfiStatus::Ok,
            Err(status) => status,
        }
    })
}

/// Push a batch of raw IPv4/IPv6 packets from Swift `readPackets` without blocking.
///
/// # Safety
/// `handle` and `out_accepted` must be valid non-null pointers; `pkts` (when `count > 0`)
/// must point to `count` initialized `XoFfiPacketView` elements.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_push_packets(
    handle: *mut XoFfiHandle,
    pkts: *const XoFfiPacketView,
    count: usize,
    out_accepted: *mut usize,
) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() || out_accepted.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        if count == 0 {
            // SAFETY: Checked non-null above.
            unsafe { *out_accepted = 0 };
            return XoFfiStatus::Ok;
        }
        if pkts.is_null() || count > isize::MAX as usize {
            return XoFfiStatus::ErrNullPtr;
        }
        // SAFETY: Non-null checks passed; copies bytes synchronously before returning.
        let rt = unsafe { &(*handle).0 };
        let views = unsafe { std::slice::from_raw_parts(pkts, count) };
        let mut owned = Vec::with_capacity(views.len());
        for v in views {
            let Ok(bytes) = (unsafe { raw_slice(v.data, v.len) }) else {
                return XoFfiStatus::ErrNullPtr;
            };
            if !bytes.is_empty() {
                owned.push(XoPacketBuf::from_vec(bytes.to_vec()));
            }
        }
        match rt.push_packets(owned) {
            Ok(accepted) => {
                unsafe { *out_accepted = accepted };
                XoFfiStatus::Ok
            }
            Err(s) => s,
        }
    })
}

/// Forward memory pressure reading or OS warning into the Watchdog state machine.
///
/// # Safety
/// `handle` must be a valid non-null pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_on_memory_pressure(
    handle: *mut XoFfiHandle,
    level: u32,
    phys_footprint: u64,
    available_bytes: u64,
) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        let exp = match level {
            0 => Some(XoFfiPressureLevel::Normal),
            1 => Some(XoFfiPressureLevel::Warn),
            2 => Some(XoFfiPressureLevel::Critical),
            _ => return XoFfiStatus::ErrInvalidArg,
        };
        // SAFETY: Checked non-null.
        let rt = unsafe { &(*handle).0 };
        match rt.on_memory_pressure(exp, phys_footprint, available_bytes) {
            Ok(()) => XoFfiStatus::Ok,
            Err(s) => s,
        }
    })
}

/// Notify the runtime of a Wi-Fi/cellular/offline interface transition.
///
/// # Safety
/// `handle` must be a valid non-null pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_on_network_change(
    handle: *mut XoFfiHandle,
    net_kind: u8,
    has_ipv4: bool,
    has_ipv6: bool,
) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        let rt = unsafe { &(*handle).0 };
        match rt.on_network_change(net_kind, has_ipv4, has_ipv6) {
            Ok(()) => XoFfiStatus::Ok,
            Err(s) => s,
        }
    })
}

/// Handle a lightweight `postcard` command arriving via `handleAppMessage`.
///
/// # Safety
/// `handle` and `out_resp` must be non-null; caller must release `out_resp` via `xo_ffi_free_bytes`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_handle_app_message(
    handle: *mut XoFfiHandle,
    req: *const u8,
    req_len: usize,
    out_resp: *mut XoFfiOwnedBytes,
) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() || out_resp.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        let req_bytes = match unsafe { raw_slice(req, req_len) } {
            Ok(b) => b,
            Err(s) => return s,
        };
        let rt = unsafe { &(*handle).0 };
        match rt.handle_app_message(req_bytes) {
            Ok(resp_vec) => {
                unsafe { *out_resp = XoFfiOwnedBytes::from_vec(resp_vec) };
                XoFfiStatus::Ok
            }
            Err(s) => {
                unsafe { *out_resp = XoFfiOwnedBytes::empty() };
                s
            }
        }
    })
}

/// Flush pending traffic delta counters atomically to `shared_dir/xo-stat-*.bin`.
///
/// # Safety
/// `handle` must be a valid non-null pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_flush_stats(handle: *mut XoFfiHandle) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        let rt = unsafe { &(*handle).0 };
        match rt.flush_stats() {
            Ok(()) => XoFfiStatus::Ok,
            Err(s) => s,
        }
    })
}

/// Read runtime counters and memory pressure state.
///
/// # Safety
/// `handle` and `out_stats` must be valid non-null pointers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_get_mem_stats(
    handle: *mut XoFfiHandle,
    out_stats: *mut XoFfiRuntimeStats,
) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() || out_stats.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        let rt = unsafe { &(*handle).0 };
        match rt.get_stats() {
            Ok(s) => {
                unsafe { *out_stats = s };
                XoFfiStatus::Ok
            }
            Err(st) => st,
        }
    })
}

/// Idempotently stop the runtime with a bounded shutdown timeout.
///
/// # Safety
/// `handle` must be a valid non-null pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_stop(
    handle: *mut XoFfiHandle,
    reason_code: u32,
    timeout_ms: u32,
) -> XoFfiStatus {
    ffi_guard(|| {
        if handle.is_null() {
            return XoFfiStatus::ErrNullPtr;
        }
        let rt = unsafe { &(*handle).0 };
        rt.stop(reason_code, timeout_ms)
    })
}

/// Release a buffer previously returned by `xo_ffi_handle_app_message`.
///
/// # Safety
/// `buf` must have come from `XoFfiOwnedBytes::from_vec` and be freed at most once.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_free_bytes(buf: XoFfiOwnedBytes) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        // SAFETY: Matches `ManuallyDrop<Vec<u8>>` allocation created inside `xo-ffi`.
        unsafe {
            let _ = Vec::from_raw_parts(buf.ptr, buf.len, buf.cap);
        }
    }
}

/// Stop (if still running) and destroy an `XoFfiHandle`.
///
/// # Safety
/// `handle` must have been returned by `xo_ffi_create` and must not be used after return.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xo_ffi_destroy(handle: *mut XoFfiHandle) {
    if !handle.is_null() {
        // SAFETY: Unique ownership returned from `Box::into_raw` in `xo_ffi_create`.
        let boxed = unsafe { Box::from_raw(handle) };
        let _ = boxed.0.stop(0, 1_500);
    }
}
