//! C ABI version constant, `#[repr(C)]` structs, enums, and callback signatures.
//!
//! Strictly kept in sync with `crates/xo-ffi/include/xo_ffi.h`.

use std::ffi::c_void;

/// Current C ABI version checked by Swift immediately before `xo_ffi_create`.
pub const XO_FFI_ABI_VERSION: u32 = 1;

/// Status code returned across every `xo_ffi_*` entry point.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XoFfiStatus {
    Ok = 0,
    ErrNullPtr = 1,
    ErrInvalidUtf8 = 2,
    ErrInvalidArg = 3,
    ErrInvalidState = 4,
    ErrAlreadyRunning = 5,
    ErrNotRunning = 6,
    ErrSocketPathTooLong = 7,
    ErrMemBudgetLow = 8,
    ErrRuntimeCorrupt = 9,
    ErrIo = 10,
    ErrInternal = 11,
    ErrPanic = 12,
}

/// Memory pressure level exchanged with `MemoryWatchdog.swift`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XoFfiPressureLevel {
    Normal = 0,
    Warn = 1,
    Critical = 2,
}

/// Payload-free Darwin notification kinds forwarded to `CFNotificationCenterGetDarwinNotifyCenter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XoFfiNotifyKind {
    StateChanged = 1,
    StatsReady = 2,
    ReloadDone = 3,
    Warning = 4,
}

/// Borrowed byte view valid **only** until the invoking C callback returns.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XoFfiBytes {
    pub ptr: *const u8,
    pub len: usize,
}

/// Owned byte buffer allocated by Rust and **must** be released via `xo_ffi_free_bytes`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XoFfiOwnedBytes {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl XoFfiOwnedBytes {
    /// Empty sentinel owned buffer.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    /// Move a `Vec<u8>` into an owned C buffer (`ManuallyDrop` released in `xo_ffi_free_bytes`).
    #[must_use]
    pub fn from_vec(v: Vec<u8>) -> Self {
        let mut md = std::mem::ManuallyDrop::new(v);
        Self {
            ptr: md.as_mut_ptr(),
            len: md.len(),
            cap: md.capacity(),
        }
    }
}

/// Single L3 IP packet view crossing the FFI boundary.
///
/// `proto_family` uses abstract values `4` (IPv4) or `6` (IPv6) so Darwin's
/// `AF_INET6 == 30` vs Linux `10` mismatch can never leak across the ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XoFfiPacketView {
    pub proto_family: u8,
    pub data: *const u8,
    pub len: usize,
}

/// Memory telemetry snapshot reported by Swift (`os_proc_available_memory` + `phys_footprint`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XoFfiMemInfo {
    pub phys_footprint_bytes: u64,
    pub available_bytes: u64,
}

/// Runtime counters returned by `xo_ffi_get_mem_stats`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XoFfiRuntimeStats {
    pub active_gen: u64,
    pub active_conns: u32,
    pub udp_sessions: u32,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped_backpressure: u64,
    pub tx_dropped_enobufs: u64,
    pub pressure_level: u32,
}

/// Launch configuration passed into `xo_ffi_start`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XoFfiStartConfig {
    pub shared_dir_ptr: *const u8,
    pub shared_dir_len: usize,
    pub socket_name_ptr: *const u8,
    pub socket_name_len: usize,
    pub manifest_path_ptr: *const u8,
    pub manifest_path_len: usize,
    pub run_mode: u8,
    pub mtu: u32,
    pub enable_ipv6: bool,
    pub tokio_workers: u8,
    pub warn_mem_bytes: u64,
    pub critical_mem_bytes: u64,
    pub min_reload_headroom_bytes: u64,
}

/// Host callback table supplied by Swift `XoCoreClient`.
///
/// Caller guarantees `user_ctx` remains alive until `xo_ffi_destroy` returns and
/// every callback is thread-safe and non-blocking.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct XoFfiCallbacks {
    pub user_ctx: *mut c_void,
    pub write_packets:
        Option<extern "C" fn(ctx: *mut c_void, packets: *const XoFfiPacketView, count: usize) -> usize>,
    pub query_memory: Option<extern "C" fn(ctx: *mut c_void, out: *mut XoFfiMemInfo) -> bool>,
    pub post_notify: Option<extern "C" fn(ctx: *mut c_void, event_kind: u32)>,
    pub on_fatal_error:
        Option<extern "C" fn(ctx: *mut c_void, status: i32, msg: XoFfiBytes)>,
    pub on_log:
        Option<extern "C" fn(ctx: *mut c_void, level: u8, target: XoFfiBytes, msg: XoFfiBytes)>,
}

// SAFETY: Host callback contract explicitly requires `user_ctx` and all function
// pointers to be thread-safe and remain valid until `xo_ffi_destroy` completes.
#[allow(unsafe_code)]
unsafe impl Send for XoFfiCallbacks {}
#[allow(unsafe_code)]
unsafe impl Sync for XoFfiCallbacks {}
