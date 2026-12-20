//! `xo-ffi` exposes the lean `ios-low-mem` C ABI static library (`XoCore.xcframework`)
//! embedding the pure-Rust **Xo** proxy kernel inside iOS `NEPacketTunnelProvider`.

pub mod abi;
pub mod c_api;
pub mod log_bridge;
pub mod mem_watchdog;
pub mod packet_device;
pub mod runtime;
pub mod safety;

pub use abi::{
    XO_FFI_ABI_VERSION, XoFfiBytes, XoFfiCallbacks, XoFfiMemInfo, XoFfiNotifyKind,
    XoFfiOwnedBytes, XoFfiPacketView, XoFfiPressureLevel, XoFfiRuntimeStats, XoFfiStartConfig,
    XoFfiStatus,
};
pub use c_api::{
    XoFfiHandle, xo_ffi_abi_version, xo_ffi_create, xo_ffi_destroy, xo_ffi_flush_stats,
    xo_ffi_free_bytes, xo_ffi_get_mem_stats, xo_ffi_handle_app_message,
    xo_ffi_on_memory_pressure, xo_ffi_on_network_change, xo_ffi_push_packets, xo_ffi_start,
    xo_ffi_stop,
};
