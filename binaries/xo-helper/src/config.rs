//! Configuration for `XoHelperService` (`xo-helper.exe`).

use std::path::PathBuf;

use xo_ipc::XO_WINDOWS_PIPE_DEFAULT;

/// Windows SCM service identifier.
pub const XO_SERVICE_NAME: &str = "XoHelperService";
/// Human-readable service display name.
pub const XO_SERVICE_DISPLAY_NAME: &str = "Kanso Xo Helper Service";

/// Runtime configuration shared across `--service` and `--console` modes.
#[derive(Debug, Clone)]
pub struct XoHelperConfig {
    /// Named pipe endpoint (`\\.\pipe\xo-core-ctl` by default).
    pub pipe_name: String,
    /// Shared exchange directory (artifacts, `xo-stat-*.bin`, `xo-active-gen.ptr`).
    pub shared_dir: PathBuf,
    /// Helper private directory (SYSTEM/Admins only; stores `xo-recovery-journal.json`).
    pub helper_data_dir: PathBuf,
    /// Protected absolute path to signed `wintun.dll`.
    pub wintun_dll_path: Option<PathBuf>,
    /// Wintun ring buffer capacity in bytes (power of two, `128 KiB..=64 MiB`).
    pub wintun_ring_bytes: u32,
    /// Initial Kill Switch state.
    pub kill_switch: bool,
    /// Allow RFC1918/LAN/DHCP traffic when Kill Switch is active.
    pub allow_lan: bool,
    /// Process executable names bypassed from tunneling (e.g. anti-cheat games).
    pub process_bypass: Vec<String>,
    /// Whether running in console debug mode (uses current process SID for pipe DACL).
    pub console_mode: bool,
    /// Immediately start the Wintun L3 data plane on daemon boot (used when
    /// Kanso launches elevated `xo-helper.exe` for one-click TUN mode).
    pub tun_autostart: bool,
    /// Initial routing mode when `tun_autostart` is enabled (`Rule` / `Global` / `Direct`).
    pub initial_mode: xo_core::XoRunMode,
}

/// Resolve the default protected path to `wintun.dll` co-located beside `xo-helper.exe`.
#[must_use]
pub fn default_wintun_dll_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("wintun.dll")))
}

impl Default for XoHelperConfig {
    fn default() -> Self {
        Self {
            pipe_name: XO_WINDOWS_PIPE_DEFAULT.to_owned(),
            shared_dir: PathBuf::from(r"C:\ProgramData\Kanso\exchange"),
            helper_data_dir: PathBuf::from(r"C:\ProgramData\Kanso\helper"),
            wintun_dll_path: default_wintun_dll_path(),
            wintun_ring_bytes: 0x80_0000, // 8 MiB
            kill_switch: false,
            allow_lan: true,
            process_bypass: Vec::new(),
            console_mode: false,
            tun_autostart: false,
            initial_mode: xo_core::XoRunMode::Global,
        }
    }
}
