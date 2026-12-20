//! `Xo` IPC wire protocol version, message discriminants, and strongly typed DTOs.

use serde::{Deserialize, Serialize};
use xo_core::{XoError, XoRunMode};

use crate::frame::XoIpcRawFrame;

/// Current wire protocol version negotiated during `Hello` / `HelloAck`.
pub const XO_IPC_PROTOCOL_VERSION: u16 = 1;

/// Default Windows Named Pipe path for `XoHelperService`.
pub const XO_WINDOWS_PIPE_DEFAULT: &str = r"\\.\pipe\xo-core-ctl";

/// Default iOS App Group Unix Domain Socket filename (kept ultra-short for Darwin 104B limit).
pub const XO_IOS_UDS_FILENAME: &str = "xo.sock";

/// Client identity tag passed in `Hello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XoClientKind {
    /// Desktop/mobile Flutter host app via `xo-ctl`.
    KansoApp,
    /// Terminal CLI diagnostic tool.
    XoCli,
    /// Automated test harness.
    TestHarness,
}

/// Policy controlling in-flight connections on atomic hot-reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum XoIpcReloadClosePolicy {
    /// Keep existing connections on the superseded `Arc<XoRuntimeSnapshot>`.
    #[default]
    KeepExisting,
    /// Immediately cancel in-flight connections belonging to the superseded generation.
    CloseMatching,
}

/// Lightweight TUN launch parameters sent in `StartTunnel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoTunLaunchParams {
    /// Desired interface MTU (`576..=9216`).
    pub mtu: usize,
    /// Wintun ring buffer capacity in bytes (power of two, `128 KiB..=64 MiB`).
    pub wintun_ring_bytes: u32,
    /// Enable IPv6 tunnel routing.
    pub enable_ipv6: bool,
    /// Enable Fake-IP DNS interception.
    pub enable_fake_ip: bool,
}

impl Default for XoTunLaunchParams {
    fn default() -> Self {
        Self {
            mtu: 1_420,
            wintun_ring_bytes: 0x80_0000, // 8 MiB
            enable_ipv6: true,
            enable_fake_ip: true,
        }
    }
}

/// Snapshot of daemon health, generation, and memory watermarks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoDaemonStateSnapshot {
    /// Whether the TUN / proxy data plane is actively forwarding.
    pub running: bool,
    /// Unix epoch seconds when the current tunnel session started.
    pub connected_since_unix: Option<u64>,
    /// Active routing mode.
    pub run_mode: Option<XoRunMode>,
    /// Active `XORULE` compile generation.
    pub active_gen: u64,
    /// Active TCP proxy connection count.
    pub active_conns: u32,
    /// Active Full-Cone UDP NAT session count.
    pub udp_sessions: u32,
    /// Current daemon resident memory in bytes (0 if unavailable).
    pub mem_bytes: u64,
    /// Remaining OS/extension memory headroom in bytes, when measurable.
    pub mem_available_bytes: Option<u64>,
    /// Latest crash/pressure marker JSON text detected on startup, if any.
    pub last_crash_marker: Option<String>,
}

/// Optional filter applied to `SubscribeTimeline`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoTimelineFilter {
    /// Match substring on host/target display.
    pub host_contains: Option<String>,
    /// Filter by action label (`"PROXY"`, `"DIRECT"`, `"REJECT"`).
    pub action: Option<String>,
    /// Filter by originating desktop process name (Windows only).
    pub process_name: Option<String>,
}

/// Metadata-only timeline event pushed over IPC (never carries HTTP/TLS bodies).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoIpcTimelineEvent {
    /// Monotonic event ID assigned by the daemon.
    pub event_id: u64,
    /// Exact `compile_gen` that routed this connection (prevents stale translation).
    pub compile_gen: u64,
    /// Zero-based rule ID inside `compile_gen`.
    pub rule_id: Option<u32>,
    /// Timestamp in Unix epoch milliseconds.
    pub ts_unix_ms: u64,
    /// Inbound protocol (`"tun-tcp"`, `"tun-udp"`, `"socks5-tcp"`, `"http-connect"`).
    pub inbound_proto: String,
    /// Target host:port display string.
    pub target_display: String,
    /// Optional owning process executable name (Windows only).
    pub process_name: Option<String>,
    /// Selected outbound label.
    pub outbound_label: String,
    /// Action label (`"PROXY"`, `"DIRECT"`, `"REJECT"`).
    pub action: String,
    /// Total uploaded bytes.
    pub bytes_up: u64,
    /// Total downloaded bytes.
    pub bytes_down: u64,
    /// Closing reason label.
    pub end_reason: String,
}

/// System health diagnostic report returned by `RunSystemCheck`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoSystemCheckReport {
    /// Whether `DisableSmartNameResolution = 1` is active.
    pub smhnr_disabled: bool,
    /// Whether an administrator GPO `DnsPolicyConfig` key shadows local NRPT.
    pub nrpt_gpo_shadowing: bool,
    /// Whether `wintun.dll` exists at the protected absolute path and passes signature checks.
    pub wintun_ready: bool,
    /// Whether WFP dynamic Kill Switch filters are currently active.
    pub wfp_active: bool,
    /// Helper binary version string.
    pub helper_version: String,
    /// OS build number (e.g., `26340` on Win11).
    pub os_build: u32,
}

/// Complete typed IPC message union carried inside `XoIpcRawFrame`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum XoIpcMessage {
    // 1. Handshake
    Hello {
        proto_ver: u16,
        client_kind: XoClientKind,
        last_seen_gen: u64,
        last_event_id: u64,
    },
    HelloAck {
        proto_ver: u16,
        compatible: bool,
        boot_id: u64,
        state: XoDaemonStateSnapshot,
    },

    // 2. Control RPCs
    StartTunnel {
        mode: XoRunMode,
        manifest_path: String,
        tun_cfg: XoTunLaunchParams,
    },
    StopTunnel,
    GetState,
    StateResponse(XoDaemonStateSnapshot),
    SetRunMode {
        mode: XoRunMode,
    },
    SelectNode {
        group_key: String,
        node_key: String,
    },
    SimpleAck {
        ok: bool,
        error_code: Option<String>,
        error_msg: Option<String>,
    },
    ReloadConfig {
        target_gen: u64,
        manifest_path: String,
        close_policy: XoIpcReloadClosePolicy,
    },
    ReloadAck {
        compile_gen: u64,
        ok: bool,
        error_code: Option<String>,
        error_msg: Option<String>,
        warnings: Vec<String>,
    },
    FlushStatsNow,
    FlushStatsAck {
        written_files: Vec<String>,
    },
    SubscribeRates {
        interval_ms: u32,
    },
    UnsubscribeRates,
    SubscribeTimeline {
        filter: XoTimelineFilter,
        since_event_id: u64,
    },
    UnsubscribeTimeline,
    SetProcessBypass {
        exe_names: Vec<String>,
    },
    SetKillSwitch {
        enabled: bool,
        allow_lan: bool,
    },
    RunSystemCheck,
    SystemCheckReport(XoSystemCheckReport),

    // 3. Server-initiated push events (req_id == 0)
    StateChanged(XoDaemonStateSnapshot),
    RateTick {
        ts_unix_ms: u64,
        up_bps: u64,
        down_bps: u64,
        active_conns: u32,
        mem_bytes: u64,
        dropped_ticks: u64,
    },
    TimelineEvent {
        event: XoIpcTimelineEvent,
        dropped_events: u64,
    },
    StatsBatchReady {
        filename: String,
        batch_seq: u64,
    },
    WarningBanner {
        code: String,
        message: String,
    },
}

impl XoIpcMessage {
    /// Stable numeric wire discriminant placed in the frame's `msg_type` header field.
    #[must_use]
    pub const fn msg_type(&self) -> u16 {
        match self {
            Self::Hello { .. } => 1,
            Self::HelloAck { .. } => 2,
            Self::StartTunnel { .. } => 10,
            Self::StopTunnel => 11,
            Self::GetState => 12,
            Self::StateResponse(_) => 13,
            Self::SetRunMode { .. } => 14,
            Self::SelectNode { .. } => 15,
            Self::SimpleAck { .. } => 16,
            Self::ReloadConfig { .. } => 20,
            Self::ReloadAck { .. } => 21,
            Self::FlushStatsNow => 22,
            Self::FlushStatsAck { .. } => 23,
            Self::SubscribeRates { .. } => 30,
            Self::UnsubscribeRates => 31,
            Self::SubscribeTimeline { .. } => 32,
            Self::UnsubscribeTimeline => 33,
            Self::SetProcessBypass { .. } => 40,
            Self::SetKillSwitch { .. } => 41,
            Self::RunSystemCheck => 42,
            Self::SystemCheckReport(_) => 43,
            Self::StateChanged(_) => 100,
            Self::RateTick { .. } => 101,
            Self::TimelineEvent { .. } => 102,
            Self::StatsBatchReady { .. } => 103,
            Self::WarningBanner { .. } => 104,
        }
    }

    /// Returns `true` for droppable high-frequency real-time push frames.
    #[must_use]
    pub const fn is_droppable_realtime(&self) -> bool {
        matches!(self, Self::RateTick { .. } | Self::TimelineEvent { .. })
    }

    /// Encode this typed message into a `XoIpcRawFrame`.
    pub fn to_frame(&self, req_id: u64) -> Result<XoIpcRawFrame, XoError> {
        XoIpcRawFrame::encode_typed(self.msg_type(), req_id, self)
    }

    /// Decode a `XoIpcRawFrame` back into `XoIpcMessage`, validating discriminant match.
    pub fn from_frame(frame: &XoIpcRawFrame) -> Result<Self, XoError> {
        let msg: Self = frame.decode_typed()?;
        if msg.msg_type() != frame.msg_type {
            return Err(XoError::IpcProtocol(format!(
                "msg_type mismatch: header={}, payload={}",
                frame.msg_type,
                msg.msg_type()
            )));
        }
        Ok(msg)
    }
}
