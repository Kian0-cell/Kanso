//! Optional `flutter_rust_bridge 2.13.0` facade (`--features frb`).
//!
//! Disabled by default so CLI/daemon/iOS extension builds stay free of Dart/WASM/threadpool bloat.
//! Every function backs directly onto real `xo-ctl`, `xo-sub`, `xo-router`, and `xo-ipc` logic —
//! zero mock nodes, zero fake traffic, and explicit `XoFrbCapabilityStatus` markers for
//! deferred Phase 7/8 capabilities.

#[cfg(feature = "frb")]
use std::path::PathBuf;
#[cfg(feature = "frb")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "frb")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "frb")]
use flutter_rust_bridge::frb;
#[cfg(feature = "frb")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "frb")]
use xo_core::{
    XoError, XoOverrideOp, XoPlatform, XoProfileIR, XoRuleMatcher, XoRulePreset, XoYamlLimits,
};
#[cfg(feature = "frb")]
use xo_ipc::{XoDaemonStateSnapshot, XoIpcTimelineEvent};
#[cfg(feature = "frb")]
use xo_router::{XoOverlayRule, XoPacketContext};
#[cfg(feature = "frb")]
use xo_sub::{
    XoCompileOptions, XoMetaDb, apply_preset, compile_runtime_artifacts, diff_profiles,
    lint_profile, merge_overrides, parse_clash_yaml, parse_rule_line, parse_uri_subscription,
    write_artifacts_atomic,
};

#[cfg(feature = "frb")]
use crate::{
    XoDataPaths, XoRuleProvenance, XoStatsDb, XoStatsDimension, XoTimeWindow,
    enable_hkcu_system_proxy, enrich_timeline_event, ingest_pending_batches,
    restore_hkcu_system_proxy, simulate_with_overlay,
};

/// Structured error envelope surfaced cleanly across `flutter_rust_bridge`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbErrorDto {
    /// Stable machine-readable `XoError::code()` (e.g. `XO_SHARED_SQLITE_FORBIDDEN`).
    pub code: String,
    /// Human-readable diagnostic message (always credential-redacted).
    pub message: String,
}

#[cfg(feature = "frb")]
impl From<XoError> for XoFrbErrorDto {
    fn from(value: XoError) -> Self {
        Self {
            code: value.code().to_owned(),
            message: value.to_string(),
        }
    }
}

/// Explicit feature-availability status so UI never fabricates deferred capabilities.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbCapabilityStatus {
    pub id: String,
    pub supported: bool,
    pub phase_hint: Option<String>,
    pub detail: String,
}

/// Full capability matrix reported to Flutter `kanso_app`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbCapabilitiesDto {
    pub items: Vec<XoFrbCapabilityStatus>,
}

/// Lightweight synchronous summary DTO projected to Flutter UI.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbStatusDto {
    pub running: bool,
    pub active_gen: u64,
    pub active_conns: u32,
    pub udp_sessions: u32,
    pub mem_bytes: u64,
    pub mem_available_bytes: Option<u64>,
    pub timeline_subscribed: bool,
    pub rates_subscribed: bool,
    pub last_crash_marker: Option<String>,
}

/// Real-time upload/download rate tick DTO.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbRateTickDto {
    pub ts_unix_ms: u64,
    pub up_bps: u64,
    pub down_bps: u64,
    pub active_conns: u32,
    pub mem_bytes: u64,
    pub dropped_ticks: u64,
}

/// Single enriched connection timeline row DTO.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbTimelineEventDto {
    pub event_id: u64,
    pub compile_gen: u64,
    pub rule_id: Option<u32>,
    pub ts_unix_ms: u64,
    pub inbound_proto: String,
    pub target_display: String,
    pub process_name: Option<String>,
    pub outbound_label: String,
    pub action: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub end_reason: String,
    pub rule_raw_text: Option<String>,
    pub rule_lane: Option<String>,
    pub archived_gen: bool,
}

/// Real on-disk database byte sizes (0 when file has not been created yet).
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbStorageInfoDto {
    pub private_db_dir: String,
    pub shared_exchange_dir: String,
    pub meta_db_bytes: u64,
    pub stats_db_bytes: u64,
}

/// Latency sample point for `24h Sparkline` and `P50/P95` charts (empty when unmeasured).
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbLatencySampleDto {
    pub ts_unix: u64,
    pub rtt_ms: u32,
    pub is_error: bool,
}

/// Imported proxy node summary carrying lossless `node_json` for local editing
/// and live `XoEngine` startup (never written to logs or telemetry).
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbProxyNodeDto {
    pub endpoint_hash_hex: String,
    pub display_name: String,
    pub protocol: String,
    pub encryption: String,
    pub flow: Option<String>,
    pub sni: Option<String>,
    pub security: String,
    pub transport: String,
    pub server: String,
    pub port: u16,
    pub node_json: String,
}

/// Live embedded proxy launch result.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbProxyStartDto {
    pub http_port: u16,
    pub socks_port: u16,
    pub compile_gen: u64,
    pub rule_count: usize,
    pub node_name: String,
    pub protocol: String,
    pub encryption: String,
    pub security: String,
    pub transport: String,
    pub warnings: Vec<String>,
}

/// Zero-downtime `ArcSwap` hot-reload result.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbProxyReloadDto {
    pub compile_gen: u64,
    pub rule_count: usize,
    pub node_name: String,
    pub protocol: String,
    pub encryption: String,
    pub security: String,
    pub transport: String,
    pub warnings: Vec<String>,
}

/// Currently open live connection row with real-time byte counters.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbActiveConnDto {
    pub conn_id: u64,
    pub compile_gen: u64,
    pub rule_id: Option<u32>,
    pub inbound_proto: String,
    pub target_display: String,
    pub outbound_label: String,
    pub action: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub t_handshake_us: u64,
    pub started_unix_ms: u64,
}

/// Real DNS query record emitted by `XoEngine`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbDnsEventDto {
    pub event_id: u64,
    pub ts_unix_ms: u64,
    pub domain: String,
    pub qtype: String,
    pub cache_hit: bool,
    pub latency_us: u64,
    pub result_summary: String,
    pub failed: bool,
}

/// Aggregated hourly traffic bucket emitted by `XoStatsAggregator`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbHourlyBucketDto {
    pub hour_bucket: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub conn_count: u64,
    pub blocked_count: u64,
}

/// Single recent live connection event from `XoEngine` X-Ray ring.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbLiveEventDto {
    pub event_id: u64,
    pub compile_gen: u64,
    pub rule_id: Option<u32>,
    pub inbound_proto: String,
    pub target_display: String,
    pub outbound_label: String,
    pub action: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub t_dns_us: u64,
    pub t_route_us: u64,
    pub t_handshake_us: u64,
    pub t_ttfb_us: u64,
    pub t_end_us: u64,
    pub dns_failed: bool,
    pub end_reason: String,
}

/// Real live telemetry counters read from the running `XoEngine`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbProxyTelemetryDto {
    pub running: bool,
    pub http_port: u16,
    pub socks_port: u16,
    pub active_node_name: Option<String>,
    pub compile_gen: u64,
    pub rule_count: usize,
    pub started_unix_ms: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub total_conns: u64,
    pub active_conns: u64,
    pub dns_total_queries: u64,
    pub dns_cache_hits: u64,
    pub dropped_events: u64,
    pub worker_threads: u32,
    pub max_active_conns: u32,
    pub relay_buf_bytes: u32,
    pub dns_cache_cap: u32,
    pub xray_ring_cap: u32,
    pub active_conn_list: Vec<XoFrbActiveConnDto>,
    pub recent_events: Vec<XoFrbLiveEventDto>,
    pub recent_dns: Vec<XoFrbDnsEventDto>,
    pub hourly_buckets: Vec<XoFrbHourlyBucketDto>,
}

/// Result of a real end-to-end node latency / download speed probe.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbNodeProbeDto {
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub handshake_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub down_bps: Option<u64>,
    pub speed_bytes: u64,
    pub error: Option<String>,
    pub speed_error: Option<String>,
}

/// Imported proxy group summary.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbProxyGroupDto {
    pub name: String,
    pub kind: String,
    pub member_count: usize,
}

/// Subscription/URI import result with redacted warnings.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbImportSummaryDto {
    pub detected_format: String,
    pub nodes: Vec<XoFrbProxyNodeDto>,
    pub groups: Vec<XoFrbProxyGroupDto>,
    pub rule_count: usize,
    pub warnings: Vec<String>,
}

/// Semantic diff summary between two profile configurations (flat Dart-friendly DTO).
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbDiffSummaryDto {
    pub nodes_added: Vec<String>,
    pub nodes_removed: Vec<String>,
    pub nodes_renamed_count: usize,
    pub nodes_modified: Vec<String>,
    pub groups_added: Vec<String>,
    pub groups_removed: Vec<String>,
    pub groups_modified: Vec<String>,
    pub rules_added: usize,
    pub rules_removed: usize,
    pub rules_modified: usize,
    pub rules_unchanged: usize,
}

/// Raw timeline event input passed from Dart to `frb_enrich_timeline_event`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbTimelineEventInputDto {
    pub event_id: u64,
    pub compile_gen: u64,
    pub rule_id: Option<u32>,
    pub ts_unix_ms: u64,
    pub inbound_proto: String,
    pub target_display: String,
    pub process_name: Option<String>,
    pub outbound_label: String,
    pub action: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub end_reason: String,
}

/// Request payload for direct `xo-router::evaluate()` + What-If simulation.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbSimulateReq {
    pub runtime_bin_path: String,
    pub host: String,
    pub dst_ip: Option<String>,
    pub dst_port: u16,
    pub network: String,
    pub platform: String,
    pub process_name: Option<String>,
    pub user_agent: Option<String>,
    pub url: Option<String>,
    pub overlay_rules: Vec<String>,
}

/// Output of direct rule evaluation + optional What-If overlay comparison.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbWhatIfDto {
    pub compile_gen: u64,
    pub before_rule_id: Option<u32>,
    pub before_target: String,
    pub after_rule_id: Option<u32>,
    pub after_target: String,
    pub from_overlay: bool,
    pub changed: bool,
    pub skipped_reasons: Vec<String>,
}

/// Compile result produced by `frb_compile_profile`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbCompileResultDto {
    pub compile_gen: u64,
    pub runtime_bin_path: String,
    pub manifest_path: String,
    pub binary_bytes: usize,
    pub rule_count: usize,
    pub lint_warnings: Vec<String>,
}

/// Single row returned by traffic ranking query.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbStatsRankRowDto {
    pub key: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub conn_count: u64,
    pub blocked_count: u64,
}

/// Full traffic ranking report for `Day` / `Week` / `Month`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbStatsReportDto {
    pub window: String,
    pub dimension: String,
    pub supports_process_stats: bool,
    pub current_total_bytes: u64,
    pub previous_total_bytes: u64,
    pub entries: Vec<XoFrbStatsRankRowDto>,
}

/// Batch ingest summary DTO.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbIngestSummaryDto {
    pub ingested: usize,
    pub duplicates: usize,
    pub quarantined: usize,
}

/// Stateful handle owned inside the Flutter host process (single `xo-ctl` instance).
#[cfg(feature = "frb")]
pub struct XoFrbSessionState {
    paths: Mutex<Option<XoDataPaths>>,
    status: Mutex<XoDaemonStateSnapshot>,
    timeline_subscribed: AtomicBool,
    rates_subscribed: AtomicBool,
}

#[cfg(feature = "frb")]
impl Default for XoFrbSessionState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "frb")]
impl XoFrbSessionState {
    /// Create a fresh idle session state prior to `frb_init_paths`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            paths: Mutex::new(None),
            status: Mutex::new(XoDaemonStateSnapshot::default()),
            timeline_subscribed: AtomicBool::new(false),
            rates_subscribed: AtomicBool::new(false),
        }
    }

    /// Update cached daemon state snapshot (called by IPC bridge listener).
    #[frb(ignore)]
    pub fn update_status(&self, snap: XoDaemonStateSnapshot) {
        if let Ok(mut g) = self.status.lock() {
            *g = snap;
        }
    }

    /// Toggle timeline subscription state.
    pub fn set_timeline_subscribed(&self, enabled: bool) {
        self.timeline_subscribed.store(enabled, Ordering::Relaxed);
    }

    /// Toggle rate-tick subscription state.
    pub fn set_rates_subscribed(&self, enabled: bool) {
        self.rates_subscribed.store(enabled, Ordering::Relaxed);
    }

    /// Snapshot current DTO synchronously.
    #[must_use]
    pub fn status_dto(&self) -> XoFrbStatusDto {
        let s = self
            .status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut dto = to_frb_status(&s);
        dto.timeline_subscribed = self.timeline_subscribed.load(Ordering::Relaxed);
        dto.rates_subscribed = self.rates_subscribed.load(Ordering::Relaxed);
        dto
    }

    fn require_paths(&self) -> Result<XoDataPaths, XoFrbErrorDto> {
        self.paths
            .lock()
            .map_err(|_| XoFrbErrorDto {
                code: "XO_INTERNAL".into(),
                message: "paths lock poisoned".into(),
            })?
            .clone()
            .ok_or_else(|| XoFrbErrorDto {
                code: "XO_NOT_INITIALIZED".into(),
                message: "call frb_init_paths first".into(),
            })
    }
}

/// Convert daemon snapshot into a flat FRB-friendly DTO.
#[cfg(feature = "frb")]
#[frb(ignore)]
#[must_use]
pub fn to_frb_status(s: &XoDaemonStateSnapshot) -> XoFrbStatusDto {
    XoFrbStatusDto {
        running: s.running,
        active_gen: s.active_gen,
        active_conns: s.active_conns,
        udp_sessions: s.udp_sessions,
        mem_bytes: s.mem_bytes,
        mem_available_bytes: s.mem_available_bytes,
        timeline_subscribed: false,
        rates_subscribed: false,
        last_crash_marker: s.last_crash_marker.clone(),
    }
}

/// Create a shared FRB session state handle.
#[cfg(feature = "frb")]
#[frb(sync)]
#[must_use]
pub fn frb_create_session() -> Arc<XoFrbSessionState> {
    Arc::new(XoFrbSessionState::new())
}

/// Return the honest capability matrix (marks Phase 7/8 items as deferred).
#[cfg(feature = "frb")]
#[frb(sync)]
#[must_use]
pub fn frb_get_capabilities() -> XoFrbCapabilitiesDto {
    XoFrbCapabilitiesDto {
        items: vec![
            XoFrbCapabilityStatus {
                id: "rule_simulator".into(),
                supported: true,
                phase_hint: None,
                detail: "Direct xo-router::evaluate() + What-If overlay".into(),
            },
            XoFrbCapabilityStatus {
                id: "stats_ranking".into(),
                supported: true,
                phase_hint: None,
                detail: "Private xo-stats.db hourly/daily Top-K rollups".into(),
            },
            XoFrbCapabilityStatus {
                id: "process_stats".into(),
                supported: cfg!(windows),
                phase_hint: None,
                detail: if cfg!(windows) {
                    "GetExtendedTcpTable/UdpTable PID attribution"
                } else {
                    "Not supported on iOS Network Extension"
                }
                .into(),
            },
            XoFrbCapabilityStatus {
                id: "hkcu_sys_proxy".into(),
                supported: cfg!(windows),
                phase_hint: None,
                detail: "User-space HKCU WinINET proxy + InternetSetOptionW".into(),
            },
            XoFrbCapabilityStatus {
                id: "mitm".into(),
                supported: true,
                phase_hint: None,
                detail: "xo-module / xo-mitm / Xo Root CA / QuickJS-NG sandbox".into(),
            },
            XoFrbCapabilityStatus {
                id: "e2ee_sync".into(),
                supported: true,
                phase_hint: None,
                detail: "xo-sync Argon2id + AES-256-GCM + WebDAV/S3/R2 SigV4 HTTP transport".into(),
            },
            XoFrbCapabilityStatus {
                id: "tier2_protocols".into(),
                supported: false,
                phase_hint: Some("TUIC v5 QUIC pool & WireGuard L3 relay pending".into()),
                detail: "VMess AEAD & AnyTLS TCP framed; TUIC v5 & WireGuard L3 relay pending".into(),
            },
        ],
    }
}

/// Validate and bind strictly disjoint `private_db_dir` and `shared_exchange_dir`.
#[cfg(feature = "frb")]
#[frb(sync)]
pub fn frb_init_paths(
    session: &XoFrbSessionState,
    private_db_dir: String,
    shared_exchange_dir: String,
) -> Result<XoFrbStorageInfoDto, XoFrbErrorDto> {
    let paths = XoDataPaths::new(private_db_dir, shared_exchange_dir)?;
    std::fs::create_dir_all(paths.private_db_dir()).map_err(|e| XoFrbErrorDto {
        code: "XO_IO".into(),
        message: format!("failed to create private_db_dir: {e}"),
    })?;
    std::fs::create_dir_all(paths.shared_exchange_dir()).map_err(|e| XoFrbErrorDto {
        code: "XO_IO".into(),
        message: format!("failed to create shared_exchange_dir: {e}"),
    })?;
    let info = storage_info_of(&paths);
    if let Ok(mut g) = session.paths.lock() {
        *g = Some(paths);
    }
    Ok(info)
}

/// Read current status snapshot synchronously (`#[frb(sync)]`).
#[cfg(feature = "frb")]
#[frb(sync)]
#[must_use]
pub fn frb_get_status_sync(session: &XoFrbSessionState) -> XoFrbStatusDto {
    session.status_dto()
}

/// Toggle live timeline subscription (call only while Insights → Timeline is visible).
#[cfg(feature = "frb")]
#[frb(sync)]
pub fn frb_set_timeline_subscribed(session: &XoFrbSessionState, enabled: bool) {
    session.set_timeline_subscribed(enabled);
}

/// Toggle live rate-tick subscription.
#[cfg(feature = "frb")]
#[frb(sync)]
pub fn frb_set_rates_subscribed(session: &XoFrbSessionState, enabled: bool) {
    session.set_rates_subscribed(enabled);
}

/// Return real on-disk byte sizes of `xo-meta.db` and `xo-stats.db`.
#[cfg(feature = "frb")]
#[frb(sync)]
pub fn frb_get_storage_info(session: &XoFrbSessionState) -> Result<XoFrbStorageInfoDto, XoFrbErrorDto> {
    let paths = session.require_paths()?;
    Ok(storage_info_of(&paths))
}

/// Import YAML, URI list, or Base64 subscription text with redacted warnings.
#[cfg(feature = "frb")]
pub fn frb_import_subscription_text(raw: String) -> Result<XoFrbImportSummaryDto, XoFrbErrorDto> {
    let (profile, detected_format, warnings) = parse_profile_auto(&raw)?;
    let nodes = profile
        .proxies
        .iter()
        .map(node_ir_to_dto)
        .collect();
    let groups = profile
        .proxy_groups
        .iter()
        .map(|g| XoFrbProxyGroupDto {
            name: g.key.0.clone(),
            kind: format!("{:?}", g.kind),
            member_count: g.members.len(),
        })
        .collect();

    Ok(XoFrbImportSummaryDto {
        detected_format,
        nodes,
        groups,
        rule_count: profile.rules.len(),
        warnings,
    })
}

/// Compute semantic diff between two raw subscription texts.
#[cfg(feature = "frb")]
pub fn frb_diff_subscriptions(
    old_raw: String,
    new_raw: String,
) -> Result<XoFrbDiffSummaryDto, XoFrbErrorDto> {
    let (old_p, _, _) = parse_profile_auto(&old_raw)?;
    let (new_p, _, _) = parse_profile_auto(&new_raw)?;
    let d = diff_profiles(&old_p, &new_p);
    Ok(XoFrbDiffSummaryDto {
        nodes_added: d.nodes_added,
        nodes_removed: d.nodes_removed,
        nodes_renamed_count: d.nodes_renamed.len(),
        nodes_modified: d.nodes_modified,
        groups_added: d.groups_added,
        groups_removed: d.groups_removed,
        groups_modified: d.groups_modified,
        rules_added: d.rules.added,
        rules_removed: d.rules.removed,
        rules_modified: d.rules.modified,
        rules_unchanged: d.rules.unchanged,
    })
}

/// Query historical latency samples for a node (returns empty list until live probes record data).
#[cfg(feature = "frb")]
#[frb(sync)]
#[must_use]
pub fn frb_query_node_latency_history(_endpoint_hash_hex: String) -> Vec<XoFrbLatencySampleDto> {
    // Zero mock: returns empty slice until persistent latency probe history is collected.
    Vec::new()
}

/// Compile a raw subscription + preset + JSON override ops into atomic `XORULE` artifacts.
#[cfg(feature = "frb")]
pub fn frb_compile_profile(
    session: &XoFrbSessionState,
    raw_profile: String,
    preset: String,
    overrides_json: Option<String>,
    compile_gen: u64,
    low_mem: bool,
) -> Result<XoFrbCompileResultDto, XoFrbErrorDto> {
    let paths = session.require_paths()?;
    let (profile, _, _) = parse_profile_auto(&raw_profile)?;
    let preset_enum = parse_preset(&preset);
    let overrides: Vec<XoOverrideOp> = match overrides_json {
        Some(ref j) if !j.trim().is_empty() => serde_json::from_str(j).map_err(|e| XoFrbErrorDto {
            code: "XO_OVERRIDE_INVALID".into(),
            message: format!("invalid overrides json: {e}"),
        })?,
        _ => Vec::new(),
    };

    let prepared = apply_preset(profile, preset_enum);
    let merged = merge_overrides(&prepared, &overrides);
    let lint_issues = lint_profile(&merged)?;
    let lint_warnings: Vec<String> = lint_issues
        .iter()
        .map(|w| format!("[{:?}] {}", w.severity, w.message))
        .collect();
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen,
            low_mem,
            lint_issues: lint_issues.clone(),
        },
    )?;

    let written = write_artifacts_atomic(paths.shared_exchange_dir(), &artifacts)?;
    let mut meta = XoMetaDb::open(&paths.meta_db_path())?;
    meta.record_generation(&artifacts, &merged.tracked_ops, &lint_issues)?;

    Ok(XoFrbCompileResultDto {
        compile_gen,
        runtime_bin_path: written.runtime_path.to_string_lossy().into_owned(),
        manifest_path: written.manifest_path.to_string_lossy().into_owned(),
        binary_bytes: artifacts.runtime_bytes.len(),
        rule_count: artifacts.report.rule_count,
        lint_warnings,
    })
}

/// Execute direct `xo-router::evaluate()` + What-If draft overlay comparison.
#[cfg(feature = "frb")]
pub fn frb_simulate_rule(req: XoFrbSimulateReq) -> Result<XoFrbWhatIfDto, XoFrbErrorDto> {
    let dst_ip = match req.dst_ip {
        Some(ref s) if !s.trim().is_empty() => Some(s.parse().map_err(|_| XoFrbErrorDto {
            code: "XO_INVALID_IP".into(),
            message: format!("invalid dst_ip: {s}"),
        })?),
        _ => None,
    };
    let platform = match req.platform.to_ascii_lowercase().as_str() {
        "ios" => XoPlatform::Ios,
        "windows" => XoPlatform::Windows,
        _ => XoPlatform::Other,
    };
    let ctx = XoPacketContext {
        host: if req.host.trim().is_empty() {
            None
        } else {
            Some(req.host)
        },
        dst_ip,
        dst_port: req.dst_port,
        src_ip: None,
        src_port: None,
        network: req.network,
        protocol: None,
        platform,
        process_name: req.process_name,
        process_path: None,
        user_agent: req.user_agent,
        url: req.url,
    };

    let mut overlays = Vec::with_capacity(req.overlay_rules.len());
    for line in &req.overlay_rules {
        let parsed = parse_rule_line(line)?;
        let matcher: XoRuleMatcher = parsed.matcher;
        overlays.push(XoOverlayRule {
            matcher,
            target_label: parsed.target,
            no_resolve: parsed.modifiers.no_resolve,
        });
    }

    let res = simulate_with_overlay(&PathBuf::from(req.runtime_bin_path), &ctx, &overlays)?;
    Ok(XoFrbWhatIfDto {
        compile_gen: res.before.compile_gen,
        before_rule_id: res.before.matched_rule_id,
        before_target: format!("{:?}", res.before.target),
        after_rule_id: res.after.matched_rule_id,
        after_target: format!("{:?}", res.after.target),
        from_overlay: res.after.from_overlay,
        changed: res.changed,
        skipped_reasons: res
            .before
            .skipped_reasons
            .iter()
            .map(|r| format!("{r:?}"))
            .collect(),
    })
}

/// Enrich a timeline event strictly by `(compile_gen, rule_id)` from private `xo-meta.db`.
#[cfg(feature = "frb")]
pub fn frb_enrich_timeline_event(
    session: &XoFrbSessionState,
    input: XoFrbTimelineEventInputDto,
) -> Result<XoFrbTimelineEventDto, XoFrbErrorDto> {
    let event = XoIpcTimelineEvent {
        event_id: input.event_id,
        compile_gen: input.compile_gen,
        rule_id: input.rule_id,
        ts_unix_ms: input.ts_unix_ms,
        inbound_proto: input.inbound_proto,
        target_display: input.target_display,
        process_name: input.process_name,
        outbound_label: input.outbound_label,
        action: input.action,
        bytes_up: input.bytes_up,
        bytes_down: input.bytes_down,
        end_reason: input.end_reason,
    };
    let paths = session.require_paths()?;
    let meta = XoMetaDb::open(&paths.meta_db_path())?;
    let enriched = enrich_timeline_event(&meta, event)?;
    let (rule_raw_text, rule_lane, archived_gen) = match enriched.provenance {
        XoRuleProvenance::Resolved { raw_text, lane, .. } => (Some(raw_text), Some(lane), false),
        XoRuleProvenance::ArchivedGen { .. } => (None, None, true),
        XoRuleProvenance::NoRuleMatched => (None, None, false),
    };
    Ok(XoFrbTimelineEventDto {
        event_id: enriched.event.event_id,
        compile_gen: enriched.event.compile_gen,
        rule_id: enriched.event.rule_id,
        ts_unix_ms: enriched.event.ts_unix_ms,
        inbound_proto: enriched.event.inbound_proto,
        target_display: enriched.event.target_display,
        process_name: enriched.event.process_name,
        outbound_label: enriched.event.outbound_label,
        action: enriched.event.action,
        bytes_up: enriched.event.bytes_up,
        bytes_down: enriched.event.bytes_down,
        end_reason: enriched.event.end_reason,
        rule_raw_text,
        rule_lane,
        archived_gen,
    })
}

/// Sweep and idempotently ingest all pending `xo-stat-*.bin` delta batches into `xo-stats.db`.
#[cfg(feature = "frb")]
pub fn frb_ingest_pending_batches(
    session: &XoFrbSessionState,
) -> Result<XoFrbIngestSummaryDto, XoFrbErrorDto> {
    let paths = session.require_paths()?;
    let mut db = XoStatsDb::open(&paths.stats_db_path())?;
    let s = ingest_pending_batches(&paths, &mut db)?;
    Ok(XoFrbIngestSummaryDto {
        ingested: s.ingested,
        duplicates: s.duplicates,
        quarantined: s.quarantined,
    })
}

/// Query `Top-K + 其他` traffic ranking with period-over-period totals.
#[cfg(feature = "frb")]
pub fn frb_query_traffic_ranking(
    session: &XoFrbSessionState,
    window: String,
    dimension: String,
    top_k: u32,
    now_hour_bucket: i64,
) -> Result<XoFrbStatsReportDto, XoFrbErrorDto> {
    let paths = session.require_paths()?;
    let db = XoStatsDb::open(&paths.stats_db_path())?;
    let win = match window.to_ascii_lowercase().as_str() {
        "week" => XoTimeWindow::Week,
        "month" => XoTimeWindow::Month,
        _ => XoTimeWindow::Day,
    };
    let dim = match dimension.to_ascii_lowercase().as_str() {
        "process" => XoStatsDimension::Process,
        "node" => XoStatsDimension::Node,
        "group" => XoStatsDimension::Group,
        "action" => XoStatsDimension::Action,
        _ => XoStatsDimension::Domain,
    };
    let rep = db.query_top_k(win, dim, top_k as usize, now_hour_bucket)?;
    Ok(XoFrbStatsReportDto {
        window: format!("{:?}", rep.window),
        dimension: format!("{:?}", rep.dimension),
        supports_process_stats: rep.supports_process_stats,
        current_total_bytes: rep.current_total_bytes,
        previous_total_bytes: rep.previous_total_bytes,
        entries: rep
            .entries
            .into_iter()
            .map(|e| XoFrbStatsRankRowDto {
                key: e.key,
                bytes_up: e.bytes_up,
                bytes_down: e.bytes_down,
                conn_count: e.conn_count,
                blocked_count: e.blocked_count,
            })
            .collect(),
    })
}

/// Prune expired hourly/daily buckets inside `xo-stats.db`.
#[cfg(feature = "frb")]
pub fn frb_prune_stats(
    session: &XoFrbSessionState,
    now_hour_bucket: i64,
    retain_days_hourly: i64,
    retain_days_daily: i64,
) -> Result<(u64, u64), XoFrbErrorDto> {
    let paths = session.require_paths()?;
    let db = XoStatsDb::open(&paths.stats_db_path())?;
    let (h, d) = db.prune_old_buckets(now_hour_bucket, retain_days_hourly, retain_days_daily)?;
    Ok((h as u64, d as u64))
}

/// Structured safety audit DTO returned by `frb_audit_module_text`.
#[cfg(feature = "frb")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoFrbModuleAuditDto {
    pub module_name: String,
    pub dialect: String,
    pub affected_hostnames: Vec<String>,
    pub excluded_hostnames: Vec<String>,
    pub has_wildcard_all: bool,
    pub external_url_count: usize,
    pub host_app_only_scripts: Vec<String>,
    pub rejected_directives: Vec<String>,
    pub degraded_count: usize,
    pub permission_summary: Vec<String>,
}

/// Parse and safety-audit a Surge/Loon/QX module text before activation.
#[cfg(feature = "frb")]
pub fn frb_audit_module_text(
    raw: String,
    filename_hint: Option<String>,
) -> Result<XoFrbModuleAuditDto, XoFrbErrorDto> {
    let module = xo_module::parse_module(&raw, None, filename_hint.as_deref())?;
    let audit = xo_module::build_audit_report(&module);
    Ok(XoFrbModuleAuditDto {
        module_name: audit.module_name,
        dialect: format!("{:?}", module.dialect),
        affected_hostnames: audit.affected_hostnames,
        excluded_hostnames: audit.excluded_hostnames,
        has_wildcard_all: audit.has_wildcard_all,
        external_url_count: audit.external_urls.len(),
        host_app_only_scripts: audit.host_app_only_scripts,
        rejected_directives: audit.rejected_directives,
        degraded_count: audit.degraded_items.len(),
        permission_summary: audit.permission_summary,
    })
}

/// Toggle user-space Windows `HKCU` system proxy (saves backup inside `private_db_dir`
/// and broadcasts `InternetSetOptionW` SETTINGS_CHANGED + REFRESH).
#[cfg(feature = "frb")]
pub fn frb_set_system_proxy(
    session: &XoFrbSessionState,
    enable: bool,
    server: String,
    bypass_list: String,
) -> Result<(), XoFrbErrorDto> {
    let paths = session.require_paths()?;
    if enable {
        enable_hkcu_system_proxy(&paths, &server, &bypass_list)?;
    } else {
        restore_hkcu_system_proxy(&paths)?;
    }
    Ok(())
}

/// Apply or restore user-space Windows `HKCU` system proxy directly using a
/// caller-provided `private_backup_dir` (no opaque session required).
#[cfg(feature = "frb")]
pub fn frb_apply_system_proxy(
    private_backup_dir: String,
    enable: bool,
    server: String,
    bypass_list: String,
) -> Result<(), XoFrbErrorDto> {
    let priv_path = std::path::Path::new(&private_backup_dir);
    let shared_sibling = priv_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("shared_exchange"))
        .unwrap_or_else(|| std::env::temp_dir().join("kanso_shared_exchange"));
    let _ = std::fs::create_dir_all(priv_path);
    let _ = std::fs::create_dir_all(&shared_sibling);
    let paths = XoDataPaths::new(priv_path, &shared_sibling)?;
    if enable {
        enable_hkcu_system_proxy(&paths, &server, &bypass_list)?;
    } else {
        restore_hkcu_system_proxy(&paths)?;
    }
    Ok(())
}

/// Validate an edited `XoProxyNodeIR` JSON string via `xo_proto::outbound::build_outbound`.
#[cfg(feature = "frb")]
pub fn frb_validate_node_json(node_json: String) -> Result<XoFrbProxyNodeDto, XoFrbErrorDto> {
    let node = crate::live_proxy::validate_node_json(&node_json)?;
    Ok(node_ir_to_dto(&node))
}

/// Probe a node end-to-end (`https://www.google.com/generate_204` + optional 512 KiB download speed test)
/// without binding local ports or disturbing the currently running proxy.
#[cfg(feature = "frb")]
#[must_use]
pub fn frb_probe_node(
    node_json: String,
    measure_speed: bool,
    timeout_ms: u64,
) -> XoFrbNodeProbeDto {
    let res = crate::live_proxy::probe_node(&node_json, measure_speed, timeout_ms);
    XoFrbNodeProbeDto {
        ok: res.ok,
        rtt_ms: res.rtt_ms,
        handshake_ms: res.handshake_ms,
        http_status: res.http_status,
        down_bps: res.down_bps,
        speed_bytes: res.speed_bytes,
        error: res.error,
        speed_error: res.speed_error,
    }
}

/// Start (or restart) the real embedded `XoEngine` proxy listener using the
/// node's exact protocol, encryption, security/REALITY, and transport settings.
#[cfg(feature = "frb")]
pub fn frb_start_proxy(
    node_json: String,
    run_mode: String,
    http_port: u16,
    socks_port: u16,
    allow_lan: bool,
) -> Result<XoFrbProxyStartDto, XoFrbErrorDto> {
    frb_start_proxy_ex(
        node_json,
        run_mode,
        "bypass-cn".into(),
        Vec::new(),
        http_port,
        socks_port,
        allow_lan,
    )
}

/// Start (or restart) the embedded `XoEngine` proxy with explicit rule preset
/// and user override rules compiled into the initial `XORULE` snapshot.
#[cfg(feature = "frb")]
pub fn frb_start_proxy_ex(
    node_json: String,
    run_mode: String,
    rule_preset: String,
    override_rules: Vec<String>,
    http_port: u16,
    socks_port: u16,
    allow_lan: bool,
) -> Result<XoFrbProxyStartDto, XoFrbErrorDto> {
    let res = crate::live_proxy::start_live_proxy_ex(
        &node_json,
        &run_mode,
        &rule_preset,
        &override_rules,
        http_port,
        socks_port,
        allow_lan,
    )?;
    Ok(XoFrbProxyStartDto {
        http_port: res.http_port,
        socks_port: res.socks_port,
        compile_gen: res.compile_gen,
        rule_count: res.rule_count,
        node_name: res.node_name,
        protocol: res.protocol,
        encryption: res.encryption,
        security: res.security,
        transport: res.transport,
        warnings: res.warnings,
    })
}

/// Zero-downtime `ArcSwap` hot-reload of node, run mode, rule preset, and overrides
/// without rebinding local proxy ports or dropping unaffected connections.
#[cfg(feature = "frb")]
pub fn frb_reload_proxy(
    node_json: String,
    run_mode: String,
    rule_preset: String,
    override_rules: Vec<String>,
) -> Result<XoFrbProxyReloadDto, XoFrbErrorDto> {
    let res = crate::live_proxy::reload_live_proxy(
        &node_json,
        &run_mode,
        &rule_preset,
        &override_rules,
    )?;
    Ok(XoFrbProxyReloadDto {
        compile_gen: res.compile_gen,
        rule_count: res.rule_count,
        node_name: res.node_name,
        protocol: res.protocol,
        encryption: res.encryption,
        security: res.security,
        transport: res.transport,
        warnings: res.warnings,
    })
}

/// Stop the embedded `XoEngine` proxy listener cleanly.
#[cfg(feature = "frb")]
pub fn frb_stop_proxy() {
    crate::live_proxy::stop_live_proxy();
}

/// Query real live counters, active connections, DNS queries, hourly buckets,
/// and recent X-Ray events from `XoEngine`.
#[cfg(feature = "frb")]
#[frb(sync)]
#[must_use]
pub fn frb_get_proxy_telemetry() -> XoFrbProxyTelemetryDto {
    let t = crate::live_proxy::get_live_telemetry();
    XoFrbProxyTelemetryDto {
        running: t.running,
        http_port: t.http_port,
        socks_port: t.socks_port,
        active_node_name: t.active_node_name,
        compile_gen: t.compile_gen,
        rule_count: t.rule_count,
        started_unix_ms: t.started_unix_ms,
        bytes_up: t.bytes_up,
        bytes_down: t.bytes_down,
        total_conns: t.total_conns,
        active_conns: t.active_conns,
        dns_total_queries: t.dns_total_queries,
        dns_cache_hits: t.dns_cache_hits,
        dropped_events: t.dropped_events,
        worker_threads: t.worker_threads,
        max_active_conns: t.max_active_conns,
        relay_buf_bytes: t.relay_buf_bytes,
        dns_cache_cap: t.dns_cache_cap,
        xray_ring_cap: t.xray_ring_cap,
        active_conn_list: t
            .active_conn_list
            .into_iter()
            .map(|c| XoFrbActiveConnDto {
                conn_id: c.conn_id,
                compile_gen: c.compile_gen,
                rule_id: c.rule_id,
                inbound_proto: c.inbound_proto,
                target_display: c.target_display,
                outbound_label: c.outbound_label,
                action: c.action,
                bytes_up: c.bytes_up,
                bytes_down: c.bytes_down,
                t_handshake_us: c.t_handshake_us,
                started_unix_ms: c.started_unix_ms,
            })
            .collect(),
        recent_events: t
            .recent_events
            .into_iter()
            .map(|ev| XoFrbLiveEventDto {
                event_id: ev.event_id,
                compile_gen: ev.compile_gen,
                rule_id: ev.rule_id,
                inbound_proto: ev.inbound_proto,
                target_display: ev.target_display,
                outbound_label: ev.outbound_label,
                action: ev.action,
                bytes_up: ev.bytes_up,
                bytes_down: ev.bytes_down,
                t_dns_us: ev.t_dns_us,
                t_route_us: ev.t_route_us,
                t_handshake_us: ev.t_handshake_us,
                t_ttfb_us: ev.t_ttfb_us,
                t_end_us: ev.t_end_us,
                dns_failed: ev.dns_failed,
                end_reason: ev.end_reason,
            })
            .collect(),
        recent_dns: t
            .recent_dns
            .into_iter()
            .map(|d| XoFrbDnsEventDto {
                event_id: d.event_id,
                ts_unix_ms: d.ts_unix_ms,
                domain: d.domain,
                qtype: d.qtype,
                cache_hit: d.cache_hit,
                latency_us: d.latency_us,
                result_summary: d.result_summary,
                failed: d.failed,
            })
            .collect(),
        hourly_buckets: t
            .hourly_buckets
            .into_iter()
            .map(|h| XoFrbHourlyBucketDto {
                hour_bucket: h.hour_bucket,
                bytes_up: h.bytes_up,
                bytes_down: h.bytes_down,
                conn_count: h.conn_count,
                blocked_count: h.blocked_count,
            })
            .collect(),
    }
}

#[cfg(feature = "frb")]
fn node_ir_to_dto(n: &xo_core::XoProxyNodeIR) -> XoFrbProxyNodeDto {
    use xo_core::{XoProtocolSpec, XoSecuritySpec};
    let encryption = crate::live_proxy::summarize_node_encryption(n);
    let flow = match &n.spec.protocol {
        XoProtocolSpec::Vless { flow, .. } => flow.clone(),
        _ => None,
    };
    let sni = match &n.spec.security {
        XoSecuritySpec::Tls { sni, .. } => sni.clone(),
        XoSecuritySpec::Reality { sni, .. } => Some(sni.clone()),
        _ => None,
    };
    let node_json = serde_json::to_string(n).unwrap_or_default();
    XoFrbProxyNodeDto {
        endpoint_hash_hex: n.key.endpoint_hash_hex(),
        display_name: n.name.clone(),
        protocol: n.spec.protocol.tag().to_owned(),
        encryption,
        flow,
        sni,
        security: n.spec.security.tag().to_owned(),
        transport: n.spec.transport.tag().to_owned(),
        server: n.server.clone(),
        port: n.port,
        node_json,
    }
}

#[cfg(feature = "frb")]
fn storage_info_of(paths: &XoDataPaths) -> XoFrbStorageInfoDto {
    let meta_db_bytes = std::fs::metadata(paths.meta_db_path())
        .map(|m| m.len())
        .unwrap_or(0);
    let stats_db_bytes = std::fs::metadata(paths.stats_db_path())
        .map(|m| m.len())
        .unwrap_or(0);
    XoFrbStorageInfoDto {
        private_db_dir: paths.private_db_dir().to_string_lossy().into_owned(),
        shared_exchange_dir: paths.shared_exchange_dir().to_string_lossy().into_owned(),
        meta_db_bytes,
        stats_db_bytes,
    }
}

#[cfg(feature = "frb")]
fn parse_profile_auto(raw: &str) -> Result<(XoProfileIR, String, Vec<String>), XoFrbErrorDto> {
    let trimmed = raw.trim();
    let looks_yaml = trimmed.contains("proxies:")
        || trimmed.contains("proxy-groups:")
        || trimmed.contains("rules:")
        || trimmed.contains("sub-rules:");
    if looks_yaml {
        let parsed = parse_clash_yaml(raw, &XoYamlLimits::default())?;
        let warns = parsed.warnings.into_iter().map(|w| w.message).collect();
        return Ok((parsed.profile, "yaml".into(), warns));
    }
    let uri_res = parse_uri_subscription(raw);
    if !uri_res.nodes.is_empty() || !uri_res.warnings.is_empty() {
        let warns = uri_res
            .warnings
            .into_iter()
            .map(|w| format!("line {}: {}", w.line, w.message))
            .collect();
        let profile = XoProfileIR {
            proxies: uri_res.nodes,
            ..XoProfileIR::default()
        };
        return Ok((profile, "uri".into(), warns));
    }
    let parsed = parse_clash_yaml(raw, &XoYamlLimits::default())?;
    let warns = parsed.warnings.into_iter().map(|w| w.message).collect();
    Ok((parsed.profile, "yaml".into(), warns))
}

/// Protect local `kanso_state.json` contents at rest using Windows DPAPI (`XODPAPI1:` envelope).
/// Returns the input unchanged on non-Windows targets.
#[cfg(feature = "frb")]
#[frb(sync)]
pub fn frb_protect_local_json(plaintext: String) -> Result<String, XoFrbErrorDto> {
    crate::local_dpapi::protect_local_json(&plaintext).map_err(Into::into)
}

/// Unprotect local `kanso_state.json` DPAPI envelope back to UTF-8 JSON.
/// Legacy plaintext JSON without `XODPAPI1:` passes through transparently.
#[cfg(feature = "frb")]
#[frb(sync)]
pub fn frb_unprotect_local_json(stored: String) -> Result<String, XoFrbErrorDto> {
    crate::local_dpapi::unprotect_local_json(&stored).map_err(Into::into)
}

#[cfg(feature = "frb")]
fn parse_preset(raw: &str) -> XoRulePreset {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allowlist" | "allow-list" => XoRulePreset::Allowlist,
        "upstream" => XoRulePreset::Upstream,
        "purify-only" | "purify" => XoRulePreset::PurifyOnly,
        _ => XoRulePreset::BypassCn,
    }
}
