//! Live embedded `XoEngine` host managed by `xo-ctl` for desktop clients.
//!
//! Launches a real pure-Rust HTTP (`7890`) + SOCKS5 (`7891`) proxy backed by
//! `xo_proto::outbound::build_outbound` using the node's exact `XoProxyNodeIR`
//! (preserving real encryption, cipher, flow, TLS/REALITY, and transport).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};

use xo_core::{
    XoBuiltinAction, XoError, XoPlatform, XoProfileIR, XoProxyNodeIR, XoRunMode,
};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::{XoEngine, XoEngineConfig, XoRuntimeSnapshot};
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound, build_outbound};
use xo_router::XoCompiledRules;
use xo_sub::{XoCompileOptions, compile_runtime_artifacts, merge_overrides, parse_rule_line};

/// Snapshot of real runtime counters and recent X-Ray events.
#[derive(Debug, Clone, Default)]
pub struct XoLiveTelemetry {
    pub running: bool,
    pub http_port: u16,
    pub socks_port: u16,
    pub active_node_name: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub total_conns: u64,
    pub active_conns: u64,
    pub recent_events: Vec<XoLiveEvent>,
}

/// Compact live connection event mapped from `XoXRayEvent`.
#[derive(Debug, Clone)]
pub struct XoLiveEvent {
    pub event_id: u64,
    pub inbound_proto: String,
    pub target_display: String,
    pub outbound_label: String,
    pub action: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub t_handshake_us: u64,
    pub end_reason: String,
}

/// Result returned when starting the live embedded proxy.
#[derive(Debug, Clone)]
pub struct XoLiveStartResult {
    pub http_port: u16,
    pub socks_port: u16,
    pub node_name: String,
    pub protocol: String,
    pub encryption: String,
    pub security: String,
    pub transport: String,
}

struct RunningInstance {
    engine: Arc<XoEngine>,
    http_port: u16,
    socks_port: u16,
    node_name: String,
    runtime: tokio::runtime::Runtime,
}

static LIVE_HOST: OnceLock<Mutex<Option<RunningInstance>>> = OnceLock::new();

fn host_lock() -> &'static Mutex<Option<RunningInstance>> {
    LIVE_HOST.get_or_init(|| Mutex::new(None))
}

fn parse_run_mode(raw: &str) -> XoRunMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "global" => XoRunMode::Global,
        "direct" => XoRunMode::Direct,
        _ => XoRunMode::Rule,
    }
}

fn build_default_rules(mode: XoRunMode) -> Result<Arc<XoCompiledRules>, XoError> {
    let mut profile = XoProfileIR::default();
    let rule_lines: &[&str] = match mode {
        XoRunMode::Direct => &["FINAL,DIRECT"],
        XoRunMode::Global | XoRunMode::Rule => &[
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "FINAL,PROXY",
        ],
    };
    for line in rule_lines {
        if let Ok(rule) = parse_rule_line(line) {
            profile.rules.push(rule);
        }
    }
    let merged = merge_overrides(&profile, &[]);
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen: 1,
            low_mem: cfg!(feature = "ios-low-mem"),
            lint_issues: Vec::new(),
        },
    )?;
    Ok(Arc::new(XoCompiledRules::from_bytes_owned(
        artifacts.runtime_bytes,
    )?))
}

/// Extract human-readable encryption / cipher summary directly from `XoProxyNodeIR`.
#[must_use]
pub fn summarize_node_encryption(node: &XoProxyNodeIR) -> String {
    use xo_core::{XoProtocolSpec, XoSecuritySpec};
    match &node.spec.protocol {
        XoProtocolSpec::Vless { encryption, flow, .. } => {
            let enc = xo_proto::outbound::vless::encryption::redact_encryption_spec(encryption);
            match flow {
                Some(f) if !f.is_empty() => format!("{enc} · {f}"),
                _ => enc,
            }
        }
        XoProtocolSpec::Shadowsocks { cipher, .. } => cipher.clone(),
        XoProtocolSpec::Vmess { security_cipher, .. } => security_cipher.clone(),
        XoProtocolSpec::Trojan { .. } => match &node.spec.security {
            XoSecuritySpec::Reality { .. } => "reality".into(),
            XoSecuritySpec::Tls { .. } => "tls".into(),
            _ => "none".into(),
        },
        XoProtocolSpec::Hysteria2 { .. } => "quic/tls1.3".into(),
        XoProtocolSpec::Tuic { .. } => "quic/tls1.3".into(),
        XoProtocolSpec::AnyTls { .. } => "anytls/tls".into(),
        XoProtocolSpec::WireGuard { .. } => "noise_ikpsk2".into(),
        XoProtocolSpec::Socks5 { .. } => "socks5".into(),
        XoProtocolSpec::Http { .. } => match &node.spec.security {
            XoSecuritySpec::Tls { .. } => "https".into(),
            _ => "http".into(),
        },
        XoProtocolSpec::Direct => "direct".into(),
        XoProtocolSpec::Reject { .. } => "reject".into(),
    }
}

/// Validate a lossless `XoProxyNodeIR` JSON payload by building its real `XoOutbound`.
pub fn validate_node_json(node_json: &str) -> Result<XoProxyNodeIR, XoError> {
    let node: XoProxyNodeIR = serde_json::from_str(node_json)
        .map_err(|e| XoError::InvalidConfig(format!("节点 JSON 解析失败: {e}")))?;
    if node.server.trim().is_empty() || node.port == 0 {
        return Err(XoError::InvalidConfig(
            "节点服务器地址不能为空且端口必须在 1–65535 之间".into(),
        ));
    }
    let _outbound = build_outbound(&node)?;
    Ok(node)
}

/// Start (or restart) the live embedded `XoEngine` proxy listener.
pub fn start_live_proxy(
    node_json: &str,
    run_mode: &str,
    http_port: u16,
    socks_port: u16,
    allow_lan: bool,
) -> Result<XoLiveStartResult, XoError> {
    // Stop any previous instance cleanly first so ports are released immediately.
    stop_live_proxy();

    let node = validate_node_json(node_json)?;
    let mode = parse_run_mode(run_mode);
    let proxy_outbound = build_outbound(&node)?;
    let rules = build_default_rules(mode)?;
    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default())?);
    let direct: Arc<dyn xo_proto::XoOutbound> = Arc::new(XoDirectOutbound::new("DIRECT"));
    let reject: Arc<dyn xo_proto::XoOutbound> =
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject));

    let snap = Arc::new(XoRuntimeSnapshot::new(
        1,
        mode,
        rules,
        dns,
        direct,
        proxy_outbound,
        reject,
    ));

    let bind_ip = if allow_lan {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let http_addr = SocketAddr::new(bind_ip, http_port);
    let socks_addr = (socks_port != 0 && socks_port != http_port)
        .then(|| SocketAddr::new(bind_ip, socks_port));

    let engine = Arc::new(XoEngine::new(
        XoEngineConfig {
            socks_listen: socks_addr,
            http_listen: Some(http_addr),
            platform: if cfg!(windows) {
                XoPlatform::Windows
            } else if cfg!(target_os = "ios") {
                XoPlatform::Ios
            } else {
                XoPlatform::Other
            },
            global_bypass_private: true,
            ..XoEngineConfig::default()
        },
        snap,
    ));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| XoError::Io(e.to_string()))?;

    let (bound_socks, bound_http) = runtime.block_on(engine.start_listeners())?;
    let actual_http = bound_http.map(|a| a.port()).unwrap_or(http_port);
    let actual_socks = bound_socks.map(|a| a.port()).unwrap_or(0);

    let res = XoLiveStartResult {
        http_port: actual_http,
        socks_port: actual_socks,
        node_name: node.name.clone(),
        protocol: node.spec.protocol.tag().to_owned(),
        encryption: summarize_node_encryption(&node),
        security: node.spec.security.tag().to_owned(),
        transport: node.spec.transport.tag().to_owned(),
    };

    if let Ok(mut guard) = host_lock().lock() {
        *guard = Some(RunningInstance {
            engine,
            http_port: actual_http,
            socks_port: actual_socks,
            node_name: node.name,
            runtime,
        });
    }

    Ok(res)
}

/// Stop the live embedded `XoEngine` proxy listener and release bound ports.
pub fn stop_live_proxy() {
    let taken = host_lock().lock().ok().and_then(|mut g| g.take());
    if let Some(inst) = taken {
        inst.engine.shutdown();
        inst.runtime.shutdown_timeout(std::time::Duration::from_millis(400));
    }
}

/// Read real cumulative counters and recent X-Ray events from the live engine.
#[must_use]
pub fn get_live_telemetry() -> XoLiveTelemetry {
    let guard = match host_lock().lock() {
        Ok(g) => g,
        Err(_) => return XoLiveTelemetry::default(),
    };
    let Some(inst) = guard.as_ref() else {
        return XoLiveTelemetry::default();
    };
    let buckets = inst.engine.stats().snapshot();
    let mut bytes_up = 0u64;
    let mut bytes_down = 0u64;
    let mut total_conns = 0u64;
    for b in buckets {
        bytes_up = bytes_up.saturating_add(b.bytes_up);
        bytes_down = bytes_down.saturating_add(b.bytes_down);
        total_conns = total_conns.saturating_add(b.conn_count);
    }
    let recent_events = inst
        .engine
        .xray()
        .snapshot()
        .into_iter()
        .rev()
        .take(32)
        .map(|ev| XoLiveEvent {
            event_id: ev.event_id,
            inbound_proto: ev.inbound_proto,
            target_display: ev.target_display,
            outbound_label: ev.outbound_label,
            action: ev.action,
            bytes_up: ev.bytes_up,
            bytes_down: ev.bytes_down,
            t_handshake_us: ev.t_handshake_us,
            end_reason: match ev.end_reason {
                xo_engine::XoEndReason::Normal => "normal",
                xo_engine::XoEndReason::Timeout => "timeout",
                xo_engine::XoEndReason::Reset => "reset",
                xo_engine::XoEndReason::RealityFallback => "reality_fallback",
                xo_engine::XoEndReason::Rejected => "rejected",
                xo_engine::XoEndReason::ErrorCode => "error",
            }
            .to_owned(),
        })
        .collect();

    XoLiveTelemetry {
        running: true,
        http_port: inst.http_port,
        socks_port: inst.socks_port,
        active_node_name: Some(inst.node_name.clone()),
        bytes_up,
        bytes_down,
        total_conns,
        active_conns: inst.engine.active_conns(),
        recent_events,
    }
}
