//! Live embedded `XoEngine` host managed by `xo-ctl` for desktop clients.
//!
//! Launches a real pure-Rust HTTP (`7890`) + SOCKS5 (`7891`) proxy backed by
//! `xo_proto::outbound::build_outbound` using the node's exact `XoProxyNodeIR`
//! (preserving real encryption, cipher, flow, TLS/REALITY, and transport).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use xo_core::{
    XoBuiltinAction, XoError, XoPlatform, XoProfileIR, XoProxyNodeIR, XoRulePreset, XoRunMode,
};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::{XoEngine, XoEngineConfig, XoReloadClosePolicy, XoRuntimeSnapshot};
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound, build_outbound};
use xo_router::XoCompiledRules;
use xo_sub::{
    XoCompileOptions, apply_preset, compile_runtime_artifacts, merge_overrides, parse_rule_line,
};

/// Real-time active connection row exposed by `XoEngine`.
#[derive(Debug, Clone)]
pub struct XoLiveActiveConn {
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

/// Real DNS lookup record exposed by `XoEngine`.
#[derive(Debug, Clone)]
pub struct XoLiveDnsEvent {
    pub event_id: u64,
    pub ts_unix_ms: u64,
    pub domain: String,
    pub qtype: String,
    pub cache_hit: bool,
    pub latency_us: u64,
    pub result_summary: String,
    pub failed: bool,
}

/// Aggregated hourly traffic bucket from `XoStatsAggregator`.
#[derive(Debug, Clone)]
pub struct XoLiveHourlyBucket {
    pub hour_bucket: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub conn_count: u64,
    pub blocked_count: u64,
}

/// Snapshot of real runtime counters, active connections, DNS queries, and recent X-Ray events.
#[derive(Debug, Clone, Default)]
pub struct XoLiveTelemetry {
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
    pub active_conn_list: Vec<XoLiveActiveConn>,
    pub recent_events: Vec<XoLiveEvent>,
    pub recent_dns: Vec<XoLiveDnsEvent>,
    pub hourly_buckets: Vec<XoLiveHourlyBucket>,
}

/// Compact live connection event mapped from `XoXRayEvent`.
#[derive(Debug, Clone)]
pub struct XoLiveEvent {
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

/// Result returned when starting the live embedded proxy.
#[derive(Debug, Clone)]
pub struct XoLiveStartResult {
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

/// Result returned by a zero-downtime `ArcSwap` hot reload.
#[derive(Debug, Clone)]
pub struct XoLiveReloadResult {
    pub compile_gen: u64,
    pub rule_count: usize,
    pub node_name: String,
    pub protocol: String,
    pub encryption: String,
    pub security: String,
    pub transport: String,
    pub warnings: Vec<String>,
}

struct RunningInstance {
    engine: Arc<XoEngine>,
    dns: Arc<XoDnsResolver>,
    http_port: u16,
    socks_port: u16,
    node_name: String,
    compile_gen: u64,
    rule_count: usize,
    worker_threads: u32,
    started_unix_ms: u64,
    runtime: tokio::runtime::Runtime,
}

static LIVE_HOST: OnceLock<Mutex<Option<RunningInstance>>> = OnceLock::new();

fn host_lock() -> &'static Mutex<Option<RunningInstance>> {
    LIVE_HOST.get_or_init(|| Mutex::new(None))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_run_mode(raw: &str) -> XoRunMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "global" => XoRunMode::Global,
        "direct" => XoRunMode::Direct,
        _ => XoRunMode::Rule,
    }
}

fn parse_rule_preset(raw: &str) -> XoRulePreset {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allowlist" | "allow-list" => XoRulePreset::Allowlist,
        "upstream" => XoRulePreset::Upstream,
        "purify-only" | "purify" => XoRulePreset::PurifyOnly,
        _ => XoRulePreset::BypassCn,
    }
}

fn build_compiled_rules(
    mode: XoRunMode,
    preset_raw: &str,
    override_lines: &[String],
    node: &XoProxyNodeIR,
    compile_gen: u64,
) -> Result<(Arc<XoCompiledRules>, usize, Vec<String>), XoError> {
    let mut warnings = Vec::new();
    let mut profile = XoProfileIR {
        proxies: vec![node.clone()],
        ..XoProfileIR::default()
    };

    let preset = parse_rule_preset(preset_raw);
    let base_rules = match mode {
        XoRunMode::Direct => vec!["FINAL,DIRECT".to_owned()],
        XoRunMode::Global => vec![
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_owned(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_owned(),
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_owned(),
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_owned(),
            "IP-CIDR6,::1/128,DIRECT,no-resolve".to_owned(),
            "FINAL,PROXY".to_owned(),
        ],
        XoRunMode::Rule => {
            profile = apply_preset(profile, preset);
            Vec::new()
        }
    };

    for line in base_rules {
        if let Ok(rule) = parse_rule_line(&line) {
            profile.rules.push(rule);
        }
    }

    // User overrides take precedence over preset rules in Rule mode.
    if mode == XoRunMode::Rule && !override_lines.is_empty() {
        let mut parsed_overrides = Vec::new();
        for (idx, raw) in override_lines.iter().enumerate() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            match parse_rule_line(trimmed) {
                Ok(rule) => parsed_overrides.push(rule),
                Err(e) => warnings.push(format!("覆写规则第 {} 行无效：{e}", idx + 1)),
            }
        }
        if !parsed_overrides.is_empty() {
            parsed_overrides.append(&mut profile.rules);
            profile.rules = parsed_overrides;
        }
    }

    // Guarantee a deterministic catch-all rule when `Upstream` preset yields empty rules.
    if profile.rules.is_empty()
        && let Ok(final_rule) = parse_rule_line("FINAL,PROXY")
    {
        profile.rules.push(final_rule);
    }

    let rule_count = profile.rules.len();
    let merged = merge_overrides(&profile, &[]);
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen,
            low_mem: cfg!(feature = "ios-low-mem"),
            lint_issues: Vec::new(),
        },
    )?;
    let compiled = Arc::new(XoCompiledRules::from_bytes_owned(artifacts.runtime_bytes)?);
    Ok((compiled, rule_count, warnings))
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

/// Start (or restart) the live embedded `XoEngine` proxy listener with default preset.
pub fn start_live_proxy(
    node_json: &str,
    run_mode: &str,
    http_port: u16,
    socks_port: u16,
    allow_lan: bool,
) -> Result<XoLiveStartResult, XoError> {
    start_live_proxy_ex(
        node_json,
        run_mode,
        "bypass-cn",
        &[],
        http_port,
        socks_port,
        allow_lan,
    )
}

/// Start (or restart) the live embedded `XoEngine` proxy listener with explicit
/// rule preset and user override rules.
pub fn start_live_proxy_ex(
    node_json: &str,
    run_mode: &str,
    rule_preset: &str,
    override_rules: &[String],
    http_port: u16,
    socks_port: u16,
    allow_lan: bool,
) -> Result<XoLiveStartResult, XoError> {
    // Stop any previous instance cleanly first so ports are released immediately.
    stop_live_proxy();

    let node = validate_node_json(node_json)?;
    let mode = parse_run_mode(run_mode);
    let proxy_outbound = build_outbound(&node)?;
    let compile_gen = 1u64;
    let (rules, rule_count, warnings) =
        build_compiled_rules(mode, rule_preset, override_rules, &node, compile_gen)?;
    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default())?);
    let direct: Arc<dyn xo_proto::XoOutbound> = Arc::new(XoDirectOutbound::new("DIRECT"));
    let reject: Arc<dyn xo_proto::XoOutbound> =
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject));

    let snap = Arc::new(XoRuntimeSnapshot::new(
        compile_gen,
        mode,
        rules,
        Arc::clone(&dns),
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
            max_active_conns: xo_core::ENGINE_MAX_ACTIVE_CONNS,
            idle_timeout: std::time::Duration::from_secs(90),
        },
        snap,
    ));

    let workers = if cfg!(feature = "ios-low-mem") {
        2
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 16))
            .unwrap_or(xo_core::TOKIO_WORKER_THREADS)
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .map_err(|e| XoError::Io(e.to_string()))?;

    let (bound_socks, bound_http) = runtime.block_on(engine.start_listeners())?;
    let actual_http = bound_http.map(|a| a.port()).unwrap_or(http_port);
    let actual_socks = bound_socks.map(|a| a.port()).unwrap_or(0);
    let started_unix_ms = now_unix_ms();

    let res = XoLiveStartResult {
        http_port: actual_http,
        socks_port: actual_socks,
        compile_gen,
        rule_count,
        node_name: node.name.clone(),
        protocol: node.spec.protocol.tag().to_owned(),
        encryption: summarize_node_encryption(&node),
        security: node.spec.security.tag().to_owned(),
        transport: node.spec.transport.tag().to_owned(),
        warnings,
    };

    if let Ok(mut guard) = host_lock().lock() {
        *guard = Some(RunningInstance {
            engine,
            dns,
            http_port: actual_http,
            socks_port: actual_socks,
            node_name: node.name,
            compile_gen,
            rule_count,
            worker_threads: workers as u32,
            started_unix_ms,
            runtime,
        });
    }

    Ok(res)
}

/// Atomically hot-reload node, run mode, rule preset, and user overrides via
/// `ArcSwap<XoRuntimeSnapshot>` without rebinding ports or dropping active streams.
pub fn reload_live_proxy(
    node_json: &str,
    run_mode: &str,
    rule_preset: &str,
    override_rules: &[String],
) -> Result<XoLiveReloadResult, XoError> {
    let node = validate_node_json(node_json)?;
    let mode = parse_run_mode(run_mode);
    let proxy_outbound = build_outbound(&node)?;

    let (engine, dns, next_gen) = {
        let guard = host_lock()
            .lock()
            .map_err(|_| XoError::InvalidConfig("live proxy lock poisoned".into()))?;
        let Some(inst) = guard.as_ref() else {
            return Err(XoError::ReloadRejected("代理核心尚未启动".into()));
        };
        (
            Arc::clone(&inst.engine),
            Arc::clone(&inst.dns),
            inst.compile_gen.saturating_add(1),
        )
    };

    let (rules, rule_count, warnings) =
        build_compiled_rules(mode, rule_preset, override_rules, &node, next_gen)?;
    let direct: Arc<dyn xo_proto::XoOutbound> = Arc::new(XoDirectOutbound::new("DIRECT"));
    let reject: Arc<dyn xo_proto::XoOutbound> =
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject));

    let next_snap = Arc::new(XoRuntimeSnapshot::new(
        next_gen,
        mode,
        rules,
        dns,
        direct,
        proxy_outbound,
        reject,
    ));

    let _prev_gen = engine.reload(next_snap, XoReloadClosePolicy::KeepExisting)?;

    if let Ok(mut guard) = host_lock().lock()
        && let Some(inst) = guard.as_mut()
    {
        inst.compile_gen = next_gen;
        inst.rule_count = rule_count;
        inst.node_name = node.name.clone();
    }

    let encryption = summarize_node_encryption(&node);
    Ok(XoLiveReloadResult {
        compile_gen: next_gen,
        rule_count,
        node_name: node.name,
        protocol: node.spec.protocol.tag().to_owned(),
        encryption,
        security: node.spec.security.tag().to_owned(),
        transport: node.spec.transport.tag().to_owned(),
        warnings,
    })
}

/// Stop the live embedded `XoEngine` proxy listener and release bound ports.
pub fn stop_live_proxy() {
    let taken = host_lock().lock().ok().and_then(|mut g| g.take());
    if let Some(inst) = taken {
        inst.engine.shutdown();
        inst.runtime.shutdown_timeout(std::time::Duration::from_millis(400));
    }
}

/// Result of a real end-to-end node probe (TLS 1.3 `generate_204` + optional download speed test).
#[derive(Debug, Clone)]
pub struct XoNodeProbeResult {
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub handshake_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub down_bps: Option<u64>,
    pub speed_bytes: u64,
    pub error: Option<String>,
    pub speed_error: Option<String>,
}

/// Probe a node end-to-end without binding local ports or disturbing the live proxy.
///
/// 1. Builds the real `XoOutbound` from `node_json`.
/// 2. Dials `www.google.com:443`, completes a real TLS 1.3 handshake (`aws-lc-rs`),
///    and sends `GET /generate_204` (catches deadlocks, framing bugs, auth & TLS failures).
/// 3. When `measure_speed` is `true`, streams `25 MiB` `keep-alive` chunks from
///    `speed.cloudflare.com` across a `10s` sustained window (zero artificial speed cap)
///    to measure true line rate without hitting Cloudflare's per-request `100 MiB` `403` limit.
#[must_use]
pub fn probe_node(node_json: &str, measure_speed: bool, timeout_ms: u64) -> XoNodeProbeResult {
    let outbound = match validate_node_json(node_json).and_then(|n| build_outbound(&n)) {
        Ok(ob) => ob,
        Err(e) => {
            return XoNodeProbeResult {
                ok: false,
                rtt_ms: None,
                handshake_ms: None,
                http_status: None,
                down_bps: None,
                speed_bytes: 0,
                error: Some(e.to_string()),
                speed_error: None,
            };
        }
    };

    let probe_workers = if cfg!(feature = "ios-low-mem") { 1 } else { 2 };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(probe_workers)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            return XoNodeProbeResult {
                ok: false,
                rtt_ms: None,
                handshake_ms: None,
                http_status: None,
                down_bps: None,
                speed_bytes: 0,
                error: Some(format!("probe runtime init failed: {e}")),
                speed_error: None,
            };
        }
    };

    let timeout = std::time::Duration::from_millis(timeout_ms.clamp(1_000, 30_000));
    let res = rt.block_on(async move {
        let lat = probe_https_204(&outbound, timeout).await;
        if !lat.ok || !measure_speed {
            return lat;
        }
        let speed_timeout = timeout.min(std::time::Duration::from_secs(16));
        match probe_download_speed(&outbound, speed_timeout).await {
            Ok((bps, bytes)) => XoNodeProbeResult {
                down_bps: Some(bps),
                speed_bytes: bytes,
                ..lat
            },
            Err(err) => XoNodeProbeResult {
                speed_error: Some(err),
                ..lat
            },
        }
    });
    rt.shutdown_timeout(std::time::Duration::from_millis(300));
    res
}

async fn probe_https_204(
    outbound: &Arc<dyn xo_proto::XoOutbound>,
    timeout: std::time::Duration,
) -> XoNodeProbeResult {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;
    use xo_proto::{XoDialContext, XoNetwork, XoStageTiming, XoTargetAddr};
    use xo_tls::{XoTlsConnectOptions, XoTlsProfile, connect_tls};

    let fut = async {
        let t_start = std::time::Instant::now();
        let mut dctx = XoDialContext {
            target: XoTargetAddr::from_host_port("www.google.com", 443),
            inbound_source: SocketAddr::from(([127, 0, 0, 1], 0)),
            network: XoNetwork::Tcp,
            sniffed_domain: None,
            cancel: CancellationToken::new(),
            timing: XoStageTiming::default(),
        };
        let tunnel = outbound.dial_tcp(&mut dctx).await.map_err(|e| (None, e.to_string()))?;
        let handshake_ms = t_start.elapsed().as_millis() as u64;

        let tls_opts = XoTlsConnectOptions {
            sni: "www.google.com".to_owned(),
            alpn: vec!["http/1.1".to_owned()],
            profile: XoTlsProfile::chrome_latest(),
            skip_cert_verify: false,
            ech_config: None,
        };
        let mut tls = connect_tls(tunnel, &tls_opts)
            .await
            .map_err(|e| (Some(handshake_ms), e.to_string()))?;

        // First request warms up the end-to-end tunnel & target TLS session
        // (matching v2rayN / Xray-core keep-alive RealPing semantics).
        let t_req1 = std::time::Instant::now();
        tls.stream
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Kanso/0.1\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .map_err(|e| (Some(handshake_ms), format!("probe write failed: {e}")))?;
        tls.stream
            .flush()
            .await
            .map_err(|e| (Some(handshake_ms), format!("probe flush failed: {e}")))?;

        let mut head = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        while head.len() < 4096 {
            let n = tls
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| (Some(handshake_ms), format!("probe read failed: {e}")))?;
            if n == 0 {
                break;
            }
            if let Some(slice) = chunk.get(..n) {
                head.extend_from_slice(slice);
            }
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let first_req_ms = t_req1.elapsed().as_millis() as u64;
        let cold_handshake_ms = t_start.elapsed().as_millis() as u64;

        let mut status = parse_http_status(&head);
        let mut ok = status.is_some_and(|code| (200..400).contains(&code));
        let mut rtt_ms = first_req_ms;

        // Second request over the exact same warm keep-alive TLS + proxy tunnel
        // measures true single-RTT delay (~175 ms instead of ~1250 ms cold setup).
        let can_reuse = ok
            && !head_has_connection_close(&head)
            && (status == Some(204) || parse_content_length(&head) == Some(0));
        if can_reuse {
            let t_rtt = std::time::Instant::now();
            if tls
                .stream
                .write_all(
                    b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Kanso/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                )
                .await
                .is_ok()
                && tls.stream.flush().await.is_ok()
            {
                let mut head2 = Vec::with_capacity(512);
                while head2.len() < 4096 {
                    match tls.stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(slice) = chunk.get(..n) {
                                head2.extend_from_slice(slice);
                            }
                            if head2.windows(2).any(|w| w == b"\r\n") {
                                break;
                            }
                        }
                    }
                }
                if let Some(st2) = parse_http_status(&head2) {
                    rtt_ms = t_rtt.elapsed().as_millis() as u64;
                    status = Some(st2);
                    ok = (200..400).contains(&st2);
                }
            }
        }
        let handshake_ms = cold_handshake_ms;
        let _ = tls.stream.shutdown().await;

        if !ok {
            let err_msg = match status {
                Some(code) => format!("HTTP {code}"),
                None => "未收到有效 HTTP 响应".to_owned(),
            };
            return Ok(XoNodeProbeResult {
                ok: false,
                rtt_ms: Some(rtt_ms),
                handshake_ms: Some(handshake_ms),
                http_status: status,
                down_bps: None,
                speed_bytes: 0,
                error: Some(err_msg),
                speed_error: None,
            });
        }
        Ok(XoNodeProbeResult {
            ok: true,
            rtt_ms: Some(rtt_ms),
            handshake_ms: Some(handshake_ms),
            http_status: status,
            down_bps: None,
            speed_bytes: 0,
            error: None,
            speed_error: None,
        })
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(res)) => res,
        Ok(Err((hs, msg))) => XoNodeProbeResult {
            ok: false,
            rtt_ms: None,
            handshake_ms: hs,
            http_status: None,
            down_bps: None,
            speed_bytes: 0,
            error: Some(msg),
            speed_error: None,
        },
        Err(_) => XoNodeProbeResult {
            ok: false,
            rtt_ms: None,
            handshake_ms: None,
            http_status: None,
            down_bps: None,
            speed_bytes: 0,
            error: Some("测速超时".to_owned()),
            speed_error: None,
        },
    }
}

async fn probe_download_speed(
    outbound: &Arc<dyn xo_proto::XoOutbound>,
    timeout: std::time::Duration,
) -> Result<(u64, u64), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;
    use xo_proto::{XoDialContext, XoNetwork, XoStageTiming, XoTargetAddr};
    use xo_tls::{XoTlsConnectOptions, XoTlsProfile, connect_tls};

    const CHUNK_TARGET_BYTES: usize = 25 * 1024 * 1024;
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    const SAMPLE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
    let parallel_streams: usize = if cfg!(feature = "ios-low-mem") { 1 } else { 4 };

    let total_bytes = Arc::new(AtomicU64::new(0));
    let started = Arc::new(AtomicBool::new(false));
    let first_start = Arc::new(Mutex::new(None::<std::time::Instant>));
    let sample_limit = timeout.min(SAMPLE_WINDOW);
    let cancel = CancellationToken::new();

    let fut = async {
        let mut handles = Vec::with_capacity(parallel_streams);
        for _ in 0..parallel_streams {
            let ob = Arc::clone(outbound);
            let total_bytes = Arc::clone(&total_bytes);
            let started = Arc::clone(&started);
            let first_start = Arc::clone(&first_start);
            let cancel = cancel.clone();
            handles.push(tokio::spawn(async move {
                let mut dctx = XoDialContext {
                    target: XoTargetAddr::from_host_port("speed.cloudflare.com", 443),
                    inbound_source: SocketAddr::from(([127, 0, 0, 1], 0)),
                    network: XoNetwork::Tcp,
                    sniffed_domain: None,
                    cancel: cancel.clone(),
                    timing: XoStageTiming::default(),
                };
                let tunnel = ob.dial_tcp(&mut dctx).await.map_err(|e| e.to_string())?;
                let tls_opts = XoTlsConnectOptions {
                    sni: "speed.cloudflare.com".to_owned(),
                    alpn: vec!["http/1.1".to_owned()],
                    profile: XoTlsProfile::chrome_latest(),
                    skip_cert_verify: false,
                    ech_config: None,
                };
                let mut tls = connect_tls(tunnel, &tls_opts).await.map_err(|e| e.to_string())?;
                let req = format!(
                    "GET /__down?bytes={CHUNK_TARGET_BYTES} HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: Kanso/0.1\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
                );
                let mut buf = vec![0u8; 64 * 1024];

                'outer: loop {
                    if cancel.is_cancelled() {
                        break;
                    }
                    if let Ok(g) = first_start.lock()
                        && let Some(st) = *g
                        && st.elapsed() >= sample_limit
                    {
                        cancel.cancel();
                        break;
                    }
                    if let Err(e) = tls.stream.write_all(req.as_bytes()).await {
                        if total_bytes.load(Ordering::Relaxed) > 0 {
                            break;
                        }
                        return Err(format!("speed write failed: {e}"));
                    }
                    if let Err(e) = tls.stream.flush().await {
                        if total_bytes.load(Ordering::Relaxed) > 0 {
                            break;
                        }
                        return Err(format!("speed flush failed: {e}"));
                    }

                    let mut hdr_buf = Vec::with_capacity(1024);
                    let mut this_body_bytes = 0u64;
                    let mut expected_len = CHUNK_TARGET_BYTES as u64;
                    let mut header_end: Option<usize> = None;

                    while this_body_bytes < expected_len {
                        if cancel.is_cancelled() {
                            break 'outer;
                        }
                        if let Ok(g) = first_start.lock()
                            && let Some(st) = *g
                            && st.elapsed() >= sample_limit
                        {
                            cancel.cancel();
                            break 'outer;
                        }
                        let read_res = tokio::time::timeout(
                            std::time::Duration::from_secs(4),
                            tls.stream.read(&mut buf),
                        )
                        .await;
                        let n = match read_res {
                            Ok(Ok(0)) | Err(_) => break 'outer,
                            Ok(Ok(n)) => n,
                            Ok(Err(e)) => {
                                if total_bytes.load(Ordering::Relaxed) > 0 {
                                    break 'outer;
                                }
                                return Err(format!("speed read failed: {e}"));
                            }
                        };
                        let Some(chunk) = buf.get(..n) else {
                            break 'outer;
                        };
                        if header_end.is_none() {
                            hdr_buf.extend_from_slice(chunk);
                            if let Some(pos) = find_header_end(&hdr_buf) {
                                let status = parse_http_status(&hdr_buf);
                                if !status.is_some_and(|c| (200..300).contains(&c)) {
                                    if total_bytes.load(Ordering::Relaxed) > 0 {
                                        break 'outer;
                                    }
                                    return Err(match status {
                                        Some(c) => format!("测速端点返回 HTTP {c}"),
                                        None => "测速端点未返回有效 HTTP 头".to_owned(),
                                    });
                                }
                                if let Some(cl) = parse_content_length(hdr_buf.get(..pos).unwrap_or(&[])) {
                                    expected_len = cl;
                                }
                                header_end = Some(pos);
                                if !started.swap(true, Ordering::AcqRel)
                                    && let Ok(mut g) = first_start.lock()
                                {
                                    *g = Some(std::time::Instant::now());
                                }
                                let initial = hdr_buf.len().saturating_sub(pos) as u64;
                                this_body_bytes = initial;
                                total_bytes.fetch_add(initial, Ordering::Relaxed);
                            } else if hdr_buf.len() > MAX_HEADER_BYTES {
                                if total_bytes.load(Ordering::Relaxed) > 0 {
                                    break 'outer;
                                }
                                return Err("测速响应头超出安全上限".to_owned());
                            }
                        } else {
                            let add = n as u64;
                            this_body_bytes = this_body_bytes.saturating_add(add);
                            total_bytes.fetch_add(add, Ordering::Relaxed);
                        }
                    }
                }
                let _ = tls.stream.shutdown().await;
                Ok::<(), String>(())
            }));
        }

        let mut last_err: Option<String> = None;
        for h in handles {
            match h.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => last_err = Some(e),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        let downloaded = total_bytes.load(Ordering::Relaxed);
        if downloaded == 0 {
            return Err(last_err.unwrap_or_else(|| "测速下载数据为空".to_owned()));
        }
        let elapsed_ms = first_start
            .lock()
            .ok()
            .and_then(|g| g.map(|t| t.elapsed().as_millis() as u64))
            .unwrap_or(1)
            .max(1);
        let bps = downloaded.saturating_mul(1000) / elapsed_ms;
        Ok((bps, downloaded))
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => {
            cancel.cancel();
            let downloaded = total_bytes.load(Ordering::Relaxed);
            if downloaded > 0 {
                let elapsed_ms = first_start
                    .lock()
                    .ok()
                    .and_then(|g| g.map(|t| t.elapsed().as_millis() as u64))
                    .unwrap_or(1)
                    .max(1);
                Ok((downloaded.saturating_mul(1000) / elapsed_ms, downloaded))
            } else {
                Err("下载测速超时".to_owned())
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p.saturating_add(4))
}

fn parse_http_status(buf: &[u8]) -> Option<u16> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap_or(buf.len());
    let first_line = std::str::from_utf8(buf.get(..line_end)?).ok()?;
    first_line.split_whitespace().nth(1)?.parse::<u16>().ok()
}

fn head_has_connection_close(hdr_bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(hdr_bytes) else {
        return true;
    };
    text.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("connection")
                && v.to_ascii_lowercase().contains("close")
        } else {
            false
        }
    })
}

fn parse_content_length(hdr_bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(hdr_bytes).ok()?;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(val) = v.trim().parse::<u64>()
        {
            return Some(val);
        }
    }
    None
}

/// Read real cumulative counters, live active connections, DNS queries, hourly
/// buckets, and recent X-Ray events from the running `XoEngine`.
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
    let mut total_conns = 0u64;
    let mut hourly_map = std::collections::BTreeMap::<u64, (u64, u64, u64, u64)>::new();
    for b in buckets {
        total_conns = total_conns.saturating_add(b.conn_count);
        if let Some(key) = b.key {
            let entry = hourly_map.entry(key.hour_bucket).or_insert((0, 0, 0, 0));
            entry.0 = entry.0.saturating_add(b.bytes_up);
            entry.1 = entry.1.saturating_add(b.bytes_down);
            entry.2 = entry.2.saturating_add(b.conn_count);
            entry.3 = entry.3.saturating_add(b.blocked_count);
        }
    }
    let hourly_buckets = hourly_map
        .into_iter()
        .rev()
        .take(24)
        .map(|(hour_bucket, (up, down, conns, blocked))| XoLiveHourlyBucket {
            hour_bucket,
            bytes_up: up,
            bytes_down: down,
            conn_count: conns,
            blocked_count: blocked,
        })
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    let (bytes_up, bytes_down) = inst.engine.live_bytes();
    let active_conn_list = inst
        .engine
        .active_conn_snapshots(64)
        .into_iter()
        .map(|c| XoLiveActiveConn {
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
        .collect();

    let recent_events = inst
        .engine
        .xray()
        .snapshot()
        .into_iter()
        .rev()
        .take(128)
        .map(|ev| XoLiveEvent {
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

    let dns_ring = inst.engine.dns_ring();
    let dns_total_queries = dns_ring.total_queries();
    let dns_cache_hits = dns_ring.cache_hits();
    let recent_dns = dns_ring
        .snapshot()
        .into_iter()
        .rev()
        .take(128)
        .map(|d| XoLiveDnsEvent {
            event_id: d.event_id,
            ts_unix_ms: d.ts_unix_ms,
            domain: d.domain,
            qtype: d.qtype,
            cache_hit: d.cache_hit,
            latency_us: d.latency_us,
            result_summary: d.result_summary,
            failed: d.failed,
        })
        .collect();

    XoLiveTelemetry {
        running: true,
        http_port: inst.http_port,
        socks_port: inst.socks_port,
        active_node_name: Some(inst.node_name.clone()),
        compile_gen: inst.compile_gen,
        rule_count: inst.rule_count,
        started_unix_ms: inst.started_unix_ms,
        bytes_up,
        bytes_down,
        total_conns,
        active_conns: inst.engine.active_conns(),
        dns_total_queries,
        dns_cache_hits,
        dropped_events: inst.engine.xray().dropped_count(),
        worker_threads: inst.worker_threads,
        max_active_conns: xo_core::ENGINE_MAX_ACTIVE_CONNS as u32,
        relay_buf_bytes: xo_core::ENGINE_RELAY_BUF_BYTES as u32,
        dns_cache_cap: xo_core::DNS_CACHE_MAX_ENTRIES as u32,
        xray_ring_cap: xo_core::XRAY_RING_CAPACITY as u32,
        active_conn_list,
        recent_events,
        recent_dns,
        hourly_buckets,
    }
}
