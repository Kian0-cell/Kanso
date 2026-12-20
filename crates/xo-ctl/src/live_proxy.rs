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

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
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

        tls.stream
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Kanso/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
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
            if head.windows(2).any(|w| w == b"\r\n") {
                break;
            }
        }
        let rtt_ms = t_start.elapsed().as_millis() as u64;
        let _ = tls.stream.shutdown().await;

        let status = parse_http_status(&head);
        let ok = status.is_some_and(|code| (200..400).contains(&code));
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

    let fut = async {
        let mut dctx = XoDialContext {
            target: XoTargetAddr::from_host_port("speed.cloudflare.com", 443),
            inbound_source: SocketAddr::from(([127, 0, 0, 1], 0)),
            network: XoNetwork::Tcp,
            sniffed_domain: None,
            cancel: CancellationToken::new(),
            timing: XoStageTiming::default(),
        };
        let tunnel = outbound.dial_tcp(&mut dctx).await.map_err(|e| e.to_string())?;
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
        let mut total_body_bytes = 0u64;
        let mut body_start_time: Option<std::time::Instant> = None;
        let sample_limit = timeout.min(SAMPLE_WINDOW);

        // Stream back-to-back 25 MiB requests over one warm TLS connection until
        // the 10s sample window completes (never capped to a single 25 MiB transfer).
        'outer: loop {
            if let Some(st) = body_start_time
                && st.elapsed() >= sample_limit
            {
                break;
            }
            if let Err(e) = tls.stream.write_all(req.as_bytes()).await {
                if total_body_bytes > 0 {
                    break;
                }
                return Err(format!("speed write failed: {e}"));
            }
            if let Err(e) = tls.stream.flush().await {
                if total_body_bytes > 0 {
                    break;
                }
                return Err(format!("speed flush failed: {e}"));
            }

            let mut hdr_buf = Vec::with_capacity(1024);
            let mut this_body_bytes = 0u64;
            let mut expected_len = CHUNK_TARGET_BYTES as u64;
            let mut header_end: Option<usize> = None;

            while this_body_bytes < expected_len {
                if let Some(st) = body_start_time
                    && st.elapsed() >= sample_limit
                {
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
                        if total_body_bytes > 0 {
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
                            if total_body_bytes > 0 {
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
                        if body_start_time.is_none() {
                            body_start_time = Some(std::time::Instant::now());
                        }
                        let initial = hdr_buf.len().saturating_sub(pos) as u64;
                        this_body_bytes = initial;
                        total_body_bytes = total_body_bytes.saturating_add(initial);
                    } else if hdr_buf.len() > MAX_HEADER_BYTES {
                        if total_body_bytes > 0 {
                            break 'outer;
                        }
                        return Err("测速响应头超出安全上限".to_owned());
                    }
                } else {
                    let add = n as u64;
                    this_body_bytes = this_body_bytes.saturating_add(add);
                    total_body_bytes = total_body_bytes.saturating_add(add);
                }
            }
        }
        let _ = tls.stream.shutdown().await;

        if total_body_bytes == 0 {
            return Err("测速下载数据为空".to_owned());
        }
        let elapsed_ms = body_start_time
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(1)
            .max(1);
        let bps = total_body_bytes.saturating_mul(1000) / elapsed_ms;
        Ok((bps, total_body_bytes))
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err("下载测速超时".to_owned()),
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
