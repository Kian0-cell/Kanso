//! `XoEngine` orchestrator binding SOCKS5 (TCP/UDP) and HTTP proxy inbounds,
//! executing Fake-IP reverse lookup, sniffing, `xo_router::evaluate()`, dial,
//! bidirectional relay, X-Ray recording, stats aggregation, and lock-free reload.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use xo_core::{ENGINE_MAX_ACTIVE_CONNS, XoBuiltinAction, XoError, XoPlatform, XoRunMode};
use xo_dns::{XoCacheLookup, XoDnsResolver, XoLiveDnsOracle};
use xo_proto::inbound::{
    XoHttpInboundResult, XoSocks5InboundRequest, accept_http, accept_socks5,
    decode_socks5_udp_packet, encode_socks5_udp_packet, send_socks5_reply,
};
use xo_proto::inbound::http::send_http_connect_ok;
use xo_proto::{XoDialContext, XoNetwork, XoOutbound, XoStageTiming, XoTargetAddr};
use xo_router::{XoDnsOracle, XoNoopTraceSink, XoPacketContext, XoRuleTargetResolved, evaluate};

use crate::pool::XoWarmConnPool;
use crate::relay::relay_bidirectional_tracked;
use crate::reload::{XoReloadClosePolicy, reload_snapshot};
use crate::sniff::{XoPrefixedStream, sniff_prefix};
use crate::snapshot::XoRuntimeSnapshot;
use crate::stats::XoStatsAggregator;
use crate::xray::{XoActiveConnSnapshot, XoActiveConnTable, XoDnsEventRing, XoEndReason, XoXRayEvent, XoXRayRing};

/// Configuration for launching `XoEngine`.
#[derive(Debug, Clone)]
pub struct XoEngineConfig {
    /// Optional SOCKS5 listen address.
    pub socks_listen: Option<SocketAddr>,
    /// Optional HTTP proxy listen address.
    pub http_listen: Option<SocketAddr>,
    /// Maximum concurrent active connections (`1024` standard / `128` `ios-low-mem`).
    pub max_active_conns: usize,
    /// Idle read timeout for relayed connections.
    pub idle_timeout: Duration,
    /// Platform tag forwarded into `XoPacketContext`.
    pub platform: XoPlatform,
    /// Whether `Global` mode bypasses loopback/private destinations.
    pub global_bypass_private: bool,
}

impl Default for XoEngineConfig {
    fn default() -> Self {
        Self {
            socks_listen: Some(SocketAddr::from(([127, 0, 0, 1], 1080))),
            http_listen: Some(SocketAddr::from(([127, 0, 0, 1], 1081))),
            max_active_conns: ENGINE_MAX_ACTIVE_CONNS,
            idle_timeout: Duration::from_secs(120),
            platform: XoPlatform::Windows,
            global_bypass_private: true,
        }
    }
}

/// Live pure-Rust **Xo** proxy runtime orchestrator.
pub struct XoEngine {
    config: XoEngineConfig,
    snapshot: Arc<ArcSwap<XoRuntimeSnapshot>>,
    xray: Arc<XoXRayRing>,
    dns_ring: Arc<XoDnsEventRing>,
    active_table: Arc<XoActiveConnTable>,
    stats: Arc<XoStatsAggregator>,
    pool: Arc<XoWarmConnPool>,
    conn_limit: Arc<Semaphore>,
    active_conns: Arc<AtomicU64>,
    live_bytes_up: Arc<AtomicU64>,
    live_bytes_down: Arc<AtomicU64>,
    shutdown: CancellationToken,
}

impl XoEngine {
    /// Create a new `XoEngine` backed by the initial validated `XoRuntimeSnapshot`.
    #[must_use]
    pub fn new(config: XoEngineConfig, initial: Arc<XoRuntimeSnapshot>) -> Self {
        let max_conns = config.max_active_conns.max(1);
        Self {
            config,
            snapshot: Arc::new(ArcSwap::from(initial)),
            xray: Arc::new(XoXRayRing::default()),
            dns_ring: Arc::new(XoDnsEventRing::default()),
            active_table: Arc::new(XoActiveConnTable::new()),
            stats: Arc::new(XoStatsAggregator::new()),
            pool: Arc::new(XoWarmConnPool::default()),
            conn_limit: Arc::new(Semaphore::new(max_conns)),
            active_conns: Arc::new(AtomicU64::new(0)),
            live_bytes_up: Arc::new(AtomicU64::new(0)),
            live_bytes_down: Arc::new(AtomicU64::new(0)),
            shutdown: CancellationToken::new(),
        }
    }

    /// Current number of live in-flight proxied connections.
    #[must_use]
    pub fn active_conns(&self) -> u64 {
        self.active_conns.load(Ordering::Relaxed)
    }

    /// Real-time cumulative `(bytes_up, bytes_down)` updated on every relayed chunk.
    #[must_use]
    pub fn live_bytes(&self) -> (u64, u64) {
        (
            self.live_bytes_up.load(Ordering::Relaxed),
            self.live_bytes_down.load(Ordering::Relaxed),
        )
    }

    /// Snapshot of currently open relayed connections (up to `limit`, newest first).
    #[must_use]
    pub fn active_conn_snapshots(&self, limit: usize) -> Vec<XoActiveConnSnapshot> {
        self.active_table.snapshot(limit)
    }

    /// Access the DNS query event ring buffer.
    #[must_use]
    pub fn dns_ring(&self) -> Arc<XoDnsEventRing> {
        Arc::clone(&self.dns_ring)
    }

    /// Access the X-Ray ring buffer.
    #[must_use]
    pub fn xray(&self) -> Arc<XoXRayRing> {
        Arc::clone(&self.xray)
    }

    /// Access the traffic statistics aggregator.
    #[must_use]
    pub fn stats(&self) -> Arc<XoStatsAggregator> {
        Arc::clone(&self.stats)
    }

    /// Access the warm connection pool.
    #[must_use]
    pub fn pool(&self) -> Arc<XoWarmConnPool> {
        Arc::clone(&self.pool)
    }

    /// Trigger graceful engine shutdown.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Clone the shutdown token for signal handlers.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Atomically hot-reload to a newer `XoRuntimeSnapshot`.
    pub fn reload(
        &self,
        next: Arc<XoRuntimeSnapshot>,
        close_policy: XoReloadClosePolicy,
    ) -> Result<u64, XoError> {
        let prev = reload_snapshot(&self.snapshot, next, close_policy)?;
        Ok(prev.compile_gen)
    }

    /// Return the currently active `compile_gen`.
    #[must_use]
    pub fn active_gen(&self) -> u64 {
        self.snapshot.load().compile_gen
    }

    /// Bind configured listeners and return their actual local addresses plus run task.
    pub async fn start_listeners(&self) -> Result<(Option<SocketAddr>, Option<SocketAddr>), XoError> {
        let socks_addr = if let Some(addr) = self.config.socks_listen {
            let listener = TcpListener::bind(addr).await?;
            let local = listener.local_addr()?;
            info!(target: "xo::engine", addr = %local, "SOCKS5 inbound listening");
            self.spawn_socks_loop(listener);
            Some(local)
        } else {
            None
        };

        let http_addr = if let Some(addr) = self.config.http_listen {
            let listener = TcpListener::bind(addr).await?;
            let local = listener.local_addr()?;
            info!(target: "xo::engine", addr = %local, "HTTP proxy inbound listening");
            self.spawn_http_loop(listener);
            Some(local)
        } else {
            None
        };

        Ok((socks_addr, http_addr))
    }

    fn spawn_socks_loop(&self, listener: TcpListener) {
        let snap_ref = Arc::clone(&self.snapshot);
        let xray = Arc::clone(&self.xray);
        let dns_ring = Arc::clone(&self.dns_ring);
        let active_table = Arc::clone(&self.active_table);
        let stats = Arc::clone(&self.stats);
        let sem = Arc::clone(&self.conn_limit);
        let active = Arc::clone(&self.active_conns);
        let live_up = Arc::clone(&self.live_bytes_up);
        let live_down = Arc::clone(&self.live_bytes_down);
        let shutdown = self.shutdown.clone();
        let cfg = self.config.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else { break; };
                        let _ = stream.set_nodelay(true);
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            warn!(target: "xo::engine", "connection limit reached; dropping SOCKS5 conn");
                            continue;
                        };
                        let snap = snap_ref.load_full();
                        let xray = Arc::clone(&xray);
                        let dns_ring = Arc::clone(&dns_ring);
                        let active_table = Arc::clone(&active_table);
                        let stats = Arc::clone(&stats);
                        let active = Arc::clone(&active);
                        let live_up = Arc::clone(&live_up);
                        let live_down = Arc::clone(&live_down);
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _guard = ActiveConnGuard::new(active);
                            handle_socks5_conn(
                                stream,
                                peer,
                                snap,
                                xray,
                                dns_ring,
                                active_table,
                                stats,
                                live_up,
                                live_down,
                                cfg,
                            )
                            .await;
                        });
                    }
                }
            }
        });
    }

    fn spawn_http_loop(&self, listener: TcpListener) {
        let snap_ref = Arc::clone(&self.snapshot);
        let xray = Arc::clone(&self.xray);
        let dns_ring = Arc::clone(&self.dns_ring);
        let active_table = Arc::clone(&self.active_table);
        let stats = Arc::clone(&self.stats);
        let sem = Arc::clone(&self.conn_limit);
        let active = Arc::clone(&self.active_conns);
        let live_up = Arc::clone(&self.live_bytes_up);
        let live_down = Arc::clone(&self.live_bytes_down);
        let shutdown = self.shutdown.clone();
        let cfg = self.config.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else { break; };
                        let _ = stream.set_nodelay(true);
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            warn!(target: "xo::engine", "connection limit reached; dropping HTTP conn");
                            continue;
                        };
                        let snap = snap_ref.load_full();
                        let xray = Arc::clone(&xray);
                        let dns_ring = Arc::clone(&dns_ring);
                        let active_table = Arc::clone(&active_table);
                        let stats = Arc::clone(&stats);
                        let active = Arc::clone(&active);
                        let live_up = Arc::clone(&live_up);
                        let live_down = Arc::clone(&live_down);
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _guard = ActiveConnGuard::new(active);
                            // True Mixed HTTP + SOCKS5 inbound on port 7890:
                            // peek first byte — 0x05 routes to SOCKS5, otherwise HTTP/CONNECT.
                            let mut first = [0u8; 1];
                            let is_socks5 = matches!(
                                tokio::time::timeout(
                                    Duration::from_secs(10),
                                    stream.peek(&mut first),
                                )
                                .await,
                                Ok(Ok(1)) if first[0] == 0x05
                            );
                            if is_socks5 {
                                handle_socks5_conn(
                                    stream,
                                    peer,
                                    snap,
                                    xray,
                                    dns_ring,
                                    active_table,
                                    stats,
                                    live_up,
                                    live_down,
                                    cfg,
                                )
                                .await;
                            } else {
                                handle_http_conn(
                                    stream,
                                    peer,
                                    snap,
                                    xray,
                                    dns_ring,
                                    active_table,
                                    stats,
                                    live_up,
                                    live_down,
                                    cfg,
                                )
                                .await;
                            }
                        });
                    }
                }
            }
        });
    }
}

struct ActiveConnGuard(Arc<AtomicU64>);
impl ActiveConnGuard {
    fn new(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct XoRecordingDnsOracle<'a> {
    inner: XoLiveDnsOracle,
    dns: Arc<XoDnsResolver>,
    ring: &'a XoDnsEventRing,
    total_dns_us: u64,
    any_failed: bool,
}

impl XoDnsOracle for XoRecordingDnsOracle<'_> {
    fn resolve_ips(&mut self, host: &str) -> Result<Vec<IpAddr>, XoError> {
        let now = Instant::now();
        let cache_hit = !matches!(self.dns.cache().get(host, now), XoCacheLookup::Miss);
        let t0 = Instant::now();
        let res = self.inner.resolve_ips(host);
        let latency_us = t0.elapsed().as_micros() as u64;
        self.total_dns_us = self.total_dns_us.saturating_add(latency_us);
        match &res {
            Ok(ips) => {
                let summary = ips
                    .iter()
                    .take(2)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                self.ring.record(
                    host.to_ascii_lowercase(),
                    "A/AAAA",
                    cache_hit,
                    latency_us,
                    if summary.is_empty() { "empty".into() } else { summary },
                    false,
                );
            }
            Err(e) => {
                self.any_failed = true;
                self.ring.record(
                    host.to_ascii_lowercase(),
                    "A/AAAA",
                    cache_hit,
                    latency_us,
                    e.code().to_owned(),
                    true,
                );
            }
        }
        res
    }

    fn resolve_count(&self) -> usize {
        self.inner.resolve_count()
    }
}

struct XoRouteChoice {
    outbound: Arc<dyn XoOutbound>,
    rule_id: Option<u32>,
    action: String,
    t_route_us: u64,
    dns_queries: usize,
    t_dns_us: u64,
    dns_failed: bool,
    is_reject: bool,
}

fn select_outbound(
    snap: &XoRuntimeSnapshot,
    dns_ring: &XoDnsEventRing,
    target: &XoTargetAddr,
    network: &str,
    platform: XoPlatform,
    global_bypass_private: bool,
    process_name: Option<String>,
) -> XoRouteChoice {
    let t_route_start = Instant::now();
    let host_raw = target.host_string();
    let mut dst_ip = target.as_socket_addr().map(|sa| sa.ip());
    let mut effective_host = host_raw.clone();

    // Fake-IP O(1) reverse lookup
    if let Some(ip) = dst_ip
        && let Some(real_domain) = snap.dns.fake_ip().lookup_domain(ip)
    {
        effective_host = real_domain;
        dst_ip = None;
    }

    match snap.run_mode {
        XoRunMode::Direct => {
            return XoRouteChoice {
                outbound: Arc::clone(&snap.direct),
                rule_id: None,
                action: "DIRECT".into(),
                t_route_us: t_route_start.elapsed().as_micros() as u64,
                dns_queries: 0,
                t_dns_us: 0,
                dns_failed: false,
                is_reject: false,
            };
        }
        XoRunMode::Global => {
            if global_bypass_private
                && xo_proto::is_private_or_loopback_host(&effective_host)
            {
                return XoRouteChoice {
                    outbound: Arc::clone(&snap.direct),
                    rule_id: None,
                    action: "DIRECT".into(),
                    t_route_us: t_route_start.elapsed().as_micros() as u64,
                    dns_queries: 0,
                    t_dns_us: 0,
                    dns_failed: false,
                    is_reject: false,
                };
            }
            return XoRouteChoice {
                outbound: Arc::clone(&snap.default_proxy),
                rule_id: None,
                action: "PROXY".into(),
                t_route_us: t_route_start.elapsed().as_micros() as u64,
                dns_queries: 0,
                t_dns_us: 0,
                dns_failed: false,
                is_reject: false,
            };
        }
        XoRunMode::Rule => {}
    }

    let ctx = XoPacketContext {
        host: Some(effective_host),
        dst_ip,
        dst_port: target.port(),
        src_ip: None,
        src_port: None,
        network: network.to_owned(),
        protocol: None,
        platform,
        process_name,
        process_path: None,
        user_agent: None,
        url: None,
    };

    let rt_handle = tokio::runtime::Handle::current();
    let mut oracle = XoRecordingDnsOracle {
        inner: XoLiveDnsOracle::new(Arc::clone(&snap.dns), rt_handle),
        dns: Arc::clone(&snap.dns),
        ring: dns_ring,
        total_dns_us: 0,
        any_failed: false,
    };
    let mut trace = XoNoopTraceSink;
    let dec = evaluate(&snap.rules, &ctx, &mut oracle, &mut trace);
    let route_us = t_route_start.elapsed().as_micros() as u64;

    let (outbound, action_label, is_reject) = match dec.target {
        XoRuleTargetResolved::Builtin { target_id, action } => {
            let ob = snap
                .targets
                .get(&target_id)
                .cloned()
                .unwrap_or_else(|| snap.builtin_outbound(action));
            let reject = matches!(
                action,
                XoBuiltinAction::Reject
                    | XoBuiltinAction::RejectDrop
                    | XoBuiltinAction::Reject200
                    | XoBuiltinAction::RejectImg
                    | XoBuiltinAction::RejectDict
                    | XoBuiltinAction::RejectArray
            );
            (ob, action.as_label().to_owned(), reject)
        }
        XoRuleTargetResolved::NamedTarget { target_id, .. } => {
            let ob = snap
                .targets
                .get(&target_id)
                .cloned()
                .unwrap_or_else(|| Arc::clone(&snap.default_proxy));
            (ob, "GROUP".to_owned(), false)
        }
    };

    XoRouteChoice {
        outbound,
        rule_id: dec.matched_rule_id,
        action: action_label,
        t_route_us: route_us,
        dns_queries: dec.dns_queries,
        t_dns_us: oracle.total_dns_us,
        dns_failed: oracle.any_failed,
        is_reject,
    }
}

/// Return `true` when `target` is a non-private/non-loopback raw IP literal
/// eligible for TLS SNI / HTTP Host sniffing in `Rule` mode.
fn is_public_sniffable_ip(target: &XoTargetAddr) -> bool {
    match target {
        XoTargetAddr::Ipv4(ip, _) => {
            !(ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast())
        }
        XoTargetAddr::Ipv6(ip, _) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80)
        }
        XoTargetAddr::Domain(_, _) => false,
    }
}

/// Peek up to 2 KiB of initial client payload (TLS ClientHello / HTTP Host)
/// within a bounded 120 ms window so raw-IP `CONNECT`/SOCKS5 connections can
/// recover their real domain for rule evaluation without hanging server-first protocols.
async fn peek_sniff_prefix(client: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(120), client.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            buf
        }
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    snap: Arc<XoRuntimeSnapshot>,
    xray: Arc<XoXRayRing>,
    dns_ring: Arc<XoDnsEventRing>,
    active_table: Arc<XoActiveConnTable>,
    stats: Arc<XoStatsAggregator>,
    live_up: Arc<AtomicU64>,
    live_down: Arc<AtomicU64>,
    cfg: XoEngineConfig,
) {
    let start = Instant::now();
    let req = match accept_socks5(&mut client).await {
        Ok(r) => r,
        Err(e) => {
            debug!(target: "xo::engine", code = e.code(), "SOCKS5 handshake failed: {e}");
            return;
        }
    };
    let t_accept_us = start.elapsed().as_micros() as u64;

    match req {
        XoSocks5InboundRequest::Connect { mut target } => {
            let process_name = crate::proc_lookup::resolve_local_tcp_process(peer);
            let mut already_replied = false;
            let mut sniff_buf = Vec::new();
            let mut sniffed_domain: Option<String> = None;

            // When in Rule mode and the client connects by raw IP, peek the initial
            // TLS ClientHello / HTTP Host so domain-based split-tunnel rules apply.
            if snap.run_mode == XoRunMode::Rule && is_public_sniffable_ip(&target) {
                if send_socks5_reply(&mut client, 0x00, SocketAddr::from(([0, 0, 0, 0], 0)))
                    .await
                    .is_err()
                {
                    return;
                }
                already_replied = true;
                sniff_buf = peek_sniff_prefix(&mut client).await;
                if let Some(sr) = sniff_prefix(&sniff_buf, &[]) {
                    target = XoTargetAddr::Domain(sr.domain.clone(), target.port());
                    sniffed_domain = Some(sr.domain);
                }
            }
            let sniffed = sniffed_domain.is_some();

            let choice = select_outbound(
                &snap,
                &dns_ring,
                &target,
                "tcp",
                cfg.platform,
                cfg.global_bypass_private,
                process_name.clone(),
            );
            let event_id = xray.next_event_id();
            let domain = target.host_string();

            if choice.is_reject {
                if !already_replied {
                    let _ = send_socks5_reply(
                        &mut client,
                        0x02,
                        SocketAddr::from(([0, 0, 0, 0], 0)),
                    )
                    .await;
                }
                stats.record(
                    "tcp",
                    &domain,
                    choice.outbound.label(),
                    &choice.action,
                    &choice.action,
                    0,
                    0,
                    true,
                );
                xray.push(XoXRayEvent {
                    event_id,
                    compile_gen: snap.compile_gen,
                    rule_id: choice.rule_id,
                    inbound_proto: "socks5-tcp".into(),
                    target_display: target.to_string(),
                    process_name,
                    outbound_label: choice.outbound.label().into(),
                    action: choice.action,
                    sniffed,
                    dns_triggered: choice.dns_queries > 0,
                    dns_failed: choice.dns_failed,
                    t_accept_us,
                    t_dns_us: choice.t_dns_us,
                    t_route_us: choice.t_route_us,
                    t_handshake_us: 0,
                    t_ttfb_us: 0,
                    t_end_us: start.elapsed().as_micros() as u64,
                    bytes_up: 0,
                    bytes_down: 0,
                    end_reason: XoEndReason::Rejected,
                });
                return;
            }

            let _ = snap.http_hook.should_intercept(&domain, target.port());

            let t_hs = Instant::now();
            let mut dctx = XoDialContext {
                target: target.clone(),
                inbound_source: peer,
                network: XoNetwork::Tcp,
                sniffed_domain,
                cancel: snap.generation_cancel.clone(),
                timing: XoStageTiming::default(),
            };
            let remote = match choice.outbound.dial_tcp(&mut dctx).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        target: "xo::engine",
                        target = %target,
                        outbound = choice.outbound.label(),
                        code = e.code(),
                        error = %e,
                        "SOCKS5 dial failed"
                    );
                    if !already_replied {
                        let _ = send_socks5_reply(
                            &mut client,
                            0x05,
                            SocketAddr::from(([0, 0, 0, 0], 0)),
                        )
                        .await;
                    }
                    let end_reason = if matches!(e, XoError::RealityFallbackDetected { .. }) {
                        XoEndReason::RealityFallback
                    } else {
                        XoEndReason::ErrorCode
                    };
                    stats.record(
                        "tcp",
                        &domain,
                        choice.outbound.label(),
                        &choice.action,
                        &choice.action,
                        0,
                        0,
                        false,
                    );
                    xray.push(XoXRayEvent {
                        event_id,
                        compile_gen: snap.compile_gen,
                        rule_id: choice.rule_id,
                        inbound_proto: "socks5-tcp".into(),
                        target_display: target.to_string(),
                        process_name,
                        outbound_label: choice.outbound.label().into(),
                        action: choice.action,
                        sniffed,
                        dns_triggered: choice.dns_queries > 0,
                        dns_failed: choice.dns_failed,
                        t_accept_us,
                        t_dns_us: choice.t_dns_us,
                        t_route_us: choice.t_route_us,
                        t_handshake_us: t_hs.elapsed().as_micros() as u64,
                        t_ttfb_us: 0,
                        t_end_us: start.elapsed().as_micros() as u64,
                        bytes_up: 0,
                        bytes_down: 0,
                        end_reason,
                    });
                    return;
                }
            };
            let t_handshake_us = t_hs.elapsed().as_micros() as u64;

            if !already_replied
                && send_socks5_reply(&mut client, 0x00, SocketAddr::from(([0, 0, 0, 0], 0)))
                    .await
                    .is_err()
            {
                return;
            }

            let conn_guard = active_table.register(
                event_id,
                snap.compile_gen,
                choice.rule_id,
                "socks5-tcp".into(),
                target.to_string(),
                process_name.clone(),
                choice.outbound.label().into(),
                choice.action.clone(),
                t_handshake_us,
                0,
            );
            let relay = if sniff_buf.is_empty() {
                relay_bidirectional_tracked(
                    client,
                    remote,
                    snap.generation_cancel.clone(),
                    cfg.idle_timeout,
                    Some(live_up),
                    Some(live_down),
                    Some(Arc::clone(&conn_guard.bytes_up)),
                    Some(Arc::clone(&conn_guard.bytes_down)),
                )
                .await
            } else {
                relay_bidirectional_tracked(
                    XoPrefixedStream::new(client, sniff_buf),
                    remote,
                    snap.generation_cancel.clone(),
                    cfg.idle_timeout,
                    Some(live_up),
                    Some(live_down),
                    Some(Arc::clone(&conn_guard.bytes_up)),
                    Some(Arc::clone(&conn_guard.bytes_down)),
                )
                .await
            };
            drop(conn_guard);

            stats.record(
                "tcp",
                &domain,
                choice.outbound.label(),
                &choice.action,
                &choice.action,
                relay.bytes_up,
                relay.bytes_down,
                false,
            );
            xray.push(XoXRayEvent {
                event_id,
                compile_gen: snap.compile_gen,
                rule_id: choice.rule_id,
                inbound_proto: "socks5-tcp".into(),
                target_display: target.to_string(),
                process_name,
                outbound_label: choice.outbound.label().into(),
                action: choice.action,
                sniffed,
                dns_triggered: choice.dns_queries > 0,
                dns_failed: choice.dns_failed,
                t_accept_us,
                t_dns_us: choice.t_dns_us,
                t_route_us: choice.t_route_us,
                t_handshake_us,
                t_ttfb_us: relay.t_ttfb_us,
                t_end_us: start.elapsed().as_micros() as u64,
                bytes_up: relay.bytes_up,
                bytes_down: relay.bytes_down,
                end_reason: relay.end_reason,
            });
        }
        XoSocks5InboundRequest::UdpAssociate { client_hint: _ } => {
            handle_socks5_udp_associate(client, peer, snap, stats, live_up, live_down, cfg).await;
        }
    }
}

async fn handle_socks5_udp_associate(
    mut ctrl: TcpStream,
    peer: SocketAddr,
    snap: Arc<XoRuntimeSnapshot>,
    stats: Arc<XoStatsAggregator>,
    live_up: Arc<AtomicU64>,
    live_down: Arc<AtomicU64>,
    cfg: XoEngineConfig,
) {
    let bind_ip: IpAddr = if peer.is_ipv6() {
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    let Ok(local_udp) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
        return;
    };
    let Ok(bnd_addr) = local_udp.local_addr() else {
        return;
    };
    if send_socks5_reply(&mut ctrl, 0x00, bnd_addr).await.is_err() {
        return;
    }

    let local_udp = Arc::new(local_udp);
    let client_ip = peer.ip();
    let mut dctx = XoDialContext {
        target: XoTargetAddr::from_socket_addr(bnd_addr),
        inbound_source: peer,
        network: XoNetwork::Udp,
        sniffed_domain: None,
        cancel: snap.generation_cancel.clone(),
        timing: XoStageTiming::default(),
    };
    let (relay, outbound_label, action_label) = if snap.run_mode == XoRunMode::Direct {
        let Ok(r) = snap.direct.dial_udp(&mut dctx).await else {
            return;
        };
        (r, snap.direct.label().to_owned(), "DIRECT".to_owned())
    } else {
        match snap.default_proxy.dial_udp(&mut dctx).await {
            Ok(r) => (r, snap.default_proxy.label().to_owned(), "PROXY".to_owned()),
            Err(e) => {
                // In strict Global mode, never silently leak UDP to DIRECT!
                if snap.run_mode == XoRunMode::Global {
                    warn!(
                        target: "xo::engine",
                        outbound = snap.default_proxy.label(),
                        error = %e,
                        "SOCKS5 UDP blocked in Global mode (proxy UDP unavailable; refusing DIRECT leak)"
                    );
                    return;
                }
                let Ok(r) = snap.direct.dial_udp(&mut dctx).await else {
                    return;
                };
                (r, snap.direct.label().to_owned(), "DIRECT".to_owned())
            }
        }
    };

    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut in_buf = vec![0u8; 65_535];
    let mut out_buf = vec![0u8; 65_535];

    loop {
        tokio::select! {
            () = snap.generation_cancel.cancelled() => break,
            res = tokio::time::timeout(cfg.idle_timeout, local_udp.recv_from(&mut in_buf)) => {
                let Ok(Ok((n, src))) = res else { break; };
                // Source IP check prevents open UDP reflection amplification.
                if src.ip() != client_ip {
                    continue;
                }
                client_udp_addr = Some(src);
                if let Some(slice) = in_buf.get(..n)
                    && let Ok(Some(pkt)) = decode_socks5_udp_packet(slice)
                    && relay.send_to(&pkt.payload, &pkt.addr).await.is_ok()
                {
                    stats.record("udp", &pkt.addr.host_string(), &outbound_label, &action_label, &action_label, pkt.payload.len() as u64, 0, false);
                    live_up.fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                }
            }
            res = relay.recv_from(&mut out_buf) => {
                let Ok((n, remote_src)) = res else { break; };
                if let Some(cli) = client_udp_addr
                    && let Some(payload) = out_buf.get(..n)
                    && let Ok(encoded) = encode_socks5_udp_packet(&remote_src, payload)
                {
                    let _ = local_udp.send_to(&encoded, cli).await;
                    stats.record("udp", &remote_src.host_string(), &outbound_label, &action_label, &action_label, 0, n as u64, false);
                    live_down.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    snap: Arc<XoRuntimeSnapshot>,
    xray: Arc<XoXRayRing>,
    dns_ring: Arc<XoDnsEventRing>,
    active_table: Arc<XoActiveConnTable>,
    stats: Arc<XoStatsAggregator>,
    live_up: Arc<AtomicU64>,
    live_down: Arc<AtomicU64>,
    cfg: XoEngineConfig,
) {
    let start = Instant::now();
    let req = match accept_http(&mut client).await {
        Ok(r) => r,
        Err(e) => {
            debug!(target: "xo::engine", code = e.code(), "HTTP proxy parse failed: {e}");
            return;
        }
    };
    let t_accept_us = start.elapsed().as_micros() as u64;

    let (mut target, is_connect, mut initial_bytes) = match req {
        XoHttpInboundResult::Connect { target, leftover } => (target, true, leftover),
        XoHttpInboundResult::PlainHttp {
            target,
            rewritten_request,
        } => (target, false, rewritten_request),
    };

    let process_name = crate::proc_lookup::resolve_local_tcp_process(peer);
    let mut already_replied = false;
    let mut sniff_buf = Vec::new();
    let mut sniffed_domain: Option<String> = None;

    // On-demand TLS SNI / HTTP Host sniffing for raw-IP targets in Rule mode.
    if snap.run_mode == XoRunMode::Rule && is_public_sniffable_ip(&target) {
        if is_connect {
            if send_http_connect_ok(&mut client).await.is_err() {
                return;
            }
            already_replied = true;
            if initial_bytes.is_empty() {
                sniff_buf = peek_sniff_prefix(&mut client).await;
            } else {
                sniff_buf = std::mem::take(&mut initial_bytes);
            }
            if let Some(sr) = sniff_prefix(&sniff_buf, &[]) {
                target = XoTargetAddr::Domain(sr.domain.clone(), target.port());
                sniffed_domain = Some(sr.domain);
            }
        } else if let Some(sr) = sniff_prefix(&initial_bytes, &[]) {
            target = XoTargetAddr::Domain(sr.domain.clone(), target.port());
            sniffed_domain = Some(sr.domain);
        }
    }
    let sniffed = sniffed_domain.is_some();

    let choice = select_outbound(
        &snap,
        &dns_ring,
        &target,
        "tcp",
        cfg.platform,
        cfg.global_bypass_private,
        process_name.clone(),
    );
    let event_id = xray.next_event_id();
    let domain = target.host_string();
    let inbound_proto = if is_connect { "http-connect" } else { "http" };

    if choice.is_reject {
        if !already_replied {
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        stats.record(
            "tcp",
            &domain,
            choice.outbound.label(),
            &choice.action,
            &choice.action,
            0,
            0,
            true,
        );
        xray.push(XoXRayEvent {
            event_id,
            compile_gen: snap.compile_gen,
            rule_id: choice.rule_id,
            inbound_proto: inbound_proto.into(),
            target_display: target.to_string(),
            process_name,
            outbound_label: choice.outbound.label().into(),
            action: choice.action,
            sniffed,
            dns_triggered: choice.dns_queries > 0,
            dns_failed: choice.dns_failed,
            t_accept_us,
            t_dns_us: choice.t_dns_us,
            t_route_us: choice.t_route_us,
            t_handshake_us: 0,
            t_ttfb_us: 0,
            t_end_us: start.elapsed().as_micros() as u64,
            bytes_up: 0,
            bytes_down: 0,
            end_reason: XoEndReason::Rejected,
        });
        return;
    }

    let t_hs = Instant::now();
    let mut dctx = XoDialContext {
        target: target.clone(),
        inbound_source: peer,
        network: XoNetwork::Tcp,
        sniffed_domain,
        cancel: snap.generation_cancel.clone(),
        timing: XoStageTiming::default(),
    };
    let mut remote = match choice.outbound.dial_tcp(&mut dctx).await {
        Ok(s) => s,
        Err(e) => {
            warn!(
                target: "xo::engine",
                target = %target,
                outbound = choice.outbound.label(),
                code = e.code(),
                error = %e,
                "HTTP proxy dial failed"
            );
            if !already_replied {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
            let end_reason = if matches!(e, XoError::RealityFallbackDetected { .. }) {
                XoEndReason::RealityFallback
            } else {
                XoEndReason::ErrorCode
            };
            stats.record(
                "tcp",
                &domain,
                choice.outbound.label(),
                &choice.action,
                &choice.action,
                0,
                0,
                false,
            );
            xray.push(XoXRayEvent {
                event_id,
                compile_gen: snap.compile_gen,
                rule_id: choice.rule_id,
                inbound_proto: inbound_proto.into(),
                target_display: target.to_string(),
                process_name,
                outbound_label: choice.outbound.label().into(),
                action: choice.action,
                sniffed,
                dns_triggered: choice.dns_queries > 0,
                dns_failed: choice.dns_failed,
                t_accept_us,
                t_dns_us: choice.t_dns_us,
                t_route_us: choice.t_route_us,
                t_handshake_us: t_hs.elapsed().as_micros() as u64,
                t_ttfb_us: 0,
                t_end_us: start.elapsed().as_micros() as u64,
                bytes_up: 0,
                bytes_down: 0,
                end_reason,
            });
            return;
        }
    };
    let t_handshake_us = t_hs.elapsed().as_micros() as u64;

    if is_connect && !already_replied && send_http_connect_ok(&mut client).await.is_err() {
        return;
    }
    let init_len = initial_bytes.len() as u64;
    if !initial_bytes.is_empty() {
        if remote.write_all(&initial_bytes).await.is_err() {
            return;
        }
        live_up.fetch_add(init_len, Ordering::Relaxed);
    }

    let conn_guard = active_table.register(
        event_id,
        snap.compile_gen,
        choice.rule_id,
        inbound_proto.into(),
        target.to_string(),
        process_name.clone(),
        choice.outbound.label().into(),
        choice.action.clone(),
        t_handshake_us,
        init_len,
    );
    let relay = if sniff_buf.is_empty() {
        relay_bidirectional_tracked(
            client,
            remote,
            snap.generation_cancel.clone(),
            cfg.idle_timeout,
            Some(live_up),
            Some(live_down),
            Some(Arc::clone(&conn_guard.bytes_up)),
            Some(Arc::clone(&conn_guard.bytes_down)),
        )
        .await
    } else {
        relay_bidirectional_tracked(
            XoPrefixedStream::new(client, sniff_buf),
            remote,
            snap.generation_cancel.clone(),
            cfg.idle_timeout,
            Some(live_up),
            Some(live_down),
            Some(Arc::clone(&conn_guard.bytes_up)),
            Some(Arc::clone(&conn_guard.bytes_down)),
        )
        .await
    };
    drop(conn_guard);

    let total_up = relay.bytes_up.saturating_add(init_len);
    stats.record(
        "tcp",
        &domain,
        choice.outbound.label(),
        &choice.action,
        &choice.action,
        total_up,
        relay.bytes_down,
        false,
    );
    xray.push(XoXRayEvent {
        event_id,
        compile_gen: snap.compile_gen,
        rule_id: choice.rule_id,
        inbound_proto: inbound_proto.into(),
        target_display: target.to_string(),
        process_name,
        outbound_label: choice.outbound.label().into(),
        action: choice.action,
        sniffed,
        dns_triggered: choice.dns_queries > 0,
        dns_failed: choice.dns_failed,
        t_accept_us,
        t_dns_us: choice.t_dns_us,
        t_route_us: choice.t_route_us,
        t_handshake_us,
        t_ttfb_us: relay.t_ttfb_us,
        t_end_us: start.elapsed().as_micros() as u64,
        bytes_up: total_up,
        bytes_down: relay.bytes_down,
        end_reason: relay.end_reason,
    });
}
