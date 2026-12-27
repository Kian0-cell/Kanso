//! Bridge connecting `xo-tun` TCP/UDP flows to `xo-engine` (`ArcSwap<XoRuntimeSnapshot>`,
//! Fake-IP reverse lookup, `xo_router::evaluate()`, X-Ray ring, and stats).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::io::AsyncReadExt;
use xo_core::{XoBuiltinAction, XoError, XoPlatform, XoRunMode};
use xo_dns::XoLiveDnsOracle;
use xo_engine::sniff::{XoPrefixedStream, sniff_prefix};
use xo_engine::{XoEndReason, XoRuntimeSnapshot, XoStatsAggregator, XoXRayEvent, XoXRayRing, relay_bidirectional};
use xo_proto::{XoDialContext, XoNetwork, XoOutbound, XoStageTiming, XoTargetAddr, XoUdpRelay};
use xo_router::{XoNoopTraceSink, XoPacketContext, XoRuleTargetResolved, evaluate};

use crate::tcp_stream::XoTunTcpStream;
use crate::udp_nat::{
    build_dns_response_packet, build_empty_noerror_dns_response, parse_dns_query_packet,
};

/// Routing decision resolved for one TUN flow.
pub struct XoTunRouteDecision {
    /// Concrete outbound connector selected.
    pub outbound: Arc<dyn XoOutbound>,
    /// Effective target address (with Fake-IP reversed to real domain if applicable).
    pub target: XoTargetAddr,
    /// Snapshot `compile_gen` that produced this decision.
    pub compile_gen: u64,
    /// Matched rule ID inside `compile_gen`.
    pub rule_id: Option<u32>,
    /// Action label (`"DIRECT"`, `"PROXY"`, `"REJECT"`, `"GROUP"`).
    pub action: String,
    /// Whether the flow was rejected by policy.
    pub is_reject: bool,
    /// Evaluation duration in microseconds.
    pub t_route_us: u64,
    /// Number of lazy DNS queries triggered by `evaluate()`.
    pub dns_queries: usize,
}

/// Shared runtime bridge passed into `XoTunRunner`.
pub struct XoTunRouterBridge {
    snapshot: Arc<ArcSwap<XoRuntimeSnapshot>>,
    xray: Arc<XoXRayRing>,
    stats: Arc<XoStatsAggregator>,
    platform: XoPlatform,
    idle_timeout: Duration,
    enable_fake_ip_dns: bool,
}

impl XoTunRouterBridge {
    /// Construct a bridge wired to a live `ArcSwap<XoRuntimeSnapshot>`.
    #[must_use]
    pub fn new(
        snapshot: Arc<ArcSwap<XoRuntimeSnapshot>>,
        xray: Arc<XoXRayRing>,
        stats: Arc<XoStatsAggregator>,
        platform: XoPlatform,
        idle_timeout: Duration,
        enable_fake_ip_dns: bool,
    ) -> Self {
        Self {
            snapshot,
            xray,
            stats,
            platform,
            idle_timeout,
            enable_fake_ip_dns,
        }
    }

    /// Resolve an outbound using the active snapshot (called **once** per flow).
    #[must_use]
    pub fn select_route(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        network: &str,
    ) -> (Arc<XoRuntimeSnapshot>, XoTunRouteDecision) {
        self.select_route_with_sniff(src, dst, network, None)
    }

    /// Resolve an outbound using the active snapshot, optionally applying a sniffed
    /// TLS SNI / HTTP `Host` domain when `dst` is a raw IP (not already reverse-mapped from Fake-IP).
    #[must_use]
    pub fn select_route_with_sniff(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        network: &str,
        sniffed_domain: Option<&str>,
    ) -> (Arc<XoRuntimeSnapshot>, XoTunRouteDecision) {
        let t_start = Instant::now();
        let snap = self.snapshot.load_full();

        let mut dst_ip = Some(dst.ip());
        let mut effective_host = dst.ip().to_string();
        let mut target = XoTargetAddr::from_socket_addr(dst);

        if let Some(real_domain) = snap.dns.fake_ip().lookup_domain(dst.ip()) {
            effective_host = real_domain.clone();
            target = XoTargetAddr::Domain(real_domain, dst.port());
            dst_ip = None;
        } else if let Some(domain) = sniffed_domain {
            if !domain.is_empty() {
                effective_host = domain.to_owned();
                target = XoTargetAddr::Domain(domain.to_owned(), dst.port());
            }
        }

        match snap.run_mode {
            XoRunMode::Direct => {
                return (
                    Arc::clone(&snap),
                    XoTunRouteDecision {
                        outbound: Arc::clone(&snap.direct),
                        target,
                        compile_gen: snap.compile_gen,
                        rule_id: None,
                        action: "DIRECT".into(),
                        is_reject: false,
                        t_route_us: t_start.elapsed().as_micros() as u64,
                        dns_queries: 0,
                    },
                );
            }
            XoRunMode::Global => {
                let (ob, action) = if xo_proto::is_private_or_loopback_host(&effective_host) {
                    (Arc::clone(&snap.direct), "DIRECT")
                } else {
                    (Arc::clone(&snap.default_proxy), "PROXY")
                };
                return (
                    Arc::clone(&snap),
                    XoTunRouteDecision {
                        outbound: ob,
                        target,
                        compile_gen: snap.compile_gen,
                        rule_id: None,
                        action: action.into(),
                        is_reject: false,
                        t_route_us: t_start.elapsed().as_micros() as u64,
                        dns_queries: 0,
                    },
                );
            }
            XoRunMode::Rule => {}
        }

        let ctx = XoPacketContext {
            host: Some(effective_host),
            dst_ip,
            dst_port: dst.port(),
            src_ip: Some(src.ip()),
            src_port: Some(src.port()),
            network: network.to_owned(),
            protocol: None,
            platform: self.platform,
            process_name: None,
            process_path: None,
            user_agent: None,
            url: None,
        };
        let rt_handle = tokio::runtime::Handle::current();
        let mut oracle = XoLiveDnsOracle::new(Arc::clone(&snap.dns), rt_handle);
        let mut trace = XoNoopTraceSink;
        let dec = evaluate(&snap.rules, &ctx, &mut oracle, &mut trace);
        let t_route_us = t_start.elapsed().as_micros() as u64;

        let (outbound, action, is_reject) = match dec.target {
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

        (
            Arc::clone(&snap),
            XoTunRouteDecision {
                outbound,
                target,
                compile_gen: snap.compile_gen,
                rule_id: dec.matched_rule_id,
                action,
                is_reject,
                t_route_us,
                dns_queries: dec.dns_queries,
            },
        )
    }

    /// Handle one accepted transparent TCP connection end-to-end.
    ///
    /// For raw IP targets (not already resolved via Fake-IP), performs a bounded
    /// initial prefix read and runs `sniff_prefix()` (TLS ClientHello SNI / HTTP Host)
    /// so domain routing rules apply even on direct-IP traffic, then replays the
    /// buffered bytes losslessly via `XoPrefixedStream`.
    pub async fn handle_tcp_stream(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        mut stream: XoTunTcpStream,
    ) {
        let start = Instant::now();
        let snap_peek = self.snapshot.load();
        let is_fake_ip = snap_peek.dns.fake_ip().lookup_domain(dst.ip()).is_some();

        let mut sniff_prefix_buf = Vec::new();
        let mut sniffed_domain: Option<String> = None;
        if !is_fake_ip {
            let mut peek = vec![0u8; 2048];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(120), stream.read(&mut peek)).await
                && n > 0
            {
                peek.truncate(n);
                if let Some(res) = sniff_prefix(&peek, &[]) {
                    sniffed_domain = Some(res.domain);
                }
                sniff_prefix_buf = peek;
            }
        }
        let was_sniffed = sniffed_domain.is_some();

        let (snap, dec) =
            self.select_route_with_sniff(src, dst, "tcp", sniffed_domain.as_deref());
        let event_id = self.xray.next_event_id();
        let domain = dec.target.host_string();

        if dec.is_reject {
            drop(stream);
            self.stats
                .record("tcp", &domain, dec.outbound.label(), &dec.action, &dec.action, 0, 0, true);
            self.xray.push(XoXRayEvent {
                event_id,
                compile_gen: dec.compile_gen,
                rule_id: dec.rule_id,
                inbound_proto: "tun-tcp".into(),
                target_display: dec.target.to_string(),
                process_name: None,
                outbound_label: dec.outbound.label().into(),
                action: dec.action,
                sniffed: was_sniffed,
                dns_triggered: dec.dns_queries > 0,
                dns_failed: false,
                t_accept_us: 0,
                t_dns_us: 0,
                t_route_us: dec.t_route_us,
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
            target: dec.target.clone(),
            inbound_source: src,
            network: XoNetwork::Tcp,
            sniffed_domain: sniffed_domain.clone(),
            cancel: snap.generation_cancel.clone(),
            timing: XoStageTiming::default(),
        };
        let remote = match dec.outbound.dial_tcp(&mut dctx).await {
            Ok(s) => s,
            Err(e) => {
                let end_reason = if matches!(e, XoError::RealityFallbackDetected { .. }) {
                    XoEndReason::RealityFallback
                } else {
                    XoEndReason::ErrorCode
                };
                self.xray.push(XoXRayEvent {
                    event_id,
                    compile_gen: dec.compile_gen,
                    rule_id: dec.rule_id,
                    inbound_proto: "tun-tcp".into(),
                    target_display: dec.target.to_string(),
                    process_name: None,
                    outbound_label: dec.outbound.label().into(),
                    action: dec.action,
                    sniffed: was_sniffed,
                    dns_triggered: dec.dns_queries > 0,
                    dns_failed: false,
                    t_accept_us: 0,
                    t_dns_us: 0,
                    t_route_us: dec.t_route_us,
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

        let client_stream = XoPrefixedStream::new(stream, sniff_prefix_buf);
        let relay = relay_bidirectional(
            client_stream,
            remote,
            snap.generation_cancel.clone(),
            self.idle_timeout,
        )
        .await;

        self.stats.record(
            "tcp",
            &domain,
            dec.outbound.label(),
            &dec.action,
            &dec.action,
            relay.bytes_up,
            relay.bytes_down,
            false,
        );
        self.xray.push(XoXRayEvent {
            event_id,
            compile_gen: dec.compile_gen,
            rule_id: dec.rule_id,
            inbound_proto: "tun-tcp".into(),
            target_display: dec.target.to_string(),
            process_name: None,
            outbound_label: dec.outbound.label().into(),
            action: dec.action,
            sniffed: was_sniffed,
            dns_triggered: dec.dns_queries > 0,
            dns_failed: false,
            t_accept_us: 0,
            t_dns_us: 0,
            t_route_us: dec.t_route_us,
            t_handshake_us,
            t_ttfb_us: relay.t_ttfb_us,
            t_end_us: start.elapsed().as_micros() as u64,
            bytes_up: relay.bytes_up,
            bytes_down: relay.bytes_down,
            end_reason: relay.end_reason,
        });
    }

    /// Dial an outbound `XoUdpRelay` for a new `XoUdpNatTable` Full-Cone mapping.
    pub async fn dial_udp_relay(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Result<Arc<dyn XoUdpRelay>, XoError> {
        let (snap, dec) = self.select_route(src, dst, "udp");
        if dec.is_reject {
            return Err(XoError::TransportError("udp flow rejected by policy".into()));
        }
        let mut dctx = XoDialContext {
            target: dec.target,
            inbound_source: src,
            network: XoNetwork::Udp,
            sniffed_domain: None,
            cancel: snap.generation_cancel.clone(),
            timing: XoStageTiming::default(),
        };
        let relay = dec.outbound.dial_udp(&mut dctx).await?;
        Ok(Arc::from(relay))
    }

    /// Resolve a Fake-IP destination back to its real `XoTargetAddr::Domain` for UDP NAT.
    #[must_use]
    pub fn resolve_fake_ip_target(&self, dst: SocketAddr) -> Option<XoTargetAddr> {
        let snap = self.snapshot.load();
        snap.dns
            .fake_ip()
            .lookup_domain(dst.ip())
            .map(|dom| XoTargetAddr::Domain(dom, dst.port()))
    }

    /// Fast-path intercept for UDP port 53 DNS packets.
    ///
    /// Returns `Ok(Some(response_dns_bytes))` when answered directly via `xo-dns`
    /// (Fake-IP allocation, instant empty `NOERROR` for `AAAA` without Fake-IPv6
    /// and for iOS `HTTPS`/type-65 / `SVCB` queries, or live resolution).
    pub async fn try_handle_dns_query(&self, payload: &[u8]) -> Result<Option<Vec<u8>>, XoError> {
        let Some((tx_id, domain, qtype)) = parse_dns_query_packet(payload) else {
            return Ok(build_empty_noerror_dns_response(payload));
        };
        let snap = self.snapshot.load_full();
        if self.enable_fake_ip_dns {
            match qtype {
                xo_dns::XoQueryType::A => {
                    if let Some(ip) = snap.dns.fake_ip().allocate_v4(&domain)? {
                        let pkt = build_dns_response_packet(
                            tx_id,
                            &domain,
                            qtype,
                            &[std::net::IpAddr::V4(ip)],
                            1,
                        )?;
                        return Ok(Some(pkt));
                    }
                }
                xo_dns::XoQueryType::Aaaa => {
                    if let Some(ip) = snap.dns.fake_ip().allocate_v6(&domain)? {
                        let pkt = build_dns_response_packet(
                            tx_id,
                            &domain,
                            qtype,
                            &[std::net::IpAddr::V6(ip)],
                            1,
                        )?;
                        return Ok(Some(pkt));
                    }
                    // No Fake-IPv6 pool configured: return immediate empty NOERROR so iOS
                    // Happy Eyeballs instantly uses the Fake-IPv4 A record without leaking
                    // AAAA queries to local ISP DNS or stalling YouTube/Safari!
                    let pkt = build_dns_response_packet(tx_id, &domain, qtype, &[], 1)?;
                    return Ok(Some(pkt));
                }
            }
        }
        let answer = snap.dns.resolve(&domain, qtype).await?;
        let pkt = build_dns_response_packet(tx_id, &domain, qtype, &answer.ips, 60)?;
        Ok(Some(pkt))
    }
}
