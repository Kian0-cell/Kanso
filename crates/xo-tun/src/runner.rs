//! `XoTunRunner` event loop tying `XoPacketDevice`, `XoTcpStack`, `XoUdpNatTable`,
//! ICMP/ICMPv6 rate-limited replies, and `XoTunRouterBridge` together.
//!
//! Uses event-driven `next_poll_delay_ms()` + `stack.wake_notifier()` instead of
//! busy-polling.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};
use xo_core::XoError;

use crate::config::XoTunConfig;
use crate::device::XoPacketDevice;
use crate::parser::{
    XoL4Packet, build_icmpv4_echo_reply, build_icmpv4_port_unreachable, build_icmpv6_echo_reply,
    build_udp_packet, parse_ip_packet,
};
use crate::pool::XoPacketBuf;
use crate::router_bridge::XoTunRouterBridge;
use crate::tcp_stack::XoTcpStack;
use crate::udp_nat::{XoUdpNatKey, XoUdpNatTable};

/// Runtime statistics snapshot reported by `XoTunRunner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XoTunRunnerStats {
    /// Total L3 packets read from device.
    pub rx_packets: u64,
    /// Total L3 packets written to device.
    pub tx_packets: u64,
    /// Total malformed packets discarded safely.
    pub malformed_packets: u64,
    /// Total fragmented packets skipped.
    pub fragmented_packets: u64,
    /// Total ICMP/ICMPv6 Echo Replies emitted.
    pub icmp_replies: u64,
    /// Total times the runner waited on `next_poll_delay_ms` / events (sanity check).
    pub idle_waits: u64,
}

/// Platform-agnostic L3 TUN data-plane runner.
pub struct XoTunRunner<D: XoPacketDevice, T: XoTcpStack> {
    config: XoTunConfig,
    device: D,
    tcp_stack: T,
    udp_nat: XoUdpNatTable,
    bridge: Arc<XoTunRouterBridge>,
    shutdown: CancellationToken,
    start_instant: Instant,
    pending_tx: VecDeque<XoPacketBuf>,
    icmp_window_start: Instant,
    icmp_sent_in_window: u32,
    stats: XoTunRunnerStats,
}

impl<D: XoPacketDevice, T: XoTcpStack> XoTunRunner<D, T> {
    /// Construct a new `XoTunRunner` ready to drive the provided device and TCP stack.
    pub fn new(
        config: XoTunConfig,
        device: D,
        tcp_stack: T,
        bridge: Arc<XoTunRouterBridge>,
        shutdown: CancellationToken,
    ) -> Result<Self, XoError> {
        config.validate()?;
        let udp_nat = XoUdpNatTable::new(config.clone());
        let now = Instant::now();
        Ok(Self {
            config,
            device,
            tcp_stack,
            udp_nat,
            bridge,
            shutdown,
            start_instant: now,
            pending_tx: VecDeque::new(),
            icmp_window_start: now,
            icmp_sent_in_window: 0,
            stats: XoTunRunnerStats::default(),
        })
    }

    /// Borrow the runner's `XoUdpNatTable` (e.g., for memory-pressure eviction hook).
    pub fn udp_nat_mut(&mut self) -> &mut XoUdpNatTable {
        &mut self.udp_nat
    }

    /// Snapshot current runner telemetry.
    #[must_use]
    pub const fn stats(&self) -> XoTunRunnerStats {
        self.stats
    }

    fn now_ms(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    fn allow_icmp_reply(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.icmp_window_start) >= Duration::from_secs(1) {
            self.icmp_window_start = now;
            self.icmp_sent_in_window = 0;
        }
        if self.icmp_sent_in_window >= self.config.icmp_rate_limit_per_sec {
            return false;
        }
        self.icmp_sent_in_window = self.icmp_sent_in_window.saturating_add(1);
        true
    }

    async fn flush_pending_tx(&mut self) -> Result<(), XoError> {
        if self.pending_tx.is_empty() {
            return Ok(());
        }
        let batch_max = self.config.batch_size.max(1);
        let mut batch = Vec::with_capacity(self.pending_tx.len().min(batch_max));
        while batch.len() < batch_max {
            let Some(pkt) = self.pending_tx.pop_front() else {
                break;
            };
            batch.push(pkt);
        }
        let sent = self.device.send_batch(&batch).await?;
        self.stats.tx_packets = self.stats.tx_packets.saturating_add(sent as u64);
        // Preserve unsent tail in exact order when `send_batch` reports partial write.
        if sent < batch.len() {
            for pkt in batch.into_iter().skip(sent).rev() {
                self.pending_tx.push_front(pkt);
            }
        }
        Ok(())
    }

    fn spawn_accepted_tcp(&mut self) {
        while let Some(accepted) = self.tcp_stack.accept_stream() {
            let bridge = Arc::clone(&self.bridge);
            tokio::spawn(async move {
                bridge
                    .handle_tcp_stream(accepted.src, accepted.dst, accepted.stream)
                    .await;
            });
        }
    }

    async fn handle_inbound_packet(&mut self, pkt: &XoPacketBuf) {
        let parsed = match parse_ip_packet(pkt.as_slice()) {
            Ok(p) => p,
            Err(e) => {
                self.stats.malformed_packets = self.stats.malformed_packets.saturating_add(1);
                trace!(target: "xo::tun", "dropped malformed IP packet: {e}");
                return;
            }
        };

        match parsed.l4 {
            XoL4Packet::Tcp { .. } => {
                let now_ms = self.now_ms();
                if let Err(e) = self.tcp_stack.ingest_ip_packet(pkt.as_slice(), now_ms) {
                    self.stats.malformed_packets = self.stats.malformed_packets.saturating_add(1);
                    debug!(target: "xo::tun", "tcp_stack ingest error: {e}");
                }
                self.spawn_accepted_tcp();
            }
            XoL4Packet::Udp { src, dst, payload } => {
                // DNS port 53 fast path bypasses NAT relay creation.
                if dst.port() == 53 {
                    self.udp_nat.record_dns_intercept();
                    match self.bridge.try_handle_dns_query(payload).await {
                        Ok(Some(resp)) => {
                            if let Ok(ip_pkt) = build_udp_packet(dst, src, &resp) {
                                self.pending_tx.push_back(XoPacketBuf::from_vec(ip_pkt));
                            }
                            return;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            debug!(target: "xo::tun", "dns fast-path failed: {e}");
                        }
                    }
                }

                // Direct Full-Cone UDP NAT (never enters smoltcp).
                // Reverse-map Fake-IP destinations back to their real domain name so
                // QUIC / UDP/443 traffic never dials raw 198.18.x.x on the remote VPS.
                let fake_target = self.bridge.resolve_fake_ip_target(dst);
                let bridge = Arc::clone(&self.bridge);
                match self
                    .udp_nat
                    .send_packet_with_target(
                        src,
                        dst,
                        fake_target,
                        payload,
                        |key: XoUdpNatKey, target: SocketAddr| {
                            let b = Arc::clone(&bridge);
                            async move { b.dial_udp_relay(key.to_socket_addr(), target).await }
                        },
                    )
                    .await
                {
                    Ok(Some(hairpinned)) => {
                        self.pending_tx.push_back(hairpinned);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        debug!(target: "xo::tun", src = %src, dst = %dst, "udp nat send failed: {e}");
                        // Always emit ICMP Port Unreachable on UDP/443 (QUIC) failure so
                        // YouTube/Chrome/Safari immediately fall back to HTTPS/TCP instead of stalling.
                        if (self.config.udp_send_icmp_unreach || dst.port() == 443)
                            && self.allow_icmp_reply()
                            && let (std::net::IpAddr::V4(d_ip), std::net::IpAddr::V4(s_ip)) =
                                (dst.ip(), src.ip())
                            && let Ok(icmp) =
                                build_icmpv4_port_unreachable(d_ip, s_ip, pkt.as_slice())
                        {
                            self.pending_tx.push_back(XoPacketBuf::from_vec(icmp));
                        }
                    }
                }
            }
            XoL4Packet::Icmpv4EchoRequest {
                src,
                dst,
                id,
                seq,
                payload,
            } => {
                if self.allow_icmp_reply()
                    && let Ok(reply) = build_icmpv4_echo_reply(dst, src, id, seq, payload)
                {
                    self.pending_tx.push_back(XoPacketBuf::from_vec(reply));
                    self.stats.icmp_replies = self.stats.icmp_replies.saturating_add(1);
                }
            }
            XoL4Packet::Icmpv6EchoRequest {
                src,
                dst,
                id,
                seq,
                payload,
            } => {
                if self.allow_icmp_reply()
                    && let Ok(reply) = build_icmpv6_echo_reply(dst, src, id, seq, payload)
                {
                    self.pending_tx.push_back(XoPacketBuf::from_vec(reply));
                    self.stats.icmp_replies = self.stats.icmp_replies.saturating_add(1);
                }
            }
            XoL4Packet::Fragmented => {
                self.stats.fragmented_packets = self.stats.fragmented_packets.saturating_add(1);
            }
            XoL4Packet::Other { .. } => {}
        }
    }

    /// Run the event loop until `shutdown` is cancelled or `device.recv_batch` returns `0` (EOF).
    pub async fn run(&mut self) -> Result<XoTunRunnerStats, XoError> {
        let wake = self.tcp_stack.wake_notifier();
        let batch_size = self.config.batch_size.max(1);
        let mut rx_batch = Vec::with_capacity(batch_size);
        let mut egress_batch = Vec::with_capacity(batch_size);
        let mut last_sweep = Instant::now();

        loop {
            // Drain stack egress and NAT returns before sleeping.
            let now_ms = self.now_ms();
            self.tcp_stack.poll_egress(&mut egress_batch, batch_size, now_ms);
            self.pending_tx.extend(egress_batch.drain(..));
            self.udp_nat.drain_returns(&mut egress_batch, batch_size);
            self.pending_tx.extend(egress_batch.drain(..));
            self.spawn_accepted_tcp();

            while !self.pending_tx.is_empty() {
                let before = self.pending_tx.len();
                if let Err(e) = self.flush_pending_tx().await {
                    warn!(target: "xo::tun", "device send_batch failed: {e}");
                    return Ok(self.stats);
                }
                if self.pending_tx.len() >= before {
                    break;
                }
            }

            if last_sweep.elapsed() >= Duration::from_secs(5) {
                let _ = self.udp_nat.sweep_expired(Instant::now());
                last_sweep = Instant::now();
            }

            let delay_opt = self.tcp_stack.next_poll_delay_ms(self.now_ms());
            self.stats.idle_waits = self.stats.idle_waits.saturating_add(1);

            let timer = async {
                match delay_opt {
                    Some(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms.min(5_000))).await;
                    }
                    None => {
                        std::future::pending::<()>().await;
                    }
                }
            };

            tokio::select! {
                () = self.shutdown.cancelled() => {
                    // Best-effort final egress flush on graceful shutdown.
                    let now_ms = self.now_ms();
                    self.tcp_stack.poll_egress(&mut egress_batch, batch_size, now_ms);
                    self.pending_tx.extend(egress_batch.drain(..));
                    let _ = self.flush_pending_tx().await;
                    break;
                }
                () = wake.notified() => {
                    // TCP stream wrote data, drained RX buffer, or requested FIN/RST.
                }
                () = timer => {
                    // smoltcp timer fired (retransmit / TIME-WAIT / keepalive).
                }
                ret = self.udp_nat.recv_return() => {
                    if let Some(pkt) = ret {
                        self.pending_tx.push_back(pkt);
                    }
                }
                res = self.device.recv_batch(&mut rx_batch, batch_size) => {
                    match res {
                        Ok(0) => break,
                        Ok(n) => {
                            self.stats.rx_packets = self.stats.rx_packets.saturating_add(n as u64);
                            for pkt in rx_batch.drain(..) {
                                self.handle_inbound_packet(&pkt).await;
                            }
                        }
                        Err(e) => {
                            warn!(target: "xo::tun", "device recv_batch failed: {e}");
                            return Err(e);
                        }
                    }
                }
            }
        }
        Ok(self.stats)
    }
}
