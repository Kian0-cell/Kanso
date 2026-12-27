//! Direct RFC 4787 Full-Cone UDP NAT table completely bypassing `smoltcp`.
//!
//! - **EIM (Endpoint-Independent Mapping)**: keyed strictly by `(src_ip, src_port)`.
//!   Packets from the same local socket to different destinations reuse the same
//!   session and outbound `XoUdpRelay`.
//! - **EIF (Endpoint-Independent Filtering)**: replies arriving on the session's
//!   `XoUdpRelay` from *any* `(remote_ip, remote_port)` are returned verbatim to
//!   `(src_ip, src_port)`.
//! - **Hairpinning** (optional): routes datagrams addressed to another active local
//!   mapping internally without leaving the device.
//! - **DNS-53 Fast Path**: intercepts UDP port 53 queries directly into `xo-dns`
//!   (Fake-IP or real lookup) with a short idle timeout.
//! - **Pressure Eviction**: `evict_pressure()` drops single-packet/low-value sessions
//!   first, then oldest idle sessions.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;
use tokio::sync::mpsc;
use tracing::{debug, trace};
use xo_core::XoError;
use xo_dns::wire::{XoDnsRecord, XoQueryType, encode_response};
use xo_proto::{XoTargetAddr, XoUdpRelay};

use crate::config::XoTunConfig;
use crate::parser::build_udp_packet;
use crate::pool::XoPacketBuf;

/// RFC 4787 EIM mapping key: strictly `(src_ip, src_port)` — **never** includes destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XoUdpNatKey {
    /// Local client source IP.
    pub src_ip: IpAddr,
    /// Local client source port.
    pub src_port: u16,
}

impl XoUdpNatKey {
    /// Build a mapping key from a source `SocketAddr`.
    #[must_use]
    pub const fn from_src(src: SocketAddr) -> Self {
        Self {
            src_ip: src.ip(),
            src_port: src.port(),
        }
    }

    /// Convert back to `SocketAddr`.
    #[must_use]
    pub const fn to_socket_addr(self) -> SocketAddr {
        SocketAddr::new(self.src_ip, self.src_port)
    }
}

/// Metadata tracked for every active NAT session.
struct NatSession {
    relay: Arc<dyn XoUdpRelay>,
    created_at: Instant,
    last_active: Instant,
    packets_sent: u64,
    packets_recv: u64,
    bytes_up: u64,
    bytes_down: u64,
    is_dns_short: bool,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for NatSession {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

/// Telemetry counters for `XoUdpNatTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XoUdpNatStats {
    /// Current live NAT session count.
    pub active_sessions: usize,
    /// Total sessions created since startup.
    pub created_total: u64,
    /// Total sessions evicted due to idle timeout.
    pub expired_total: u64,
    /// Total sessions evicted by capacity or `evict_pressure()`.
    pub evicted_total: u64,
    /// Total packets hairpinned locally.
    pub hairpinned_total: u64,
    /// Total packets handled by the DNS-53 fast path.
    pub dns_intercepted_total: u64,
    /// Total return packets delivered (including EIF packets from unseen remotes).
    pub return_packets_total: u64,
}

/// Return packet queued from a session reader task back to the TUN egress loop.
#[derive(Debug)]
pub struct XoUdpReturnPacket {
    /// Original NAT key that owns this return packet.
    pub key: XoUdpNatKey,
    /// Actual remote sender address (preserved verbatim for EIF).
    pub remote_src: SocketAddr,
    /// Raw UDP payload bytes.
    pub payload: Vec<u8>,
}

/// Direct RFC 4787 Full-Cone NAT table managing `XoUdpRelay` sessions and LRU eviction.
pub struct XoUdpNatTable {
    config: XoTunConfig,
    sessions: LruCache<XoUdpNatKey, NatSession>,
    return_tx: mpsc::Sender<XoUdpReturnPacket>,
    return_rx: mpsc::Receiver<XoUdpReturnPacket>,
    stats: XoUdpNatStats,
    /// Recent hairpinned/evicted keys allowed to trigger optional ICMP Port Unreachable.
    recently_evicted: LruCache<XoUdpNatKey, Instant>,
}

impl XoUdpNatTable {
    /// Create a bounded Full-Cone NAT table matching `config.max_udp_sessions`.
    #[must_use]
    pub fn new(config: XoTunConfig) -> Self {
        let cap = NonZeroUsize::new(config.max_udp_sessions.max(1)).unwrap_or(NonZeroUsize::MIN);
        let evict_cap = NonZeroUsize::new(256).unwrap_or(NonZeroUsize::MIN);
        let (return_tx, return_rx) = mpsc::channel(cap.get().saturating_mul(2).clamp(64, 4_096));
        Self {
            config,
            sessions: LruCache::new(cap),
            return_tx,
            return_rx,
            stats: XoUdpNatStats::default(),
            recently_evicted: LruCache::new(evict_cap),
        }
    }

    /// Check whether an active mapping exists for `key` (without mutating LRU order).
    #[must_use]
    pub fn contains_key(&self, key: &XoUdpNatKey) -> bool {
        self.sessions.contains(key)
    }

    /// Current active session count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Whether the NAT table has zero active sessions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Snapshot current NAT statistics.
    #[must_use]
    pub fn stats(&self) -> XoUdpNatStats {
        let mut s = self.stats;
        s.active_sessions = self.sessions.len();
        s
    }

    /// Check if `key` was recently evicted (for rate-limited ICMP Port Unreachable feedback).
    #[must_use]
    pub fn was_recently_evicted(&self, key: &XoUdpNatKey) -> bool {
        self.recently_evicted.peek(key).is_some()
    }

    /// Forward an outbound UDP packet through the Full-Cone table with an optional
    /// resolved `target_override` (e.g., real domain reverse-mapped from Fake-IP).
    pub async fn send_packet_with_target<F, Fut>(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        target_override: Option<XoTargetAddr>,
        payload: &[u8],
        create_relay: F,
    ) -> Result<Option<XoPacketBuf>, XoError>
    where
        F: FnOnce(XoUdpNatKey, SocketAddr) -> Fut,
        Fut: std::future::Future<Output = Result<Arc<dyn XoUdpRelay>, XoError>>,
    {
        let now = Instant::now();
        self.sweep_expired(now);

        let src_key = XoUdpNatKey::from_src(src);

        // Optional RFC 4787 REQ-9 hairpinning between two active local mappings.
        if self.config.udp_hairpinning {
            let dst_key = XoUdpNatKey::from_src(dst);
            if dst_key != src_key && self.sessions.contains(&dst_key) {
                let raw = build_udp_packet(src, dst, payload)?;
                self.stats.hairpinned_total = self.stats.hairpinned_total.saturating_add(1);
                self.stats.return_packets_total = self.stats.return_packets_total.saturating_add(1);
                if let Some(sess) = self.sessions.get_mut(&src_key) {
                    sess.last_active = now;
                    sess.packets_sent = sess.packets_sent.saturating_add(1);
                    sess.bytes_up = sess.bytes_up.saturating_add(payload.len() as u64);
                }
                if let Some(sess) = self.sessions.get_mut(&dst_key) {
                    sess.last_active = now;
                    sess.packets_recv = sess.packets_recv.saturating_add(1);
                    sess.bytes_down = sess.bytes_down.saturating_add(payload.len() as u64);
                }
                return Ok(Some(XoPacketBuf::from_vec(raw)));
            }
        }

        let is_fake_target = target_override.is_some();
        let target = target_override.unwrap_or_else(|| XoTargetAddr::from_socket_addr(dst));

        // Reuse existing EIM mapping if present.
        if let Some(sess) = self.sessions.get_mut(&src_key) {
            let relay = Arc::clone(&sess.relay);
            sess.last_active = now;
            sess.packets_sent = sess.packets_sent.saturating_add(1);
            sess.bytes_up = sess.bytes_up.saturating_add(payload.len() as u64);
            relay.send_to(payload, &target).await?;
            return Ok(None);
        }

        // Enforce capacity before inserting a new session (evict lowest-value / oldest).
        if self.sessions.len() >= self.config.max_udp_sessions {
            let _ = self.evict_pressure(1);
        }

        let relay = create_relay(src_key, dst).await?;
        let tx = self.return_tx.clone();
        let reader_relay = Arc::clone(&relay);
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                match reader_relay.recv_from(&mut buf).await {
                    Ok((n, remote_target)) => {
                        // When the client addressed a Fake-IP, rewrite the return packet's
                        // source IP back to that Fake-IP so the OS UDP socket accepts it.
                        let remote_src = if is_fake_target {
                            dst
                        } else if let Some(sa) = remote_target.as_socket_addr() {
                            sa
                        } else {
                            dst
                        };
                        let Some(slice) = buf.get(..n) else {
                            continue;
                        };
                        let pkt = XoUdpReturnPacket {
                            key: src_key,
                            remote_src,
                            payload: slice.to_vec(),
                        };
                        if tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        trace!(target: "xo::tun", "udp nat reader stopped: {e}");
                        break;
                    }
                }
            }
        });

        let is_dns_short = dst.port() == 53;
        relay.send_to(payload, &target).await?;

        self.sessions.put(
            src_key,
            NatSession {
                relay,
                created_at: now,
                last_active: now,
                packets_sent: 1,
                packets_recv: 0,
                bytes_up: payload.len() as u64,
                bytes_down: 0,
                is_dns_short,
                reader_task,
            },
        );
        self.stats.created_total = self.stats.created_total.saturating_add(1);
        Ok(None)
    }

    /// Forward an outbound UDP packet through the Full-Cone table.
    pub async fn send_packet<F, Fut>(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        create_relay: F,
    ) -> Result<Option<XoPacketBuf>, XoError>
    where
        F: FnOnce(XoUdpNatKey, SocketAddr) -> Fut,
        Fut: std::future::Future<Output = Result<Arc<dyn XoUdpRelay>, XoError>>,
    {
        self.send_packet_with_target(src, dst, None, payload, create_relay)
            .await
    }

    /// Record a DNS-53 fast-path interception metric.
    pub fn record_dns_intercept(&mut self) {
        self.stats.dns_intercepted_total = self.stats.dns_intercepted_total.saturating_add(1);
    }

    /// Non-blocking drain of return UDP packets into serialized L3 IP packets.
    ///
    /// Strictly honors RFC 4787 **EIF**: any remote `(remote_src)` received on a live
    /// session's relay is delivered to `key.to_socket_addr()` regardless of whether
    /// that remote was previously contacted.
    pub fn drain_returns(&mut self, out: &mut Vec<XoPacketBuf>, max: usize) -> usize {
        let now = Instant::now();
        let limit = max.max(1);
        let mut count = 0usize;
        while count < limit {
            let Ok(ret) = self.return_rx.try_recv() else {
                break;
            };
            if let Some(sess) = self.sessions.get_mut(&ret.key) {
                sess.last_active = now;
                sess.packets_recv = sess.packets_recv.saturating_add(1);
                sess.bytes_down = sess.bytes_down.saturating_add(ret.payload.len() as u64);
                let dst = ret.key.to_socket_addr();
                if let Ok(ip_pkt) = build_udp_packet(ret.remote_src, dst, &ret.payload) {
                    out.push(XoPacketBuf::from_vec(ip_pkt));
                    self.stats.return_packets_total =
                        self.stats.return_packets_total.saturating_add(1);
                    count = count.saturating_add(1);
                }
            } else {
                trace!(
                    target: "xo::tun",
                    "dropped UDP return packet for evicted/expired session"
                );
            }
        }
        count
    }

    /// Async wait for the next return packet (used inside `XoTunRunner` `select!`).
    pub async fn recv_return(&mut self) -> Option<XoPacketBuf> {
        loop {
            let ret = self.return_rx.recv().await?;
            let now = Instant::now();
            if let Some(sess) = self.sessions.get_mut(&ret.key) {
                sess.last_active = now;
                sess.packets_recv = sess.packets_recv.saturating_add(1);
                sess.bytes_down = sess.bytes_down.saturating_add(ret.payload.len() as u64);
                let dst = ret.key.to_socket_addr();
                if let Ok(ip_pkt) = build_udp_packet(ret.remote_src, dst, &ret.payload) {
                    self.stats.return_packets_total =
                        self.stats.return_packets_total.saturating_add(1);
                    return Some(XoPacketBuf::from_vec(ip_pkt));
                }
            }
        }
    }

    /// Evict expired sessions using general (`udp_idle_timeout_secs`) or short DNS timeout.
    pub fn sweep_expired(&mut self, now: Instant) -> usize {
        let general_ttl = Duration::from_secs(self.config.udp_idle_timeout_secs);
        let dns_ttl = Duration::from_secs(self.config.udp_dns_idle_timeout_secs);

        let mut expired = Vec::new();
        for (key, sess) in self.sessions.iter() {
            let ttl = if sess.is_dns_short {
                dns_ttl
            } else {
                general_ttl
            };
            if now.duration_since(sess.last_active) >= ttl {
                expired.push(*key);
            }
        }

        let mut removed = 0usize;
        for key in expired {
            if self.sessions.pop(&key).is_some() {
                self.recently_evicted.put(key, now);
                removed = removed.saturating_add(1);
                self.stats.expired_total = self.stats.expired_total.saturating_add(1);
            }
        }
        removed
    }

    /// Pressure-triggered eviction (called by iOS memory Watchdog near ~36-40 MiB).
    ///
    /// Eviction priority:
    /// 1. Single-packet / low-value short-lived sessions (`is_dns_short` or `packets_sent + packets_recv <= 2`).
    /// 2. Oldest idle sessions (`last_active` ascending).
    pub fn evict_pressure(&mut self, target_drop: usize) -> usize {
        if target_drop == 0 || self.sessions.is_empty() {
            return 0;
        }
        let now = Instant::now();
        let mut candidates: Vec<(XoUdpNatKey, bool, u64, Instant)> = self
            .sessions
            .iter()
            .map(|(k, s)| {
                let total_pkts = s.packets_sent.saturating_add(s.packets_recv);
                let low_value = s.is_dns_short || total_pkts <= 1;
                (*k, low_value, total_pkts, s.last_active)
            })
            .collect();

        // Low-value first, then fewest packets, then oldest last_active.
        candidates.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
        });

        let mut evicted = 0usize;
        for (key, _, _, _) in candidates.into_iter().take(target_drop) {
            if let Some(sess) = self.sessions.pop(&key) {
                let _ = sess.created_at;
                self.recently_evicted.put(key, now);
                evicted = evicted.saturating_add(1);
                self.stats.evicted_total = self.stats.evicted_total.saturating_add(1);
            }
        }
        debug!(target: "xo::tun", evicted, "pressure-evicted UDP NAT sessions");
        evicted
    }
}

/// Decode a minimal single-question RFC 1035 UDP DNS query (`tx_id`, `domain`, `qtype`).
///
/// Rejects malformed headers, compression pointers in question labels, or truncated labels
/// without panicking.
pub fn parse_dns_query_packet(raw: &[u8]) -> Option<(u16, String, XoQueryType)> {
    if raw.len() < 17 {
        return None;
    }
    let tx_id = u16::from_be_bytes([*raw.first()?, *raw.get(1)?]);
    let flags = u16::from_be_bytes([*raw.get(2)?, *raw.get(3)?]);
    // Must be standard query (QR == 0, OPCODE == 0).
    if (flags & 0xf800) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([*raw.get(4)?, *raw.get(5)?]);
    if qdcount == 0 {
        return None;
    }

    let mut offset = 12usize;
    let mut labels = Vec::new();
    let mut total_len = 0usize;
    loop {
        let len_byte = *raw.get(offset)?;
        offset = offset.checked_add(1)?;
        if len_byte == 0 {
            break;
        }
        // Reject compression pointers / reserved label bits in query name.
        if (len_byte & 0xc0) != 0 {
            return None;
        }
        let llen = usize::from(len_byte);
        let end = offset.checked_add(llen)?;
        let label_bytes = raw.get(offset..end)?;
        let label = std::str::from_utf8(label_bytes).ok()?;
        total_len = total_len.checked_add(llen)?.checked_add(1)?;
        if total_len > 255 {
            return None;
        }
        labels.push(label);
        offset = end;
    }
    if labels.is_empty() {
        return None;
    }
    let qtype_num = u16::from_be_bytes([*raw.get(offset)?, *raw.get(offset.checked_add(1)?)?]);
    let qclass = u16::from_be_bytes([
        *raw.get(offset.checked_add(2)?)?,
        *raw.get(offset.checked_add(3)?)?,
    ]);
    if qclass != 1 {
        return None;
    }
    let qtype = match qtype_num {
        1 => XoQueryType::A,
        28 => XoQueryType::Aaaa,
        _ => return None,
    };
    Some((tx_id, labels.join(".").to_ascii_lowercase(), qtype))
}

/// Build a valid RFC 1035 empty `NOERROR` DNS reply echoing the first question
/// verbatim — used for iOS 17+ `HTTPS` (type 65), `SVCB` (type 64), and other
/// non-A/AAAA queries so Apple's `CFNetwork` / YouTube never stalls waiting for
/// Fake-IP DNS timeouts.
pub fn build_empty_noerror_dns_response(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 17 {
        return None;
    }
    let flags = u16::from_be_bytes([*raw.get(2)?, *raw.get(3)?]);
    if (flags & 0xf800) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([*raw.get(4)?, *raw.get(5)?]);
    if qdcount == 0 {
        return None;
    }
    let mut offset = 12usize;
    loop {
        let len_byte = *raw.get(offset)?;
        offset = offset.checked_add(1)?;
        if len_byte == 0 {
            break;
        }
        if (len_byte & 0xc0) != 0 {
            return None;
        }
        offset = offset.checked_add(usize::from(len_byte))?;
        if offset > raw.len() {
            return None;
        }
    }
    let question_end = offset.checked_add(4)?;
    let question_bytes = raw.get(12..question_end)?;

    let mut resp = Vec::with_capacity(12 + question_bytes.len());
    resp.extend_from_slice(raw.get(0..2)?); // tx_id
    // QR=1, OPCODE=0, AA=0, TC=0, RD=preserve, RA=1, RCODE=0 (NOERROR)
    let rd = flags & 0x0100;
    let resp_flags: u16 = 0x8080 | rd;
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(question_bytes);
    Some(resp)
}

/// Encode an RFC 1035 response packet containing resolved IPs (or Fake-IP).
pub fn build_dns_response_packet(
    tx_id: u16,
    domain: &str,
    qtype: XoQueryType,
    ips: &[IpAddr],
    ttl_secs: u32,
) -> Result<Vec<u8>, XoError> {
    let answers: Vec<XoDnsRecord> = ips
        .iter()
        .copied()
        .filter(|ip| matches!((qtype, ip), (XoQueryType::A, IpAddr::V4(_)) | (XoQueryType::Aaaa, IpAddr::V6(_))))
        .map(|ip| XoDnsRecord { ip, ttl_secs })
        .collect();
    encode_response(tx_id, domain, qtype, &answers)
}
