//! Configuration and validation helpers for the platform-agnostic L3 TUN data plane.

use std::net::{Ipv4Addr, Ipv6Addr};

use xo_core::{
    TUN_MAX_TCP_CONNS, TUN_MAX_UDP_SESSIONS, TUN_POOL_MAX_BUFFERS, TUN_TCP_RX_BUF_BYTES,
    TUN_TCP_TX_BUF_BYTES, XoError,
};

/// Minimum allowed IPv4 MTU (RFC 791).
pub const TUN_MIN_MTU_V4: usize = 576;
/// Minimum allowed IPv6 MTU (RFC 8200).
pub const TUN_MIN_MTU_V6: usize = 1_280;
/// Maximum supported MTU (jumbo frames).
pub const TUN_MAX_MTU: usize = 9_216;
/// Default TUN MTU tuned for encrypted overlay headroom.
pub const TUN_DEFAULT_MTU: usize = 1_420;

/// Wintun minimum ring capacity (128 KiB per Wintun specification).
pub const WINTUN_MIN_RING_CAPACITY: u32 = 0x20_000;
/// Wintun maximum ring capacity (64 MiB per Wintun specification).
pub const WINTUN_MAX_RING_CAPACITY: u32 = 0x400_0000;

/// Runtime configuration for `XoTunRunner`, `XoSmoltcpStack`, and `XoUdpNatTable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoTunConfig {
    /// Interface MTU in bytes (`576..=9216`, or `1280..=9216` when IPv6 is enabled).
    pub mtu: usize,
    /// Virtual TUN IPv4 address.
    pub ipv4_addr: Ipv4Addr,
    /// Optional virtual TUN IPv6 address.
    pub ipv6_addr: Option<Ipv6Addr>,
    /// Enable IPv6 L3 forwarding inside the stack.
    pub enable_ipv6: bool,
    /// Maximum pre-allocated packet buffers retained in `XoPacketPool`.
    pub pool_max_buffers: usize,
    /// Maximum concurrent TCP sessions in `XoTcpStack`.
    pub max_tcp_conns: usize,
    /// Per-TCP-connection receive ring buffer size in bytes.
    pub tcp_rx_buf_bytes: usize,
    /// Per-TCP-connection transmit ring buffer size in bytes.
    pub tcp_tx_buf_bytes: usize,
    /// Maximum concurrent UDP sessions in `XoUdpNatTable`.
    pub max_udp_sessions: usize,
    /// Idle timeout for general UDP NAT mappings in seconds (`60..=300` recommended).
    pub udp_idle_timeout_secs: u64,
    /// Idle timeout for short-lived DNS (port 53) transactions in seconds.
    pub udp_dns_idle_timeout_secs: u64,
    /// Enable RFC 4787 hairpinning across active local NAT mappings.
    pub udp_hairpinning: bool,
    /// Send rate-limited ICMP Port Unreachable for dropped/evicted UDP return traffic.
    pub udp_send_icmp_unreach: bool,
    /// Maximum queued packets per batch read/write cycle.
    pub batch_size: usize,
    /// Skip RX checksum verification on trusted local virtual TUN interfaces.
    pub disable_rx_checksum: bool,
    /// Maximum packets processed per tick when sending ICMP Echo Reply.
    pub icmp_rate_limit_per_sec: u32,
}

impl Default for XoTunConfig {
    fn default() -> Self {
        Self {
            mtu: TUN_DEFAULT_MTU,
            ipv4_addr: Ipv4Addr::new(198, 18, 0, 1),
            ipv6_addr: Some(Ipv6Addr::new(0xfd00, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1)),
            enable_ipv6: true,
            pool_max_buffers: TUN_POOL_MAX_BUFFERS,
            max_tcp_conns: TUN_MAX_TCP_CONNS,
            tcp_rx_buf_bytes: TUN_TCP_RX_BUF_BYTES,
            tcp_tx_buf_bytes: TUN_TCP_TX_BUF_BYTES,
            max_udp_sessions: TUN_MAX_UDP_SESSIONS,
            udp_idle_timeout_secs: 90,
            udp_dns_idle_timeout_secs: 15,
            udp_hairpinning: true,
            udp_send_icmp_unreach: true,
            batch_size: 32,
            disable_rx_checksum: true,
            icmp_rate_limit_per_sec: 50,
        }
    }
}

impl XoTunConfig {
    /// Validate configuration invariants before allocating buffers or starting loops.
    pub fn validate(&self) -> Result<(), XoError> {
        let min_mtu = if self.enable_ipv6 {
            TUN_MIN_MTU_V6
        } else {
            TUN_MIN_MTU_V4
        };
        if self.mtu < min_mtu || self.mtu > TUN_MAX_MTU {
            return Err(XoError::TunConfig(format!(
                "mtu {} out of valid range {min_mtu}..={TUN_MAX_MTU}",
                self.mtu
            )));
        }
        if self.pool_max_buffers == 0 {
            return Err(XoError::TunConfig("pool_max_buffers must be >= 1".into()));
        }
        if self.max_tcp_conns == 0 {
            return Err(XoError::TunConfig("max_tcp_conns must be >= 1".into()));
        }
        if self.tcp_rx_buf_bytes < 1024 || self.tcp_tx_buf_bytes < 1024 {
            return Err(XoError::TunConfig(
                "tcp rx/tx buffer sizes must be >= 1024 bytes".into(),
            ));
        }
        if self.max_udp_sessions == 0 {
            return Err(XoError::TunConfig("max_udp_sessions must be >= 1".into()));
        }
        if self.batch_size == 0 {
            return Err(XoError::TunConfig("batch_size must be >= 1".into()));
        }
        if self.udp_idle_timeout_secs == 0 || self.udp_dns_idle_timeout_secs == 0 {
            return Err(XoError::TunConfig("udp idle timeouts must be >= 1s".into()));
        }
        Ok(())
    }

    /// Return a tightened profile suitable for `ios-low-mem` tests or memory-constrained hosts.
    #[must_use]
    pub fn low_mem() -> Self {
        Self {
            mtu: TUN_DEFAULT_MTU,
            pool_max_buffers: 128,
            max_tcp_conns: 256,
            tcp_rx_buf_bytes: 32 * 1024,
            tcp_tx_buf_bytes: 32 * 1024,
            max_udp_sessions: 512,
            udp_idle_timeout_secs: 60,
            udp_dns_idle_timeout_secs: 10,
            batch_size: 16,
            ..Self::default()
        }
    }
}

/// Pure validator for Wintun ring buffer capacity (reused by Phase 4 `xo-helper`).
///
/// Enforces power-of-two sizing within `[WINTUN_MIN_RING_CAPACITY, WINTUN_MAX_RING_CAPACITY]`
/// (`128 KiB ..= 64 MiB`).
pub fn validate_wintun_ring_capacity(bytes: u32) -> Result<u32, XoError> {
    if !(WINTUN_MIN_RING_CAPACITY..=WINTUN_MAX_RING_CAPACITY).contains(&bytes) {
        return Err(XoError::TunConfig(format!(
            "wintun ring capacity {bytes} out of range {WINTUN_MIN_RING_CAPACITY}..={WINTUN_MAX_RING_CAPACITY}"
        )));
    }
    if !bytes.is_power_of_two() {
        return Err(XoError::TunConfig(format!(
            "wintun ring capacity {bytes} must be a power of two"
        )));
    }
    Ok(bytes)
}
