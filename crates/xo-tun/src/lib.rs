//! `xo-tun` implements the platform-agnostic L3 TUN data plane for **Xo**:
//! pre-allocated packet buffering, `etherparse 0.21.1` safe L3/L4 parsing,
//! replaceable `XoTcpStack` (`smoltcp 0.14.0`), and a direct RFC 4787 Full-Cone
//! `XoUdpNatTable` that completely bypasses `smoltcp`.

pub mod config;
pub mod device;
pub mod parser;
pub mod pool;
pub mod router_bridge;
pub mod runner;
pub mod tcp_stack;
pub mod tcp_stream;
pub mod udp_nat;

pub use config::{
    TUN_DEFAULT_MTU, TUN_MAX_MTU, TUN_MIN_MTU_V4, TUN_MIN_MTU_V6, WINTUN_MAX_RING_CAPACITY,
    WINTUN_MIN_RING_CAPACITY, XoTunConfig, validate_wintun_ring_capacity,
};
pub use device::{XoMemoryTunEndpoint, XoMemoryTunStats, XoPacketDevice, memory_tun_pair};
pub use parser::{
    XoL4Packet, XoParsedIp, build_icmpv4_echo_reply, build_icmpv4_frag_needed,
    build_icmpv4_port_unreachable, build_icmpv6_echo_reply, build_icmpv6_packet_too_big,
    build_udp_packet, parse_ip_packet,
};
pub use pool::{XoPacketBuf, XoPacketPool};
pub use router_bridge::{XoTunRouteDecision, XoTunRouterBridge};
pub use runner::{XoTunRunner, XoTunRunnerStats};
pub use tcp_stack::{
    XoAcceptedTcp, XoIngestOutcome, XoSmoltcpStack, XoTcpStack, XoTcpStackStats,
};
pub use tcp_stream::XoTunTcpStream;
pub use udp_nat::{
    XoUdpNatKey, XoUdpNatStats, XoUdpNatTable, XoUdpReturnPacket, build_dns_response_packet,
    parse_dns_query_packet,
};
