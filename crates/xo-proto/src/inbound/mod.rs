//! Inbound protocol handlers (`SOCKS5` TCP/UDP and `HTTP/1.1` proxy + `CONNECT`).

pub mod http;
pub mod socks5;

pub use http::{XoHttpInboundResult, accept_http};
pub use socks5::{
    XoSocks5InboundRequest, XoSocks5UdpPacket, accept_socks5, decode_socks5_udp_packet,
    encode_socks5_udp_packet, send_socks5_reply,
};
