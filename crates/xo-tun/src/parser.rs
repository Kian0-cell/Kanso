//! Panic-free L3/L4 packet parsing and IP/UDP/ICMP/ICMPv6 construction built on
//! `etherparse 0.21.1` (includes `RUSTSEC-2026-0596` IPv6 extension header fix).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use etherparse::{
    IpNumber, Ipv4Header, Ipv4HeaderSlice, Ipv6Header, Ipv6HeaderSlice, PacketBuilder,
    TcpHeaderSlice, UdpHeaderSlice,
};
use xo_core::{TUN_MAX_IPV6_EXT_HEADERS, XoError};

/// Decoded L4 classification produced by `parse_ip_packet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XoL4Packet<'a> {
    /// TCP segment (payload slice intentionally omitted; forwarded raw to `XoTcpStack`).
    Tcp {
        /// Source socket address.
        src: SocketAddr,
        /// Destination socket address.
        dst: SocketAddr,
    },
    /// UDP datagram ready for direct `XoUdpNatTable` dispatch (bypassing `smoltcp`).
    Udp {
        /// Source socket address.
        src: SocketAddr,
        /// Destination socket address.
        dst: SocketAddr,
        /// Raw UDP payload bytes.
        payload: &'a [u8],
    },
    /// ICMPv4 Echo Request.
    Icmpv4EchoRequest {
        /// Source IPv4 address.
        src: Ipv4Addr,
        /// Destination IPv4 address.
        dst: Ipv4Addr,
        /// Echo identifier.
        id: u16,
        /// Echo sequence number.
        seq: u16,
        /// Opaque payload data.
        payload: &'a [u8],
    },
    /// ICMPv6 Echo Request.
    Icmpv6EchoRequest {
        /// Source IPv6 address.
        src: Ipv6Addr,
        /// Destination IPv6 address.
        dst: Ipv6Addr,
        /// Echo identifier.
        id: u16,
        /// Echo sequence number.
        seq: u16,
        /// Opaque payload data.
        payload: &'a [u8],
    },
    /// Non-first or fragmented IP packet (explicitly dropped/ignored to avoid unsafe reassembly).
    Fragmented,
    /// Recognized valid IP packet with an unhandled upper protocol.
    Other {
        /// IP protocol number.
        protocol: u8,
    },
}

/// Parsed IP packet metadata and L4 classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoParsedIp<'a> {
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// IP version (`4` or `6`).
    pub version: u8,
    /// Classified L4 packet.
    pub l4: XoL4Packet<'a>,
}

/// Parse an IPv4 or IPv6 L3 packet with strict bounds and extension-header depth guards.
pub fn parse_ip_packet(raw: &[u8]) -> Result<XoParsedIp<'_>, XoError> {
    let first = *raw
        .first()
        .ok_or_else(|| XoError::TunMalformedPacket("empty ip packet".into()))?;
    match first >> 4 {
        4 => parse_ipv4(raw),
        6 => parse_ipv6(raw),
        v => Err(XoError::TunMalformedPacket(format!(
            "unsupported ip version: {v}"
        ))),
    }
}

fn parse_ipv4(raw: &[u8]) -> Result<XoParsedIp<'_>, XoError> {
    let hdr = Ipv4HeaderSlice::from_slice(raw)
        .map_err(|e| XoError::TunMalformedPacket(format!("ipv4 header: {e}")))?;
    let ihl_bytes = hdr.slice().len();
    let total_len = usize::from(hdr.total_len());
    if total_len < ihl_bytes || total_len > raw.len() {
        return Err(XoError::TunMalformedPacket(format!(
            "ipv4 total_len {total_len} invalid for slice len {} (ihl={ihl_bytes})",
            raw.len()
        )));
    }

    let src_v4 = hdr.source_addr();
    let dst_v4 = hdr.destination_addr();
    let src_ip = IpAddr::V4(src_v4);
    let dst_ip = IpAddr::V4(dst_v4);

    // Reject/flag IPv4 fragments (`MF` or non-zero fragment offset).
    if hdr.more_fragments() || hdr.fragments_offset().value() != 0 {
        return Ok(XoParsedIp {
            src_ip,
            dst_ip,
            version: 4,
            l4: XoL4Packet::Fragmented,
        });
    }

    let payload = raw
        .get(ihl_bytes..total_len)
        .ok_or_else(|| XoError::TunMalformedPacket("ipv4 payload out of bounds".into()))?;
    let proto = hdr.protocol();
    let l4 = parse_l4(proto, src_ip, dst_ip, payload)?;
    Ok(XoParsedIp {
        src_ip,
        dst_ip,
        version: 4,
        l4,
    })
}

fn parse_ipv6(raw: &[u8]) -> Result<XoParsedIp<'_>, XoError> {
    let hdr = Ipv6HeaderSlice::from_slice(raw)
        .map_err(|e| XoError::TunMalformedPacket(format!("ipv6 header: {e}")))?;
    let fixed_len = hdr.slice().len(); // 40 bytes
    let payload_len = usize::from(hdr.payload_length());
    let total_len = fixed_len
        .checked_add(payload_len)
        .ok_or_else(|| XoError::TunMalformedPacket("ipv6 length overflow".into()))?;
    if total_len > raw.len() {
        return Err(XoError::TunMalformedPacket(format!(
            "ipv6 total_len {total_len} exceeds slice len {}",
            raw.len()
        )));
    }

    let src_v6 = hdr.source_addr();
    let dst_v6 = hdr.destination_addr();
    let src_ip = IpAddr::V6(src_v6);
    let dst_ip = IpAddr::V6(dst_v6);

    let mut next = hdr.next_header();
    let mut offset = fixed_len;
    let mut skipped = 0usize;

    loop {
        if !is_ipv6_ext_header(next) {
            break;
        }
        skipped = skipped.saturating_add(1);
        if skipped > TUN_MAX_IPV6_EXT_HEADERS {
            return Err(XoError::TunMalformedPacket(format!(
                "ipv6 extension header depth exceeded {TUN_MAX_IPV6_EXT_HEADERS}"
            )));
        }

        // Fragment header (44) is always 8 bytes.
        if next == IpNumber::IPV6_FRAGMENTATION_HEADER {
            let frag_end = offset
                .checked_add(8)
                .ok_or_else(|| XoError::TunMalformedPacket("ipv6 frag overflow".into()))?;
            if frag_end > total_len {
                return Err(XoError::TunMalformedPacket("truncated ipv6 frag header".into()));
            }
            return Ok(XoParsedIp {
                src_ip,
                dst_ip,
                version: 6,
                l4: XoL4Packet::Fragmented,
            });
        }

        // Standard RFC 8200 extension header: [next_hdr: u8, hdr_ext_len: u8, ...],
        // length = (hdr_ext_len + 1) * 8 (or * 4 + 8 for Authentication Header 51).
        let ext_slice = raw
            .get(offset..total_len)
            .ok_or_else(|| XoError::TunMalformedPacket("ipv6 ext offset out of bounds".into()))?;
        let next_hdr = *ext_slice
            .first()
            .ok_or_else(|| XoError::TunMalformedPacket("truncated ipv6 ext next_hdr".into()))?;
        let len_field = usize::from(
            *ext_slice
                .get(1)
                .ok_or_else(|| XoError::TunMalformedPacket("truncated ipv6 ext len".into()))?,
        );
        let ext_len = if next == IpNumber::AUTHENTICATION_HEADER {
            len_field
                .checked_add(2)
                .and_then(|v| v.checked_mul(4))
                .ok_or_else(|| XoError::TunMalformedPacket("ipv6 ah len overflow".into()))?
        } else {
            len_field
                .checked_add(1)
                .and_then(|v| v.checked_mul(8))
                .ok_or_else(|| XoError::TunMalformedPacket("ipv6 ext len overflow".into()))?
        };
        if ext_len == 0 || ext_len > ext_slice.len() {
            return Err(XoError::TunMalformedPacket(format!(
                "invalid ipv6 ext header len {ext_len} (remaining {})",
                ext_slice.len()
            )));
        }
        next = IpNumber(next_hdr);
        offset = offset
            .checked_add(ext_len)
            .ok_or_else(|| XoError::TunMalformedPacket("ipv6 ext offset overflow".into()))?;
    }

    let payload = raw
        .get(offset..total_len)
        .ok_or_else(|| XoError::TunMalformedPacket("ipv6 payload out of bounds".into()))?;
    let l4 = parse_l4(next, src_ip, dst_ip, payload)?;
    Ok(XoParsedIp {
        src_ip,
        dst_ip,
        version: 6,
        l4,
    })
}

const fn is_ipv6_ext_header(num: IpNumber) -> bool {
    matches!(
        num,
        IpNumber::IPV6_HEADER_HOP_BY_HOP
            | IpNumber::IPV6_ROUTE_HEADER
            | IpNumber::IPV6_FRAGMENTATION_HEADER
            | IpNumber::AUTHENTICATION_HEADER
            | IpNumber::IPV6_DESTINATION_OPTIONS
            | IpNumber::MOBILITY_HEADER
            | IpNumber::HIP
            | IpNumber::SHIM6
    )
}

fn parse_l4<'a>(
    proto: IpNumber,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    payload: &'a [u8],
) -> Result<XoL4Packet<'a>, XoError> {
    if proto == IpNumber::TCP {
        let tcp = TcpHeaderSlice::from_slice(payload)
            .map_err(|e| XoError::TunMalformedPacket(format!("tcp header: {e}")))?;
        return Ok(XoL4Packet::Tcp {
            src: SocketAddr::new(src_ip, tcp.source_port()),
            dst: SocketAddr::new(dst_ip, tcp.destination_port()),
        });
    }
    if proto == IpNumber::UDP {
        let udp = UdpHeaderSlice::from_slice(payload)
            .map_err(|e| XoError::TunMalformedPacket(format!("udp header: {e}")))?;
        let udp_len = usize::from(udp.length());
        if udp_len < 8 || udp_len > payload.len() {
            return Err(XoError::TunMalformedPacket(format!(
                "udp length {udp_len} invalid for payload len {}",
                payload.len()
            )));
        }
        let body = payload
            .get(8..udp_len)
            .ok_or_else(|| XoError::TunMalformedPacket("udp body out of bounds".into()))?;
        return Ok(XoL4Packet::Udp {
            src: SocketAddr::new(src_ip, udp.source_port()),
            dst: SocketAddr::new(dst_ip, udp.destination_port()),
            payload: body,
        });
    }
    if proto == IpNumber::ICMP
        && let (IpAddr::V4(src), IpAddr::V4(dst)) = (src_ip, dst_ip)
        && payload.len() >= 8
        && payload.first() == Some(&8)
        && payload.get(1) == Some(&0)
    {
        let id = u16::from_be_bytes([
            *payload.get(4).unwrap_or(&0),
            *payload.get(5).unwrap_or(&0),
        ]);
        let seq = u16::from_be_bytes([
            *payload.get(6).unwrap_or(&0),
            *payload.get(7).unwrap_or(&0),
        ]);
        let data = payload.get(8..).unwrap_or(&[]);
        return Ok(XoL4Packet::Icmpv4EchoRequest {
            src,
            dst,
            id,
            seq,
            payload: data,
        });
    }
    if proto == IpNumber::IPV6_ICMP
        && let (IpAddr::V6(src), IpAddr::V6(dst)) = (src_ip, dst_ip)
        && payload.len() >= 8
        && payload.first() == Some(&128)
        && payload.get(1) == Some(&0)
    {
        let id = u16::from_be_bytes([
            *payload.get(4).unwrap_or(&0),
            *payload.get(5).unwrap_or(&0),
        ]);
        let seq = u16::from_be_bytes([
            *payload.get(6).unwrap_or(&0),
            *payload.get(7).unwrap_or(&0),
        ]);
        let data = payload.get(8..).unwrap_or(&[]);
        return Ok(XoL4Packet::Icmpv6EchoRequest {
            src,
            dst,
            id,
            seq,
            payload: data,
        });
    }
    Ok(XoL4Packet::Other { protocol: proto.0 })
}

/// Build an IPv4 or IPv6 UDP packet with full RFC 1071 checksums.
pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(64usize.saturating_add(payload.len()));
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
                .udp(s.port(), d.port())
                .write(&mut out, payload)
                .map_err(|e| XoError::TunMalformedPacket(format!("build ipv4 udp: {e}")))?;
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64)
                .udp(s.port(), d.port())
                .write(&mut out, payload)
                .map_err(|e| XoError::TunMalformedPacket(format!("build ipv6 udp: {e}")))?;
        }
        _ => {
            return Err(XoError::TunMalformedPacket(
                "mismatched src/dst IP family when building UDP packet".into(),
            ));
        }
    }
    Ok(out)
}

/// Build an ICMPv4 Echo Reply packet.
pub fn build_icmpv4_echo_reply(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(28usize.saturating_add(payload.len()));
    PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
        .icmpv4_echo_reply(id, seq)
        .write(&mut out, payload)
        .map_err(|e| XoError::TunMalformedPacket(format!("build icmpv4 echo reply: {e}")))?;
    Ok(out)
}

/// Build an ICMPv6 Echo Reply packet with pseudo-header checksum.
pub fn build_icmpv6_echo_reply(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(48usize.saturating_add(payload.len()));
    PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
        .icmpv6_echo_reply(id, seq)
        .write(&mut out, payload)
        .map_err(|e| XoError::TunMalformedPacket(format!("build icmpv6 echo reply: {e}")))?;
    Ok(out)
}

/// Build an ICMPv4 Destination Unreachable (Port Unreachable, code 3) for UDP teardown.
pub fn build_icmpv4_port_unreachable(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    offending_pkt: &[u8],
) -> Result<Vec<u8>, XoError> {
    // RFC 792: include original IP header + first 8 bytes of payload.
    let quote_len = offending_pkt.len().min(28);
    let quote = offending_pkt.get(..quote_len).unwrap_or(&[]);
    let mut icmp = Vec::with_capacity(8usize.saturating_add(quote.len()));
    icmp.push(3); // Type: Destination Unreachable
    icmp.push(3); // Code: Port Unreachable
    icmp.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    icmp.extend_from_slice(&0u32.to_be_bytes()); // unused
    icmp.extend_from_slice(quote);
    let csum = internet_checksum(&icmp, 0);
    if let Some(slot) = icmp.get_mut(2..4) {
        slot.copy_from_slice(&csum.to_be_bytes());
    }
    let ip_hdr = Ipv4Header::new(
        icmp.len() as u16,
        64,
        IpNumber::ICMP,
        src.octets(),
        dst.octets(),
    )
    .map_err(|e| XoError::TunMalformedPacket(format!("build icmpv4 unreach ip hdr: {e}")))?;
    let mut out = Vec::with_capacity(20usize.saturating_add(icmp.len()));
    ip_hdr
        .write(&mut out)
        .map_err(|e| XoError::TunMalformedPacket(format!("write icmpv4 unreach ip hdr: {e}")))?;
    out.extend_from_slice(&icmp);
    Ok(out)
}

/// Build an ICMPv4 Fragmentation Needed (type 3, code 4) for Path MTU discovery.
pub fn build_icmpv4_frag_needed(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    next_hop_mtu: u16,
    offending_pkt: &[u8],
) -> Result<Vec<u8>, XoError> {
    let quote_len = offending_pkt.len().min(28);
    let quote = offending_pkt.get(..quote_len).unwrap_or(&[]);
    let mut icmp = Vec::with_capacity(8usize.saturating_add(quote.len()));
    icmp.push(3); // Type: Destination Unreachable
    icmp.push(4); // Code: Fragmentation Needed
    icmp.extend_from_slice(&0u16.to_be_bytes());
    icmp.extend_from_slice(&0u16.to_be_bytes()); // unused
    icmp.extend_from_slice(&next_hop_mtu.to_be_bytes());
    icmp.extend_from_slice(quote);
    let csum = internet_checksum(&icmp, 0);
    if let Some(slot) = icmp.get_mut(2..4) {
        slot.copy_from_slice(&csum.to_be_bytes());
    }
    let ip_hdr = Ipv4Header::new(
        icmp.len() as u16,
        64,
        IpNumber::ICMP,
        src.octets(),
        dst.octets(),
    )
    .map_err(|e| XoError::TunMalformedPacket(format!("build icmpv4 ptb ip hdr: {e}")))?;
    let mut out = Vec::with_capacity(20usize.saturating_add(icmp.len()));
    ip_hdr
        .write(&mut out)
        .map_err(|e| XoError::TunMalformedPacket(format!("write icmpv4 ptb ip hdr: {e}")))?;
    out.extend_from_slice(&icmp);
    Ok(out)
}

/// Build an ICMPv6 Packet Too Big (type 2, code 0) for IPv6 Path MTU discovery.
pub fn build_icmpv6_packet_too_big(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    mtu: u32,
    offending_pkt: &[u8],
) -> Result<Vec<u8>, XoError> {
    // Keep total packet strictly <= 1280 bytes (RFC 4443).
    let quote_len = offending_pkt.len().min(1_232);
    let quote = offending_pkt.get(..quote_len).unwrap_or(&[]);
    let mut icmp = Vec::with_capacity(8usize.saturating_add(quote.len()));
    icmp.push(2); // Packet Too Big
    icmp.push(0);
    icmp.extend_from_slice(&0u16.to_be_bytes());
    icmp.extend_from_slice(&mtu.to_be_bytes());
    icmp.extend_from_slice(quote);

    let pseudo = ipv6_pseudo_sum(src, dst, icmp.len() as u32, IpNumber::IPV6_ICMP.0);
    let csum = internet_checksum(&icmp, pseudo);
    if let Some(slot) = icmp.get_mut(2..4) {
        slot.copy_from_slice(&csum.to_be_bytes());
    }
    let ip_hdr = Ipv6Header {
        traffic_class: 0,
        flow_label: etherparse::Ipv6FlowLabel::ZERO,
        payload_length: icmp.len() as u16,
        next_header: IpNumber::IPV6_ICMP,
        hop_limit: 64,
        source: src.octets(),
        destination: dst.octets(),
    };
    let mut out = Vec::with_capacity(40usize.saturating_add(icmp.len()));
    ip_hdr
        .write(&mut out)
        .map_err(|e| XoError::TunMalformedPacket(format!("write icmpv6 ptb ip hdr: {e}")))?;
    out.extend_from_slice(&icmp);
    Ok(out)
}

fn ipv6_pseudo_sum(src: Ipv6Addr, dst: Ipv6Addr, len: u32, next_hdr: u8) -> u32 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks_exact(2) {
        let w = u16::from_be_bytes([
            *chunk.first().unwrap_or(&0),
            *chunk.get(1).unwrap_or(&0),
        ]);
        sum = sum.wrapping_add(u32::from(w));
    }
    for chunk in dst.octets().chunks_exact(2) {
        let w = u16::from_be_bytes([
            *chunk.first().unwrap_or(&0),
            *chunk.get(1).unwrap_or(&0),
        ]);
        sum = sum.wrapping_add(u32::from(w));
    }
    sum = sum.wrapping_add(len >> 16);
    sum = sum.wrapping_add(len & 0xffff);
    sum = sum.wrapping_add(u32::from(next_hdr));
    sum
}

/// RFC 1071 one's-complement checksum.
fn internet_checksum(data: &[u8], initial_sum: u32) -> u16 {
    let mut sum = initial_sum;
    let mut iter = data.chunks_exact(2);
    for pair in &mut iter {
        let w = u16::from_be_bytes([
            *pair.first().unwrap_or(&0),
            *pair.get(1).unwrap_or(&0),
        ]);
        sum = sum.wrapping_add(u32::from(w));
    }
    if let Some(&rem) = iter.remainder().first() {
        sum = sum.wrapping_add(u32::from(rem) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}
