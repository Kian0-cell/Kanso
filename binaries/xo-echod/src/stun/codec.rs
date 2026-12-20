//! Minimal panic-free RFC 5389 / RFC 8489 / RFC 5780 STUN codec.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use xo_core::XoError;

/// Fixed RFC 5389 STUN header length.
pub const STUN_HEADER_LEN: usize = 20;
/// Fixed RFC 5389 magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// Binding Request message type.
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
/// Binding Success Response message type.
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;

// STUN attributes
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_PADDING: u16 = 0x0026;
pub const ATTR_RESPONSE_PORT: u16 = 0x0027;
pub const ATTR_RESPONSE_ORIGIN: u16 = 0x802B;
pub const ATTR_OTHER_ADDRESS: u16 = 0x802C;

/// `CHANGE-REQUEST` bit to change source IP.
pub const CHANGE_IP_BIT: u32 = 0x04;
/// `CHANGE-REQUEST` bit to change source port.
pub const CHANGE_PORT_BIT: u32 = 0x02;

/// Parsed STUN Binding Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoStunRequest {
    pub tx_id: [u8; 12],
    pub change_ip: bool,
    pub change_port: bool,
    pub response_port: Option<u16>,
}

/// Parsed STUN Binding Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoStunResponse {
    pub tx_id: [u8; 12],
    pub xor_mapped: Option<SocketAddr>,
    pub mapped: Option<SocketAddr>,
    pub response_origin: Option<SocketAddr>,
    pub other_address: Option<SocketAddr>,
}

/// Parse an incoming STUN Binding Request safely (strict TLV bounds).
pub fn decode_stun_request(pkt: &[u8]) -> Result<XoStunRequest, XoError> {
    let (msg_type, msg_len, cookie, tx_id) = parse_header(pkt)?;
    if msg_type != STUN_BINDING_REQUEST {
        return Err(XoError::StunProtocol(format!(
            "unexpected STUN msg type: 0x{msg_type:04x}"
        )));
    }
    if cookie != STUN_MAGIC_COOKIE {
        return Err(XoError::StunProtocol("invalid STUN magic cookie".into()));
    }
    let body_end = STUN_HEADER_LEN
        .checked_add(usize::from(msg_len))
        .ok_or_else(|| XoError::StunProtocol("STUN length overflow".into()))?;
    let body = pkt
        .get(STUN_HEADER_LEN..body_end)
        .ok_or_else(|| XoError::StunProtocol("truncated STUN body".into()))?;

    let mut change_ip = false;
    let mut change_port = false;
    let mut response_port = None;

    let mut pos = 0usize;
    while pos < body.len() {
        let attr_type = read_u16(body, pos)?;
        let attr_len = usize::from(read_u16(body, pos.checked_add(2).ok_or_else(trunc)?)?);
        let val_start = pos.checked_add(4).ok_or_else(trunc)?;
        let val_end = val_start.checked_add(attr_len).ok_or_else(trunc)?;
        let val = body.get(val_start..val_end).ok_or_else(trunc)?;

        match attr_type {
            ATTR_CHANGE_REQUEST => {
                if let &[b0, b1, b2, b3] = val {
                    let flags = u32::from_be_bytes([b0, b1, b2, b3]);
                    change_ip = (flags & CHANGE_IP_BIT) != 0;
                    change_port = (flags & CHANGE_PORT_BIT) != 0;
                }
            }
            ATTR_RESPONSE_PORT => {
                if let Some(&[b0, b1]) = val.get(..2) {
                    response_port = Some(u16::from_be_bytes([b0, b1]));
                }
            }
            _ => {}
        }

        // Advance past 4-byte alignment padding.
        let padded = attr_len.next_multiple_of(4);
        pos = val_start.checked_add(padded).ok_or_else(trunc)?;
    }

    Ok(XoStunRequest {
        tx_id,
        change_ip,
        change_port,
        response_port,
    })
}

/// Encode a STUN Binding Request (used by `xo-cli echo-diag` and tests).
#[must_use]
pub fn encode_stun_request(
    tx_id: [u8; 12],
    change_ip: bool,
    change_port: bool,
    response_port: Option<u16>,
) -> Vec<u8> {
    let mut attrs = Vec::new();
    if change_ip || change_port {
        let mut flags = 0u32;
        if change_ip {
            flags |= CHANGE_IP_BIT;
        }
        if change_port {
            flags |= CHANGE_PORT_BIT;
        }
        push_attr(&mut attrs, ATTR_CHANGE_REQUEST, &flags.to_be_bytes());
    }
    if let Some(rp) = response_port {
        let mut v = [0u8; 4];
        v[0] = (rp >> 8) as u8;
        v[1] = (rp & 0xff) as u8;
        push_attr(&mut attrs, ATTR_RESPONSE_PORT, &v);
    }
    build_message(STUN_BINDING_REQUEST, tx_id, &attrs)
}

/// Encode a STUN Binding Success Response with `XOR-MAPPED-ADDRESS`, `MAPPED-ADDRESS`,
/// `RESPONSE-ORIGIN`, and optional `OTHER-ADDRESS` (omitted in `single_ip_partial`!).
#[must_use]
pub fn encode_stun_response(
    tx_id: [u8; 12],
    mapped: SocketAddr,
    origin: SocketAddr,
    other: Option<SocketAddr>,
) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(64);
    let xor_val = encode_xor_addr(mapped, &tx_id);
    push_attr(&mut attrs, ATTR_XOR_MAPPED_ADDRESS, &xor_val);
    let mapped_val = encode_plain_addr(mapped);
    push_attr(&mut attrs, ATTR_MAPPED_ADDRESS, &mapped_val);
    let origin_val = encode_plain_addr(origin);
    push_attr(&mut attrs, ATTR_RESPONSE_ORIGIN, &origin_val);
    if let Some(oa) = other {
        let oa_val = encode_plain_addr(oa);
        push_attr(&mut attrs, ATTR_OTHER_ADDRESS, &oa_val);
    }
    build_message(STUN_BINDING_RESPONSE, tx_id, &attrs)
}

/// Decode a STUN Binding Success Response safely.
pub fn decode_stun_response(pkt: &[u8]) -> Result<XoStunResponse, XoError> {
    let (msg_type, msg_len, cookie, tx_id) = parse_header(pkt)?;
    if msg_type != STUN_BINDING_RESPONSE {
        return Err(XoError::StunProtocol(format!(
            "unexpected STUN response type: 0x{msg_type:04x}"
        )));
    }
    if cookie != STUN_MAGIC_COOKIE {
        return Err(XoError::StunProtocol("invalid STUN magic cookie".into()));
    }
    let body_end = STUN_HEADER_LEN
        .checked_add(usize::from(msg_len))
        .ok_or_else(trunc)?;
    let body = pkt.get(STUN_HEADER_LEN..body_end).ok_or_else(trunc)?;

    let mut xor_mapped = None;
    let mut mapped = None;
    let mut response_origin = None;
    let mut other_address = None;

    let mut pos = 0usize;
    while pos < body.len() {
        let attr_type = read_u16(body, pos)?;
        let attr_len = usize::from(read_u16(body, pos.checked_add(2).ok_or_else(trunc)?)?);
        let val_start = pos.checked_add(4).ok_or_else(trunc)?;
        let val_end = val_start.checked_add(attr_len).ok_or_else(trunc)?;
        let val = body.get(val_start..val_end).ok_or_else(trunc)?;

        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => xor_mapped = decode_xor_addr(val, &tx_id).ok(),
            ATTR_MAPPED_ADDRESS => mapped = decode_plain_addr(val).ok(),
            ATTR_RESPONSE_ORIGIN => response_origin = decode_plain_addr(val).ok(),
            ATTR_OTHER_ADDRESS => other_address = decode_plain_addr(val).ok(),
            _ => {}
        }

        let padded = attr_len.next_multiple_of(4);
        pos = val_start.checked_add(padded).ok_or_else(trunc)?;
    }

    Ok(XoStunResponse {
        tx_id,
        xor_mapped,
        mapped,
        response_origin,
        other_address,
    })
}

fn parse_header(pkt: &[u8]) -> Result<(u16, u16, u32, [u8; 12]), XoError> {
    if pkt.len() < STUN_HEADER_LEN {
        return Err(XoError::StunProtocol("STUN packet < 20 bytes".into()));
    }
    let msg_type = read_u16(pkt, 0)?;
    let msg_len = read_u16(pkt, 2)?;
    if !usize::from(msg_len).is_multiple_of(4) {
        return Err(XoError::StunProtocol("STUN msg_len not multiple of 4".into()));
    }
    let Some(&[c0, c1, c2, c3]) = pkt.get(4..8) else {
        return Err(trunc());
    };
    let cookie = u32::from_be_bytes([c0, c1, c2, c3]);
    let mut tx_id = [0u8; 12];
    if let Some(s) = pkt.get(8..20) {
        tx_id.copy_from_slice(s);
    }
    Ok((msg_type, msg_len, cookie, tx_id))
}

fn build_message(msg_type: u16, tx_id: [u8; 12], attrs: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STUN_HEADER_LEN.saturating_add(attrs.len()));
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(attrs);
    out
}

fn push_attr(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    for _ in 0..pad {
        out.push(0);
    }
}

fn encode_plain_addr(addr: SocketAddr) -> Vec<u8> {
    let mut v = Vec::with_capacity(20);
    v.push(0);
    match addr {
        SocketAddr::V4(v4) => {
            v.push(0x01);
            v.extend_from_slice(&v4.port().to_be_bytes());
            v.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            v.push(0x02);
            v.extend_from_slice(&v6.port().to_be_bytes());
            v.extend_from_slice(&v6.ip().octets());
        }
    }
    v
}

fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let mut v = Vec::with_capacity(20);
    v.push(0);
    let xor_port = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr {
        SocketAddr::V4(v4) => {
            v.push(0x01);
            v.extend_from_slice(&xor_port.to_be_bytes());
            for (o, c) in v4.ip().octets().iter().zip(cookie.iter()) {
                v.push(o ^ c);
            }
        }
        SocketAddr::V6(v6) => {
            v.push(0x02);
            v.extend_from_slice(&xor_port.to_be_bytes());
            let oct = v6.ip().octets();
            for (o, mask) in oct.iter().zip(cookie.iter().chain(tx_id.iter())) {
                v.push(o ^ mask);
            }
        }
    }
    v
}

fn decode_plain_addr(val: &[u8]) -> Result<SocketAddr, XoError> {
    let fam = *val.get(1).ok_or_else(trunc)?;
    let port = read_u16(val, 2)?;
    match fam {
        0x01 => {
            let &[b0, b1, b2, b3] = val.get(4..8).ok_or_else(trunc)? else {
                return Err(trunc());
            };
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(b0, b1, b2, b3)), port))
        }
        0x02 => {
            let b = val.get(4..20).ok_or_else(trunc)?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(b);
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => Err(XoError::StunProtocol("unknown STUN address family".into())),
    }
}

fn decode_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Result<SocketAddr, XoError> {
    let fam = *val.get(1).ok_or_else(trunc)?;
    let port = read_u16(val, 2)? ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    match fam {
        0x01 => {
            let &[b0, b1, b2, b3] = val.get(4..8).ok_or_else(trunc)? else {
                return Err(trunc());
            };
            Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    b0 ^ cookie[0],
                    b1 ^ cookie[1],
                    b2 ^ cookie[2],
                    b3 ^ cookie[3],
                )),
                port,
            ))
        }
        0x02 => {
            let b = val.get(4..20).ok_or_else(trunc)?;
            let mut oct = [0u8; 16];
            for ((dst, src), mask) in oct
                .iter_mut()
                .zip(b.iter())
                .zip(cookie.iter().chain(tx_id.iter()))
            {
                *dst = src ^ mask;
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => Err(XoError::StunProtocol("unknown XOR address family".into())),
    }
}

fn read_u16(buf: &[u8], pos: usize) -> Result<u16, XoError> {
    let hi = *buf.get(pos).ok_or_else(trunc)?;
    let lo = *buf.get(pos.checked_add(1).ok_or_else(trunc)?).ok_or_else(trunc)?;
    Ok(u16::from_be_bytes([hi, lo]))
}

fn trunc() -> XoError {
    XoError::StunProtocol("truncated STUN field".into())
}
