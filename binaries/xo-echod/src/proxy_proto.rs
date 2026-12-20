//! Strict HAProxy PROXY protocol v1/v2 parser executed strictly before TLS
//! on dedicated ports (never mixed with raw TLS on the same listener).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};
use xo_core::XoError;

use crate::config::XoProxyProtocolMode;

/// Exact 12-byte HAProxy PROXY protocol v2 signature.
pub const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// Hard cap for PROXY v2 variable address/TLV length.
pub const PROXY_V2_MAX_ADDR_LEN: usize = 512;
/// Hard cap for PROXY v1 text line length (RFC/HAProxy specification).
pub const PROXY_V1_MAX_LEN: usize = 107;

/// Parsed client address extracted from PROXY protocol header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XoProxyHeader {
    /// Original client source address when command is `PROXY` (`None` for `LOCAL`/`UNKNOWN`).
    pub client_addr: Option<SocketAddr>,
    /// Whether PROXY protocol was present and validated.
    pub used_proxy_protocol: bool,
}

/// Read and validate PROXY protocol v1 or v2 header according to `mode`.
pub async fn read_proxy_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    mode: XoProxyProtocolMode,
) -> Result<XoProxyHeader, XoError> {
    match mode {
        XoProxyProtocolMode::Off => Ok(XoProxyHeader {
            client_addr: None,
            used_proxy_protocol: false,
        }),
        XoProxyProtocolMode::V1 => read_proxy_v1(reader).await,
        XoProxyProtocolMode::V2 => read_proxy_v2(reader).await,
    }
}

async fn read_proxy_v1<R: AsyncRead + Unpin>(reader: &mut R) -> Result<XoProxyHeader, XoError> {
    let mut line = Vec::with_capacity(PROXY_V1_MAX_LEN);
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Err(XoError::ProxyProtocol("eof before v1 CRLF".into()));
        }
        line.push(byte[0]);
        if line.len() >= 2 && line.ends_with(b"\r\n") {
            break;
        }
        if line.len() > PROXY_V1_MAX_LEN {
            return Err(XoError::ProxyProtocol("v1 line exceeds 107 bytes".into()));
        }
    }
    parse_proxy_v1_bytes(&line)
}

/// Pure parser for a complete PROXY protocol v1 line ending in `\r\n`.
pub fn parse_proxy_v1_bytes(raw: &[u8]) -> Result<XoProxyHeader, XoError> {
    if raw.len() > PROXY_V1_MAX_LEN {
        return Err(XoError::ProxyProtocol("v1 line exceeds 107 bytes".into()));
    }
    let trimmed = raw
        .strip_suffix(b"\r\n")
        .ok_or_else(|| XoError::ProxyProtocol("v1 missing CRLF".into()))?;
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| XoError::ProxyProtocol("v1 non-utf8 line".into()))?;
    let parts: Vec<&str> = text.split(' ').collect();
    if parts.first() != Some(&"PROXY") {
        return Err(XoError::ProxyProtocol("v1 missing PROXY prefix".into()));
    }
    match parts.get(1).copied() {
        Some("UNKNOWN") => Ok(XoProxyHeader {
            client_addr: None,
            used_proxy_protocol: true,
        }),
        Some("TCP4") => {
            if parts.len() != 6 {
                return Err(XoError::ProxyProtocol("v1 TCP4 field count != 6".into()));
            }
            let src_ip: Ipv4Addr = parts
                .get(2)
                .ok_or_else(|| XoError::ProxyProtocol("missing src ip".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP4 src ip".into()))?;
            let _dst_ip: Ipv4Addr = parts
                .get(3)
                .ok_or_else(|| XoError::ProxyProtocol("missing dst ip".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP4 dst ip".into()))?;
            let src_port: u16 = parts
                .get(4)
                .ok_or_else(|| XoError::ProxyProtocol("missing src port".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP4 src port".into()))?;
            let _dst_port: u16 = parts
                .get(5)
                .ok_or_else(|| XoError::ProxyProtocol("missing dst port".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP4 dst port".into()))?;
            Ok(XoProxyHeader {
                client_addr: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                used_proxy_protocol: true,
            })
        }
        Some("TCP6") => {
            if parts.len() != 6 {
                return Err(XoError::ProxyProtocol("v1 TCP6 field count != 6".into()));
            }
            let src_ip: Ipv6Addr = parts
                .get(2)
                .ok_or_else(|| XoError::ProxyProtocol("missing src ip".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP6 src ip".into()))?;
            let _dst_ip: Ipv6Addr = parts
                .get(3)
                .ok_or_else(|| XoError::ProxyProtocol("missing dst ip".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP6 dst ip".into()))?;
            let src_port: u16 = parts
                .get(4)
                .ok_or_else(|| XoError::ProxyProtocol("missing src port".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP6 src port".into()))?;
            let _dst_port: u16 = parts
                .get(5)
                .ok_or_else(|| XoError::ProxyProtocol("missing dst port".into()))?
                .parse()
                .map_err(|_| XoError::ProxyProtocol("invalid TCP6 dst port".into()))?;
            Ok(XoProxyHeader {
                client_addr: Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)),
                used_proxy_protocol: true,
            })
        }
        _ => Err(XoError::ProxyProtocol("unsupported v1 proto".into())),
    }
}

async fn read_proxy_v2<R: AsyncRead + Unpin>(reader: &mut R) -> Result<XoProxyHeader, XoError> {
    let mut fixed = [0u8; 16];
    reader
        .read_exact(&mut fixed)
        .await
        .map_err(|e| XoError::ProxyProtocol(format!("v2 header read failed: {e}")))?;
    if fixed.get(..12) != Some(&PROXY_V2_SIG) {
        return Err(XoError::ProxyProtocol("v2 signature mismatch".into()));
    }
    let ver_cmd = *fixed
        .get(12)
        .ok_or_else(|| XoError::ProxyProtocol("v2 missing ver_cmd".into()))?;
    if (ver_cmd >> 4) != 0x2 {
        return Err(XoError::ProxyProtocol(format!(
            "v2 invalid version nibble: {}",
            ver_cmd >> 4
        )));
    }
    let cmd = ver_cmd & 0x0f;
    if cmd != 0x0 && cmd != 0x1 {
        return Err(XoError::ProxyProtocol(format!("v2 invalid command: {cmd}")));
    }
    let fam = *fixed
        .get(13)
        .ok_or_else(|| XoError::ProxyProtocol("v2 missing fam".into()))?;
    let addr_len = usize::from(u16::from_be_bytes([
        *fixed.get(14).unwrap_or(&0),
        *fixed.get(15).unwrap_or(&0),
    ]));
    if addr_len > PROXY_V2_MAX_ADDR_LEN {
        return Err(XoError::ProxyProtocol(format!(
            "v2 addr_len {addr_len} exceeds max {PROXY_V2_MAX_ADDR_LEN}"
        )));
    }

    let mut payload = vec![0u8; addr_len];
    if addr_len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| XoError::ProxyProtocol(format!("v2 payload read failed: {e}")))?;
    }

    if cmd == 0x0 {
        // LOCAL health-check connection.
        return Ok(XoProxyHeader {
            client_addr: None,
            used_proxy_protocol: true,
        });
    }

    let client_addr = match fam {
        0x11 | 0x12 => {
            // IPv4 (12 bytes addr + optional TLVs)
            if payload.len() < 12 {
                return Err(XoError::ProxyProtocol("v2 ipv4 payload truncated".into()));
            }
            let ip = Ipv4Addr::new(
                *payload.first().unwrap_or(&0),
                *payload.get(1).unwrap_or(&0),
                *payload.get(2).unwrap_or(&0),
                *payload.get(3).unwrap_or(&0),
            );
            let port = u16::from_be_bytes([
                *payload.get(8).unwrap_or(&0),
                *payload.get(9).unwrap_or(&0),
            ]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x21 | 0x22 => {
            // IPv6 (36 bytes addr + optional TLVs)
            if payload.len() < 36 {
                return Err(XoError::ProxyProtocol("v2 ipv6 payload truncated".into()));
            }
            let mut octets = [0u8; 16];
            if let Some(src) = payload.get(..16) {
                octets.copy_from_slice(src);
            }
            let port = u16::from_be_bytes([
                *payload.get(32).unwrap_or(&0),
                *payload.get(33).unwrap_or(&0),
            ]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None, // UNSPEC / AF_UNIX — ignore TLVs safely.
    };

    Ok(XoProxyHeader {
        client_addr,
        used_proxy_protocol: true,
    })
}
