//! Unified target address model with SOCKS5 wire encoding/decoding.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use xo_core::XoError;

/// Remote endpoint `(host, port)` used for transport dialing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct XoEndpoint {
    /// Hostname or IP literal.
    pub host: String,
    /// TCP/UDP port.
    pub port: u16,
}

impl XoEndpoint {
    /// Create a new endpoint.
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

/// Target destination address preserved across SOCKS5, HTTP, Trojan, SS, and VLESS.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum XoTargetAddr {
    /// IPv4 address + port.
    Ipv4(Ipv4Addr, u16),
    /// IPv6 address + port.
    Ipv6(Ipv6Addr, u16),
    /// Domain name + port (trimmed, ASCII lowercased).
    Domain(String, u16),
}

impl XoTargetAddr {
    /// Construct from a standard `SocketAddr`.
    #[must_use]
    pub const fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::Ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => Self::Ipv6(*v6.ip(), v6.port()),
        }
    }

    /// Construct from a host string (auto-detecting IPv4/IPv6 literals) and port.
    #[must_use]
    pub fn from_host_port(host: &str, port: u16) -> Self {
        let clean = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => Self::Ipv4(v4, port),
                IpAddr::V6(v6) => Self::Ipv6(v6, port),
            }
        } else {
            Self::Domain(clean.to_ascii_lowercase(), port)
        }
    }

    /// Return the destination port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    /// Return the host string without brackets.
    #[must_use]
    pub fn host_string(&self) -> String {
        match self {
            Self::Ipv4(ip, _) => ip.to_string(),
            Self::Ipv6(ip, _) => ip.to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    /// Return `SocketAddr` when already an IP address.
    #[must_use]
    pub const fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Ipv4(ip, p) => Some(SocketAddr::new(IpAddr::V4(*ip), *p)),
            Self::Ipv6(ip, p) => Some(SocketAddr::new(IpAddr::V6(*ip), *p)),
            Self::Domain(_, _) => None,
        }
    }

    /// Encode in standard SOCKS5 ATYP format: `[ATYP][ADDR][PORT BE]`.
    pub fn encode_socks5(&self, out: &mut Vec<u8>) -> Result<(), XoError> {
        match self {
            Self::Ipv4(ip, port) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(domain, port) => {
                if domain.is_empty() || domain.len() > 255 {
                    return Err(XoError::TransportError(format!(
                        "invalid domain length for SOCKS5 ATYP: {}",
                        domain.len()
                    )));
                }
                out.push(0x03);
                out.push(domain.len() as u8);
                out.extend_from_slice(domain.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.push(0x04);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode a SOCKS5 address from a byte slice, returning `(addr, bytes_consumed)`.
    pub fn decode_socks5_slice(input: &[u8]) -> Result<(Self, usize), XoError> {
        let atyp = *input
            .first()
            .ok_or_else(|| XoError::TransportError("truncated SOCKS5 ATYP".into()))?;
        match atyp {
            0x01 => {
                let b = input
                    .get(1..7)
                    .ok_or_else(|| XoError::TransportError("truncated SOCKS5 IPv4".into()))?;
                let ip = Ipv4Addr::new(
                    b.first().copied().unwrap_or(0),
                    b.get(1).copied().unwrap_or(0),
                    b.get(2).copied().unwrap_or(0),
                    b.get(3).copied().unwrap_or(0),
                );
                let port = u16::from_be_bytes([
                    b.get(4).copied().unwrap_or(0),
                    b.get(5).copied().unwrap_or(0),
                ]);
                Ok((Self::Ipv4(ip, port), 7))
            }
            0x03 => {
                let dlen = *input
                    .get(1)
                    .ok_or_else(|| XoError::TransportError("truncated SOCKS5 domain len".into()))?
                    as usize;
                let end_dom = 2usize
                    .checked_add(dlen)
                    .ok_or_else(|| XoError::TransportError("SOCKS5 domain len overflow".into()))?;
                let end_all = end_dom
                    .checked_add(2)
                    .ok_or_else(|| XoError::TransportError("SOCKS5 total len overflow".into()))?;
                let dom_bytes = input
                    .get(2..end_dom)
                    .ok_or_else(|| XoError::TransportError("truncated SOCKS5 domain".into()))?;
                let dom = std::str::from_utf8(dom_bytes)
                    .map_err(|_| XoError::TransportError("SOCKS5 domain not UTF-8".into()))?
                    .to_ascii_lowercase();
                let port_bytes = input
                    .get(end_dom..end_all)
                    .ok_or_else(|| XoError::TransportError("truncated SOCKS5 port".into()))?;
                let port = u16::from_be_bytes([
                    port_bytes.first().copied().unwrap_or(0),
                    port_bytes.get(1).copied().unwrap_or(0),
                ]);
                Ok((Self::Domain(dom, port), end_all))
            }
            0x04 => {
                let b = input
                    .get(1..19)
                    .ok_or_else(|| XoError::TransportError("truncated SOCKS5 IPv6".into()))?;
                let mut arr = [0u8; 16];
                if let Some(ip_slice) = b.get(..16) {
                    arr.copy_from_slice(ip_slice);
                }
                let port = u16::from_be_bytes([
                    b.get(16).copied().unwrap_or(0),
                    b.get(17).copied().unwrap_or(0),
                ]);
                Ok((Self::Ipv6(Ipv6Addr::from(arr), port), 19))
            }
            other => Err(XoError::TransportError(format!(
                "unsupported SOCKS5 ATYP 0x{other:02x}"
            ))),
        }
    }

    /// Read a SOCKS5 address asynchronously from any `AsyncRead`.
    pub async fn read_socks5<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, XoError> {
        let mut atyp = [0u8; 1];
        reader.read_exact(&mut atyp).await?;
        match atyp.first().copied().unwrap_or(0) {
            0x01 => {
                let mut buf = [0u8; 6];
                reader.read_exact(&mut buf).await?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Ok(Self::Ipv4(ip, port))
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                reader.read_exact(&mut dlen).await?;
                let n = dlen.first().copied().unwrap_or(0) as usize;
                let mut buf = vec![0u8; n.saturating_add(2)];
                reader.read_exact(&mut buf).await?;
                let dom_bytes = buf
                    .get(..n)
                    .ok_or_else(|| XoError::TransportError("invalid domain slice".into()))?;
                let dom = std::str::from_utf8(dom_bytes)
                    .map_err(|_| XoError::TransportError("SOCKS5 domain not UTF-8".into()))?
                    .to_ascii_lowercase();
                let port_slice = buf
                    .get(n..n + 2)
                    .ok_or_else(|| XoError::TransportError("missing domain port".into()))?;
                let port = u16::from_be_bytes([
                    port_slice.first().copied().unwrap_or(0),
                    port_slice.get(1).copied().unwrap_or(0),
                ]);
                Ok(Self::Domain(dom, port))
            }
            0x04 => {
                let mut buf = [0u8; 18];
                reader.read_exact(&mut buf).await?;
                let mut arr = [0u8; 16];
                if let Some(ip_slice) = buf.get(..16) {
                    arr.copy_from_slice(ip_slice);
                }
                let port = u16::from_be_bytes([
                    buf.get(16).copied().unwrap_or(0),
                    buf.get(17).copied().unwrap_or(0),
                ]);
                Ok(Self::Ipv6(Ipv6Addr::from(arr), port))
            }
            other => Err(XoError::TransportError(format!(
                "unsupported SOCKS5 ATYP 0x{other:02x}"
            ))),
        }
    }
}

impl fmt::Display for XoTargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            Self::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
            Self::Domain(d, port) => write!(f, "{d}:{port}"),
        }
    }
}
