//! SOCKS5 inbound handler supporting no-auth handshake, `CONNECT` (0x01), and
//! `UDP ASSOCIATE` (0x03) with strict bounds checks and `FRAG != 0` safe drop.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xo_core::XoError;

use crate::addr::XoTargetAddr;

/// Result of completing a SOCKS5 inbound request handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XoSocks5InboundRequest {
    /// TCP tunnel request (`CMD = 0x01`).
    Connect {
        /// Requested destination target.
        target: XoTargetAddr,
    },
    /// UDP associate request (`CMD = 0x03`).
    UdpAssociate {
        /// Client-hinted address/port (often `0.0.0.0:0`).
        client_hint: XoTargetAddr,
    },
}

/// Decoded SOCKS5 UDP datagram header (`[RSV:2][FRAG:1][ATYP][ADDR][PORT][DATA]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoSocks5UdpPacket {
    /// Fragment number (`0` = unfragmented; non-zero safely dropped).
    pub frag: u8,
    /// Destination/source address carried in the SOCKS5 header.
    pub addr: XoTargetAddr,
    /// Payload bytes following the header.
    pub payload: Vec<u8>,
}

/// Perform SOCKS5 greeting and request negotiation (no-auth `0x00`).
pub async fn accept_socks5<S>(stream: &mut S) -> Result<XoSocks5InboundRequest, XoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(XoError::TransportError(format!(
            "unsupported SOCKS version 0x{:02x}",
            header[0]
        )));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Err(XoError::ProxyAuthFailed(
            "SOCKS5 client did not offer no-auth (0x00)".into(),
        ));
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req_head = [0u8; 3];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 {
        return Err(XoError::TransportError("invalid SOCKS5 request version".into()));
    }
    let cmd = req_head[1];
    let target = XoTargetAddr::read_socks5(stream).await?;

    match cmd {
        0x01 => Ok(XoSocks5InboundRequest::Connect { target }),
        0x03 => Ok(XoSocks5InboundRequest::UdpAssociate {
            client_hint: target,
        }),
        other => {
            let _ = send_socks5_reply(
                stream,
                0x07,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            Err(XoError::TransportError(format!(
                "unsupported SOCKS5 CMD 0x{other:02x}"
            )))
        }
    }
}

/// Write a standard SOCKS5 reply packet (`[0x05][REP][0x00][BND.ADDR][BND.PORT]`).
pub async fn send_socks5_reply<S>(
    stream: &mut S,
    rep: u8,
    bind_addr: SocketAddr,
) -> Result<(), XoError>
where
    S: AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(22);
    buf.push(0x05);
    buf.push(rep);
    buf.push(0x00);
    XoTargetAddr::from_socket_addr(bind_addr).encode_socks5(&mut buf)?;
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

/// Decode a SOCKS5 UDP datagram safely. Returns `Ok(None)` when `FRAG != 0`
/// (fragmented UDP is dropped safely without panicking).
pub fn decode_socks5_udp_packet(packet: &[u8]) -> Result<Option<XoSocks5UdpPacket>, XoError> {
    if packet.len() < 4 {
        return Err(XoError::TransportError("SOCKS5 UDP packet too short".into()));
    }
    let frag = *packet
        .get(2)
        .ok_or_else(|| XoError::TransportError("missing SOCKS5 UDP FRAG".into()))?;
    if frag != 0 {
        return Ok(None);
    }
    let rest = packet
        .get(3..)
        .ok_or_else(|| XoError::TransportError("missing SOCKS5 UDP addr".into()))?;
    let (addr, consumed) = XoTargetAddr::decode_socks5_slice(rest)?;
    let payload = rest
        .get(consumed..)
        .ok_or_else(|| XoError::TransportError("missing SOCKS5 UDP payload".into()))?
        .to_vec();
    Ok(Some(XoSocks5UdpPacket {
        frag,
        addr,
        payload,
    }))
}

/// Encode a SOCKS5 UDP datagram wrapping `payload` with source/destination `addr`.
pub fn encode_socks5_udp_packet(addr: &XoTargetAddr, payload: &[u8]) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(24));
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
    addr.encode_socks5(&mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}
