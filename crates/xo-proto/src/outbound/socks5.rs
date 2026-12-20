//! SOCKS5 outbound supporting optional RFC 1929 username/password auth, TCP `CONNECT`,
//! and multi-destination `UDP ASSOCIATE`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::inbound::socks5::{decode_socks5_udp_packet, encode_socks5_udp_packet};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoStream, XoTransport, XoUdpRelay};

/// SOCKS5 client outbound.
pub struct XoSocks5Outbound {
    label: String,
    endpoint: XoEndpoint,
    username: Option<String>,
    password: Option<String>,
    transport: Arc<dyn XoTransport>,
}

impl XoSocks5Outbound {
    /// Create a SOCKS5 outbound connector.
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        username: Option<String>,
        password: Option<String>,
        transport: Arc<dyn XoTransport>,
    ) -> Self {
        Self {
            label: label.into(),
            endpoint,
            username,
            password,
            transport,
        }
    }

    async fn handshake(
        &self,
        stream: &mut Box<dyn XoStream>,
        cmd: u8,
        target: &XoTargetAddr,
    ) -> Result<XoTargetAddr, XoError> {
        let use_auth = self.username.is_some() || self.password.is_some();
        if use_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        stream.flush().await?;

        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 0x05 {
            return Err(XoError::TransportError("SOCKS5 server version mismatch".into()));
        }
        match choice[1] {
            0x00 => {}
            0x02 => {
                let u = self.username.as_deref().unwrap_or("");
                let p = self.password.as_deref().unwrap_or("");
                if u.len() > 255 || p.len() > 255 {
                    return Err(XoError::ProxyAuthFailed("SOCKS5 credentials too long".into()));
                }
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(u.len() as u8);
                auth.extend_from_slice(u.as_bytes());
                auth.push(p.len() as u8);
                auth.extend_from_slice(p.as_bytes());
                stream.write_all(&auth).await?;
                stream.flush().await?;
                let mut res = [0u8; 2];
                stream.read_exact(&mut res).await?;
                if res[1] != 0x00 {
                    return Err(XoError::ProxyAuthFailed("SOCKS5 auth rejected".into()));
                }
            }
            _ => {
                return Err(XoError::ProxyAuthFailed(
                    "SOCKS5 server rejected offered auth methods".into(),
                ));
            }
        }

        let mut req = Vec::with_capacity(32);
        req.extend_from_slice(&[0x05, cmd, 0x00]);
        target.encode_socks5(&mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut reply_head = [0u8; 3];
        stream.read_exact(&mut reply_head).await?;
        if reply_head[0] != 0x05 || reply_head[1] != 0x00 {
            return Err(XoError::TransportError(format!(
                "SOCKS5 command failed with REP=0x{:02x}",
                reply_head[1]
            )));
        }
        XoTargetAddr::read_socks5(stream).await
    }
}

impl XoOutbound for XoSocks5Outbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let mut stream = self.transport.dial(&self.endpoint, ctx).await?;
            let _ = self.handshake(&mut stream, 0x01, &target).await?;
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async move {
            let mut ctrl = self.transport.dial(&self.endpoint, ctx).await?;
            let zero = XoTargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0);
            let bound = self.handshake(&mut ctrl, 0x03, &zero).await?;
            let relay_addr: SocketAddr = match bound.as_socket_addr() {
                Some(sa) if !sa.ip().is_unspecified() => sa,
                Some(sa) => {
                    let server_ip: IpAddr = self
                        .endpoint
                        .host
                        .parse()
                        .map_err(|_| XoError::TransportError("SOCKS5 relay host unresolved".into()))?;
                    SocketAddr::new(server_ip, sa.port())
                }
                None => {
                    return Err(XoError::TransportError(
                        "SOCKS5 UDP ASSOCIATE returned domain BND.ADDR".into(),
                    ));
                }
            };

            let bind_local: SocketAddr = if relay_addr.is_ipv6() {
                SocketAddr::from(([0u16; 8], 0))
            } else {
                SocketAddr::from(([0u8; 4], 0))
            };
            let udp = UdpSocket::bind(bind_local).await?;
            udp.connect(relay_addr).await?;
            let _unused = TcpStream::from_std; // keeps tokio::net import clean
            Ok(Box::new(XoSocks5UdpRelay {
                socket: Arc::new(udp),
                _ctrl: Mutex::new(ctrl),
            }) as Box<dyn XoUdpRelay>)
        })
    }
}

struct XoSocks5UdpRelay {
    socket: Arc<UdpSocket>,
    _ctrl: Mutex<Box<dyn XoStream>>,
}

impl XoUdpRelay for XoSocks5UdpRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>> {
        let pkt_res = encode_socks5_udp_packet(dst, payload);
        Box::pin(async move {
            let pkt = pkt_res?;
            let _ = self.socket.send(&pkt).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>> {
        Box::pin(async move {
            let mut raw = vec![0u8; 65_535];
            loop {
                let n = self.socket.recv(&mut raw).await?;
                let slice = raw
                    .get(..n)
                    .ok_or_else(|| XoError::TransportError("SOCKS5 UDP slice overflow".into()))?;
                if let Some(pkt) = decode_socks5_udp_packet(slice)? {
                    let copy_len = pkt.payload.len().min(buf.len());
                    if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), pkt.payload.get(..copy_len)) {
                        dst.copy_from_slice(src);
                    }
                    return Ok((copy_len, pkt.addr));
                }
            }
        })
    }
}
