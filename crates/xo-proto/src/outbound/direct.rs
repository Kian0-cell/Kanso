//! Direct outbound (TCP & multi-destination UDP relay) with optional `protect_socket` hook.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpStream, UdpSocket};
use xo_core::XoError;

use crate::addr::XoTargetAddr;
use crate::traits::{
    XoBoxFuture, XoDialContext, XoOutbound, XoProtectSocketFn, XoStream, XoUdpRelay,
};

/// Direct network outbound bypassing all proxy servers.
#[derive(Clone, Default)]
pub struct XoDirectOutbound {
    label: String,
    protect_socket: Option<XoProtectSocketFn>,
}

impl XoDirectOutbound {
    /// Create a direct outbound with label (typically `"DIRECT"`).
    #[must_use]
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            protect_socket: None,
        }
    }

    /// Attach a platform socket-protection callback (prevents routing loops).
    #[must_use]
    pub fn with_protect_socket(mut self, cb: XoProtectSocketFn) -> Self {
        self.protect_socket = Some(cb);
        self
    }
}

impl XoOutbound for XoDirectOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let host = ctx.target.host_string();
        let port = ctx.target.port();
        let cancel = ctx.cancel.clone();
        let protect = self.protect_socket.clone();
        Box::pin(async move {
            let stream = tokio::select! {
                () = cancel.cancelled() => {
                    return Err(XoError::TransportError("direct dial cancelled".into()));
                }
                res = TcpStream::connect((host.as_str(), port)) => res?,
            };
            let _ = stream.set_nodelay(true);
            if let Some(cb) = protect {
                let std_stream = stream.into_std()?;
                cb(&std_stream)?;
                let restored = TcpStream::from_std(std_stream)?;
                return Ok(Box::new(restored) as Box<dyn XoStream>);
            }
            Ok(Box::new(stream) as Box<dyn XoStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        let bind_addr: SocketAddr = if matches!(ctx.target, XoTargetAddr::Ipv6(_, _)) {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        Box::pin(async move {
            let sock = UdpSocket::bind(bind_addr).await?;
            Ok(Box::new(XoDirectUdpRelay {
                socket: Arc::new(sock),
            }) as Box<dyn XoUdpRelay>)
        })
    }
}

struct XoDirectUdpRelay {
    socket: Arc<UdpSocket>,
}

impl XoUdpRelay for XoDirectUdpRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>> {
        let host = dst.host_string();
        let port = dst.port();
        Box::pin(async move {
            let addr = match dst.as_socket_addr() {
                Some(sa) => sa,
                None => {
                    let mut addrs = tokio::net::lookup_host((host.as_str(), port)).await?;
                    addrs
                        .next()
                        .ok_or_else(|| XoError::DnsNoRecord(host.clone()))?
                }
            };
            let _ = self.socket.send_to(payload, addr).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>> {
        Box::pin(async move {
            let (n, peer) = self.socket.recv_from(buf).await?;
            Ok((n, XoTargetAddr::from_socket_addr(peer)))
        })
    }
}
