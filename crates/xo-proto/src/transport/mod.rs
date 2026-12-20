//! Layer 3 carrier transports: TCP, UDP, WebSocket, HTTPUpgrade, gRPC (gun), and XHTTP.

pub mod grpc;
pub mod httpupgrade;
pub mod ws;
pub mod xhttp;

use std::net::SocketAddr;

use tokio::net::{TcpStream, UdpSocket};
use xo_core::XoError;

use crate::addr::XoEndpoint;
use crate::traits::{XoBoxFuture, XoDialContext, XoProtectSocketFn, XoStream, XoTransport};

/// Standard TCP stream dialer with `TCP_NODELAY` and optional `protect_socket` hook.
#[derive(Clone, Default)]
pub struct XoTcpTransport {
    /// Optional platform socket-protection callback (prevents routing loops).
    pub protect_socket: Option<XoProtectSocketFn>,
}

impl XoTransport for XoTcpTransport {
    fn dial<'a>(
        &'a self,
        endpoint: &'a XoEndpoint,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let host = endpoint.host.clone();
        let port = endpoint.port;
        let cancel = ctx.cancel.clone();
        let protect = self.protect_socket.clone();
        Box::pin(async move {
            let connect_fut = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                TcpStream::connect((host.as_str(), port)),
            );
            let stream = tokio::select! {
                () = cancel.cancelled() => {
                    return Err(XoError::TransportError("dial cancelled".into()));
                }
                res = connect_fut => res
                    .map_err(|_| XoError::TransportError(format!("TCP connect timeout for {host}:{port}")))??,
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
}

/// Bind a dual-stack-friendly UDP socket matching the remote family.
pub async fn bind_udp_matching(target: SocketAddr) -> Result<UdpSocket, XoError> {
    let bind: SocketAddr = if target.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    Ok(UdpSocket::bind(bind).await?)
}
