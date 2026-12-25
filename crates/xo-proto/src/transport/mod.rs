//! Layer 3 carrier transports: TCP, UDP, WebSocket, HTTPUpgrade, gRPC (gun), and XHTTP.

pub mod grpc;
pub mod httpupgrade;
pub mod ws;
pub mod xhttp;

use std::net::SocketAddr;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::task::JoinSet;
use xo_core::XoError;

use crate::addr::XoEndpoint;
use crate::traits::{XoBoxFuture, XoDialContext, XoProtectSocketFn, XoStream, XoTransport};

/// High-BDP TCP socket buffer target (4 MiB on desktop, 256 KiB under `ios-low-mem`).
const TCP_SOCK_BUF_BYTES: usize = if cfg!(feature = "ios-low-mem") {
    256 * 1024
} else {
    4 * 1024 * 1024
};

/// Apply `TCP_NODELAY`, high-BDP send/recv buffers, and TCP keepalive to `stream`.
fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_recv_buffer_size(TCP_SOCK_BUF_BYTES);
    let _ = sock.set_send_buffer_size(TCP_SOCK_BUF_BYTES);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&ka);
}

/// Happy Eyeballs (RFC 8305) staggered multi-IP connect race (up to 4 addrs).
async fn happy_eyeballs_connect(host: &str, port: u16) -> Result<TcpStream, XoError> {
    let resolved: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|e| XoError::TransportError(format!("DNS resolve failed for {host}:{port}: {e}")))?
        .take(4)
        .collect();
    if resolved.is_empty() {
        return Err(XoError::TransportError(format!(
            "no addresses resolved for {host}:{port}"
        )));
    }
    if resolved.len() == 1
        && let Some(&addr) = resolved.first()
    {
        return TcpStream::connect(addr).await.map_err(XoError::from);
    }

    // Interleave IPv4/IPv6 if mixed, racing with 120ms stagger so dead/blackholed
    // paths never stall connection setup.
    let mut set = JoinSet::new();
    for (idx, addr) in resolved.into_iter().enumerate() {
        let stagger = Duration::from_millis((idx as u64).saturating_mul(120));
        set.spawn(async move {
            if !stagger.is_zero() {
                tokio::time::sleep(stagger).await;
            }
            TcpStream::connect(addr).await
        });
    }

    let mut last_err: Option<std::io::Error> = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(stream)) => {
                set.abort_all();
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {}
        }
    }
    Err(XoError::TransportError(format!(
        "TCP connect failed for {host}:{port}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "all attempts failed".into())
    )))
}

/// High-throughput TCP stream dialer with Happy Eyeballs racing, 4 MiB BDP
/// socket buffers, `TCP_NODELAY`, TCP keepalive, and optional `protect_socket`.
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
                Duration::from_secs(15),
                happy_eyeballs_connect(&host, port),
            );
            let stream = tokio::select! {
                () = cancel.cancelled() => {
                    return Err(XoError::TransportError("dial cancelled".into()));
                }
                res = connect_fut => res
                    .map_err(|_| XoError::TransportError(format!("TCP connect timeout for {host}:{port}")))??,
            };
            tune_tcp_stream(&stream);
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
