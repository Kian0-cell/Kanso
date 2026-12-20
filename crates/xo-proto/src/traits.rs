//! Orthogonal core traits composing `Protocol × Security × Transport` in `xo-proto`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};

/// Boxed `Send` future alias used in object-safe async traits.
pub type XoBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Optional platform socket-protection callback (prevents routing loops on Android/iOS/Windows).
pub type XoProtectSocketFn = Arc<dyn Fn(&std::net::TcpStream) -> Result<(), XoError> + Send + Sync>;

/// Transport stream trait satisfied by TCP, TLS, REALITY, WS, gRPC, HTTPUpgrade, and XHTTP.
pub trait XoStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> XoStream for T {}

/// Transport network indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XoNetwork {
    /// Stream TCP traffic.
    Tcp,
    /// Datagram UDP traffic.
    Udp,
}

/// Microsecond stage timing accumulator attached to each connection dial.
#[derive(Debug, Clone, Copy, Default)]
pub struct XoStageTiming {
    /// DNS lookup duration in microseconds.
    pub dns_us: u64,
    /// Rule evaluation duration in microseconds.
    pub route_us: u64,
    /// Transport/TLS/protocol handshake duration in microseconds.
    pub handshake_us: u64,
}

/// Per-connection dial context passed through transport, security, and outbound layers.
pub struct XoDialContext {
    /// Destination address requested by client.
    pub target: XoTargetAddr,
    /// Inbound client socket address.
    pub inbound_source: SocketAddr,
    /// TCP or UDP.
    pub network: XoNetwork,
    /// Optional sniffed SNI/Host domain.
    pub sniffed_domain: Option<String>,
    /// Cancellation token tied to reload/shutdown lifecycle.
    pub cancel: CancellationToken,
    /// Stage timing accumulator.
    pub timing: XoStageTiming,
}

/// Secured stream returned by `XoSecurity::wrap`.
pub struct XoSecuredStream {
    /// Wrapped encrypted (or plaintext if `None`) stream.
    pub stream: Box<dyn XoStream>,
    /// Negotiated ALPN protocol (e.g. `"h2"` or `"http/1.1"`).
    pub alpn: Option<String>,
    /// Whether TLS 1.3 was negotiated.
    pub is_tls13: bool,
}

/// Layer 3 carrier transport dialer.
pub trait XoTransport: Send + Sync {
    /// Dial the remote proxy endpoint and return a framed byte stream.
    fn dial<'a>(
        &'a self,
        endpoint: &'a XoEndpoint,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>>;
}

/// Layer 2 security envelope wrapper.
pub trait XoSecurity: Send + Sync {
    /// Wrap a raw carrier stream with TLS, REALITY, or plaintext passthrough.
    fn wrap<'a>(
        &'a self,
        stream: Box<dyn XoStream>,
        target_sni: &'a str,
    ) -> XoBoxFuture<'a, Result<XoSecuredStream, XoError>>;
}

/// Multi-destination UDP relay preserving per-packet remote addresses (Full-Cone ready).
pub trait XoUdpRelay: Send + Sync {
    /// Send a datagram payload to `dst`.
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>>;

    /// Receive a datagram payload and its originating remote address.
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>>;
}

/// Layer 1 outbound connector unifying Direct, Reject, SOCKS5, SS, Trojan, VLESS, and Hy2.
pub trait XoOutbound: Send + Sync {
    /// Human-readable outbound label used in X-Ray traces and stats.
    fn label(&self) -> &str;

    /// Open a tunneled TCP stream to `ctx.target`.
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>>;

    /// Open a multi-destination UDP relay.
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>>;
}

/// Extension hook reserved for Phase 7 `xo-mitm` HTTP interception.
pub trait XoHttpHook: Send + Sync {
    /// Returns `true` if plaintext HTTP/MITM should intercept `(host, port)`.
    fn should_intercept(&self, host: &str, port: u16) -> bool;
}

/// Zero-overhead default hook disabling MITM interception.
#[derive(Debug, Default, Clone, Copy)]
pub struct XoNoopHttpHook;

impl XoHttpHook for XoNoopHttpHook {
    #[inline]
    fn should_intercept(&self, _host: &str, _port: u16) -> bool {
        false
    }
}
