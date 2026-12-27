//! Trojan outbound (`[56B lowercase hex(SHA224(pw))][CRLF][CMD][ATYP][ADDR][PORT][CRLF]`)
//! supporting TCP (true first-packet coalescing), WebSocket / HTTPUpgrade / pooled gRPC
//! carriers, and zero-alloc framed UDP relay over TLS.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{
    XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay,
};
use crate::transport::grpc::{XoGrpcConfig, XoGrpcH2Pool, dial_grpc_pooled};
use crate::transport::httpupgrade::upgrade_http_upgrade;
use crate::transport::ws::{XoWsConfig, upgrade_websocket};

/// Maximum Trojan UDP frame length (64 KiB).
const MAX_TROJAN_UDP_FRAME: usize = 65_535;

/// Carrier transport layer wrapped beneath Trojan.
#[derive(Debug, Clone)]
pub enum XoTrojanCarrier {
    /// Raw TCP + TLS.
    Raw,
    /// WebSocket framing over TLS.
    WebSocket(XoWsConfig),
    /// HTTPUpgrade `101 Switching Protocols` framing.
    HttpUpgrade {
        path: String,
        host: Option<String>,
        headers: std::collections::BTreeMap<String, String>,
    },
    /// Pooled HTTP/2 gRPC (`gun` / `multiMode`).
    Grpc(XoGrpcConfig),
}

/// Trojan client outbound connector with carrier support and first-packet coalescing.
pub struct XoTrojanOutbound {
    label: String,
    endpoint: XoEndpoint,
    /// Precomputed 56-byte lowercase hex SHA-224 digest of password (never logged!).
    password_hash: [u8; 56],
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
    carrier: XoTrojanCarrier,
    grpc_pool: Arc<XoGrpcH2Pool>,
}

impl XoTrojanOutbound {
    /// Construct a Trojan outbound, hashing `password` immediately with SHA-224.
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        password: &str,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Self {
        let digest = Sha224::digest(password.as_bytes());
        let mut password_hash = [0u8; 56];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, &b) in digest.as_slice().iter().enumerate() {
            if let (Some(dst_hi), Some(&ch)) =
                (password_hash.get_mut(i * 2), HEX.get((b >> 4) as usize))
            {
                *dst_hi = ch;
            }
            if let (Some(dst_lo), Some(&ch)) =
                (password_hash.get_mut(i * 2 + 1), HEX.get((b & 0x0f) as usize))
            {
                *dst_lo = ch;
            }
        }
        Self {
            label: label.into(),
            endpoint,
            password_hash,
            transport,
            security,
            carrier: XoTrojanCarrier::Raw,
            grpc_pool: Arc::new(XoGrpcH2Pool::new()),
        }
    }

    /// Attach a carrier transport (`WebSocket` / `HttpUpgrade` / `Grpc`).
    #[must_use]
    pub fn with_carrier(mut self, carrier: XoTrojanCarrier) -> Self {
        self.carrier = carrier;
        self
    }

    async fn open_carrier(&self, ctx: &mut XoDialContext) -> Result<Box<dyn XoStream>, XoError> {
        match &self.carrier {
            XoTrojanCarrier::Raw => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let secured = self.security.wrap(raw, &self.endpoint.host).await?;
                Ok(secured.stream)
            }
            XoTrojanCarrier::WebSocket(ws_cfg) => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let sni = if ws_cfg.host.trim().is_empty() {
                    self.endpoint.host.as_str()
                } else {
                    ws_cfg.host.as_str()
                };
                let secured = self.security.wrap(raw, sni).await?;
                upgrade_websocket(secured.stream, ws_cfg, None).await
            }
            XoTrojanCarrier::HttpUpgrade {
                path,
                host,
                headers,
            } => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let effective_host = host
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&self.endpoint.host);
                let secured = self.security.wrap(raw, effective_host).await?;
                upgrade_http_upgrade(secured.stream, effective_host, path, headers).await
            }
            XoTrojanCarrier::Grpc(grpc_cfg) => {
                dial_grpc_pooled(
                    &self.endpoint,
                    &self.transport,
                    &self.security,
                    grpc_cfg,
                    &self.grpc_pool,
                    ctx,
                )
                .await
            }
        }
    }

    fn build_request_header(&self, cmd: u8, target: &XoTargetAddr) -> Result<Vec<u8>, XoError> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&self.password_hash);
        out.extend_from_slice(b"\r\n");
        out.push(cmd);
        target.encode_socks5(&mut out)?;
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }
}

impl XoOutbound for XoTrojanOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let stream = self.open_carrier(ctx).await?;
            let header = self.build_request_header(0x01, &target)?;
            // Coalesce Trojan request header with the first application write into a
            // single outer TLS record (eliminating an extra packet & flush and masking
            // header length against DPI).
            Ok(Box::new(XoTrojanStream {
                inner: stream,
                pending_hdr: Some(header),
                coalesced_buf: Vec::new(),
                coalesced_pos: 0,
            }) as Box<dyn XoStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let mut stream = self.open_carrier(ctx).await?;
            let header = self.build_request_header(0x03, &target)?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            let (rd, wr) = tokio::io::split(stream);
            Ok(Box::new(XoTrojanUdpRelay {
                reader: Mutex::new(rd),
                writer: Mutex::new(wr),
            }) as Box<dyn XoUdpRelay>)
        })
    }
}

/// First-packet-coalescing Trojan TCP stream.
struct XoTrojanStream {
    inner: Box<dyn XoStream>,
    pending_hdr: Option<Vec<u8>>,
    coalesced_buf: Vec<u8>,
    coalesced_pos: usize,
}

impl AsyncRead for XoTrojanStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Server-speaks-first safety (SSH/SMTP/MySQL/wrong-password EOF):
        // if read is polled before any client write, flush the Trojan header immediately.
        if this.pending_hdr.is_some() || this.coalesced_pos < this.coalesced_buf.len() {
            match Pin::new(&mut *this).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for XoTrojanStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.coalesced_pos < this.coalesced_buf.len() {
            let rem = this.coalesced_buf.get(this.coalesced_pos..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.coalesced_pos = this.coalesced_pos.saturating_add(n),
            }
        }
        if !this.coalesced_buf.is_empty() {
            this.coalesced_buf = Vec::new();
            this.coalesced_pos = 0;
        }

        if let Some(mut hdr) = this.pending_hdr.take() {
            let take = buf.len().min(16 * 1024);
            let slice = buf.get(..take).unwrap_or(&[]);
            hdr.extend_from_slice(slice);
            this.coalesced_buf = hdr;
            this.coalesced_pos = 0;
            while this.coalesced_pos < this.coalesced_buf.len() {
                let rem = this.coalesced_buf.get(this.coalesced_pos..).unwrap_or(&[]);
                match Pin::new(&mut this.inner).poll_write(cx, rem) {
                    Poll::Pending => return Poll::Ready(Ok(take)),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => {
                        this.coalesced_pos = this.coalesced_pos.saturating_add(n);
                    }
                }
            }
            this.coalesced_buf = Vec::new();
            this.coalesced_pos = 0;
            return Poll::Ready(Ok(take));
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(hdr) = this.pending_hdr.take() {
            this.coalesced_buf = hdr;
            this.coalesced_pos = 0;
        }
        while this.coalesced_pos < this.coalesced_buf.len() {
            let rem = this.coalesced_buf.get(this.coalesced_pos..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.coalesced_pos = this.coalesced_pos.saturating_add(n),
            }
        }
        if !this.coalesced_buf.is_empty() {
            this.coalesced_buf = Vec::new();
            this.coalesced_pos = 0;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

struct XoTrojanUdpRelay {
    reader: Mutex<tokio::io::ReadHalf<Box<dyn XoStream>>>,
    writer: Mutex<tokio::io::WriteHalf<Box<dyn XoStream>>>,
}

impl XoUdpRelay for XoTrojanUdpRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>> {
        if payload.len() > MAX_TROJAN_UDP_FRAME {
            return Box::pin(async {
                Err(XoError::TransportError("Trojan UDP payload exceeds 64 KiB".into()))
            });
        }
        let mut frame = Vec::with_capacity(payload.len().saturating_add(32));
        let enc_res = dst.encode_socks5(&mut frame);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(payload);
        Box::pin(async move {
            enc_res?;
            let mut wr = self.writer.lock().await;
            wr.write_all(&frame).await?;
            wr.flush().await?;
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>> {
        Box::pin(async move {
            let mut rd = self.reader.lock().await;
            let addr = XoTargetAddr::read_socks5(&mut *rd).await?;
            let mut len_crlf = [0u8; 4];
            rd.read_exact(&mut len_crlf).await?;
            let len = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
            if len_crlf[2] != b'\r' || len_crlf[3] != b'\n' {
                return Err(XoError::TransportError(
                    "Trojan UDP frame missing CRLF delimiter".into(),
                ));
            }
            if len > MAX_TROJAN_UDP_FRAME {
                return Err(XoError::TransportError("Trojan UDP frame length overflow".into()));
            }
            if let Some(dst) = buf.get_mut(..len) {
                rd.read_exact(dst).await?;
                return Ok((len, addr));
            }
            let mut payload = vec![0u8; len];
            rd.read_exact(&mut payload).await?;
            let copy_len = len.min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), payload.get(..copy_len)) {
                dst.copy_from_slice(src);
            }
            Ok((copy_len, addr))
        })
    }
}
