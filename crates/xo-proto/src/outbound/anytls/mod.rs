//! `XoAnyTlsOutbound` — Tier 2 AnyTLS v1/v2 framing (`cmdWaste(0)..=cmdServerSettings(10)`),
//! unsplit initial auth write `[32B SHA256(password)][u16 BE pad0_len][pad0]`,
//! and `ios-low-mem` `min_idle_session = 0` clamp.

pub mod padding;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay};
use padding::XoAnyTlsPaddingScheme;

pub const ANYTLS_CMD_WASTE: u8 = 0;
pub const ANYTLS_CMD_SYN: u8 = 1;
pub const ANYTLS_CMD_PSH: u8 = 2;
pub const ANYTLS_CMD_FIN: u8 = 3;
pub const ANYTLS_CMD_SETTINGS: u8 = 4;
pub const ANYTLS_CMD_ALERT: u8 = 5;
pub const ANYTLS_CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const ANYTLS_CMD_SYNACK: u8 = 7;
pub const ANYTLS_CMD_HEART_REQUEST: u8 = 8;
pub const ANYTLS_CMD_HEART_RESPONSE: u8 = 9;
pub const ANYTLS_CMD_SERVER_SETTINGS: u8 = 10;

/// Encode a single AnyTLS frame: `[cmd: u8][sid: u32 BE][len: u16 BE][payload]`.
pub fn encode_anytls_frame(cmd: u8, sid: u32, payload: &[u8]) -> Result<Vec<u8>, XoError> {
    let len = u16::try_from(payload.len())
        .map_err(|_| XoError::InvalidConfig("anytls frame payload exceeds u16".into()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(7));
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Build the mandatory unsplit initial write (index 0): `[32B SHA256(password)][u16 BE pad_len][pad]`.
#[must_use]
pub fn encode_anytls_initial_auth(password: &str, padding0: &[u8]) -> Vec<u8> {
    let hash = Sha256::digest(password.as_bytes());
    let pad_len = padding0.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(32 + 2 + pad_len);
    out.extend_from_slice(hash.as_slice());
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    if let Some(p) = padding0.get(..pad_len) {
        out.extend_from_slice(p);
    }
    out
}

/// AnyTLS outbound connector with hot-updatable padding scheme (from `cmdUpdatePaddingScheme`).
pub struct XoAnyTlsOutbound {
    label: String,
    endpoint: XoEndpoint,
    password: String,
    pub min_idle_session: u32,
    scheme: RwLock<XoAnyTlsPaddingScheme>,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
}

impl XoAnyTlsOutbound {
    #[must_use]
    pub fn new(
        label: String,
        endpoint: XoEndpoint,
        password: String,
        min_idle_session: u32,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Self {
        let effective_idle = if cfg!(feature = "ios-low-mem") {
            0
        } else {
            min_idle_session
        };
        Self {
            label,
            endpoint,
            password,
            min_idle_session: effective_idle,
            scheme: RwLock::new(XoAnyTlsPaddingScheme::default()),
            transport,
            security,
        }
    }

    /// Safely apply a server-pushed `cmdUpdatePaddingScheme` for future sessions.
    pub fn update_padding_scheme(&self, raw: &str) -> bool {
        let Some(parsed) = XoAnyTlsPaddingScheme::parse(raw) else {
            return false;
        };
        if let Ok(mut g) = self.scheme.write() {
            *g = parsed;
            return true;
        }
        false
    }
}

impl XoOutbound for XoAnyTlsOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        Box::pin(async move {
            let raw = self.transport.dial(&self.endpoint, ctx).await?;
            let secured = self.security.wrap(raw, &self.endpoint.host).await?;
            let mut stream = secured.stream;

            let mut seed = [0u8; 1];
            let _ = getrandom::fill(&mut seed);
            let pad0 = self
                .scheme
                .read()
                .map(|g| g.padding0_bytes(seed[0]))
                .unwrap_or_default();
            // Index 0 write: single contiguous write (never split).
            let auth = encode_anytls_initial_auth(&self.password, &pad0);
            stream.write_all(&auth).await?;

            // Send cmdSettings with empty client_metadata to avoid leaking client name.
            let settings = encode_anytls_frame(ANYTLS_CMD_SETTINGS, 0, b"")?;
            stream.write_all(&settings).await?;

            let syn = encode_anytls_frame(ANYTLS_CMD_SYN, 1, b"")?;
            stream.write_all(&syn).await?;

            // First PSH carries the SOCKS5-encoded target address per AnyTLS protocol spec.
            let target_addr = encode_socks5_target_addr(&ctx.target)?;
            let addr_psh = encode_anytls_frame(ANYTLS_CMD_PSH, 1, &target_addr)?;
            stream.write_all(&addr_psh).await?;
            stream.flush().await?;
            Ok(Box::new(XoAnyTlsStream::new(stream, 1)) as Box<dyn XoStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async {
            Err(XoError::InvalidConfig(
                "AnyTLS UDP-over-TCP requires active multiplexed session".into(),
            ))
        })
    }
}

fn encode_socks5_target_addr(target: &XoTargetAddr) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(32);
    match target {
        XoTargetAddr::Ipv4(v4, port) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        XoTargetAddr::Ipv6(v6, port) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        XoTargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            let len = u8::try_from(bytes.len())
                .map_err(|_| XoError::InvalidConfig("anytls domain exceeds 255 bytes".into()))?;
            out.push(0x03);
            out.push(len);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(out)
}

/// Framed AnyTLS TCP stream multiplexing `PSH(2)` / `FIN(3)` over the underlying TLS stream.
pub struct XoAnyTlsStream {
    inner: Box<dyn XoStream>,
    sid: u32,
    // Read state
    read_hdr: [u8; 7],
    read_hdr_pos: usize,
    read_frame_cmd: u8,
    read_frame_rem: usize,
    read_frame_buf: Vec<u8>,
    read_plain: Vec<u8>,
    read_plain_off: usize,
    read_eof: bool,
    // Write state
    write_buf: Vec<u8>,
    write_off: usize,
    fin_queued: bool,
}

impl XoAnyTlsStream {
    /// Wrap an authenticated AnyTLS transport stream bound to `sid`.
    #[must_use]
    pub fn new(inner: Box<dyn XoStream>, sid: u32) -> Self {
        Self {
            inner,
            sid,
            read_hdr: [0u8; 7],
            read_hdr_pos: 0,
            read_frame_cmd: 0,
            read_frame_rem: 0,
            read_frame_buf: Vec::new(),
            read_plain: Vec::new(),
            read_plain_off: 0,
            read_eof: false,
            write_buf: Vec::new(),
            write_off: 0,
            fin_queued: false,
        }
    }
}

impl AsyncRead for XoAnyTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_plain_off < this.read_plain.len() {
                let rem = this.read_plain.get(this.read_plain_off..).unwrap_or(&[]);
                let take = rem.len().min(buf.remaining());
                if let Some(slice) = rem.get(..take) {
                    buf.put_slice(slice);
                    this.read_plain_off = this.read_plain_off.saturating_add(take);
                }
                if this.read_plain_off >= this.read_plain.len() {
                    this.read_plain.clear();
                    this.read_plain_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            // Read 7-byte header: [cmd: u8][sid: u32 BE][len: u16 BE]
            if this.read_hdr_pos < 7 {
                let mut rbuf = ReadBuf::new(&mut this.read_hdr[this.read_hdr_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            this.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.read_hdr_pos += n;
                        if this.read_hdr_pos < 7 {
                            continue;
                        }
                        this.read_frame_cmd = this.read_hdr[0];
                        this.read_frame_rem =
                            u16::from_be_bytes([this.read_hdr[5], this.read_hdr[6]]) as usize;
                        this.read_frame_buf.clear();
                        this.read_frame_buf.reserve(this.read_frame_rem);
                    }
                }
            }

            // Read frame body if any
            if this.read_frame_rem > 0 {
                let start_len = this.read_frame_buf.len();
                this.read_frame_buf.resize(start_len + this.read_frame_rem, 0);
                let mut rbuf = ReadBuf::new(&mut this.read_frame_buf[start_len..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => {
                        this.read_frame_buf.truncate(start_len);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        this.read_frame_buf.truncate(start_len);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        this.read_frame_buf.truncate(start_len + n);
                        if n == 0 {
                            this.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.read_frame_rem = this.read_frame_rem.saturating_sub(n);
                        if this.read_frame_rem > 0 {
                            continue;
                        }
                    }
                }
            }

            // Full frame received; reset header state and dispatch.
            this.read_hdr_pos = 0;
            match this.read_frame_cmd {
                ANYTLS_CMD_PSH => {
                    std::mem::swap(&mut this.read_plain, &mut this.read_frame_buf);
                    this.read_frame_buf.clear();
                    this.read_plain_off = 0;
                }
                ANYTLS_CMD_FIN => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                ANYTLS_CMD_ALERT => {
                    let msg = String::from_utf8_lossy(&this.read_frame_buf).into_owned();
                    return Poll::Ready(Err(io::Error::other(format!("AnyTLS alert: {msg}"))));
                }
                _ => {
                    // Waste / SynAck / ServerSettings / Heartbeat frames ignored safely.
                    this.read_frame_buf.clear();
                }
            }
        }
    }
}

impl AsyncWrite for XoAnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.write_off < this.write_buf.len() {
            let rem = this.write_buf.get(this.write_off..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "AnyTLS inner write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_off = this.write_off.saturating_add(n);
                }
            }
        }
        this.write_buf.clear();
        this.write_off = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(16_384);
        let chunk = buf.get(..chunk_len).unwrap_or(&[]);
        let frame = encode_anytls_frame(ANYTLS_CMD_PSH, this.sid, chunk)
            .map_err(|e| io::Error::other(e.to_string()))?;
        this.write_buf = frame;
        this.write_off = 0;

        // Best-effort immediate push of the newly framed chunk.
        while this.write_off < this.write_buf.len() {
            let rem = this.write_buf.get(this.write_off..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    this.write_off = this.write_off.saturating_add(n);
                }
            }
        }
        if this.write_off >= this.write_buf.len() {
            this.write_buf.clear();
            this.write_off = 0;
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_off < this.write_buf.len() {
            let rem = this.write_buf.get(this.write_off..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "AnyTLS flush write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_off = this.write_off.saturating_add(n);
                }
            }
        }
        this.write_buf.clear();
        this.write_off = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_queued {
            if let Ok(fin) = encode_anytls_frame(ANYTLS_CMD_FIN, this.sid, b"") {
                this.write_buf.extend_from_slice(&fin);
            }
            this.fin_queued = true;
        }
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
