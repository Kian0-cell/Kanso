//! Shadowsocks outbound supporting both:
//! - AEAD (2017): `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` (TCP & UDP)
//! - SIP022 SS-2022: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//!   `2022-blake3-chacha20-poly1305` (TCP fixed-length header with `|timestamp_delta| <= 30s`
//!   and constant-time `request_salt` echo check; UDP with `session_id`/`packet_id` and
//!   XChaCha20-Poly1305 random nonce).

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use shadowsocks_crypto::v1::{Cipher as V1Cipher, openssl_bytes_to_key};
use shadowsocks_crypto::v2::tcp::TcpCipher as V2TcpCipher;
use shadowsocks_crypto::v2::udp::UdpCipher as V2UdpCipher;
use shadowsocks_crypto::{CipherCategory, CipherKind};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoStream, XoTransport, XoUdpRelay};

/// Maximum Shadowsocks AEAD payload chunk size (`0x3FFF` = 16,383 bytes).
pub const MAX_SS_CHUNK_LEN: usize = 0x3fff;

/// Wire readahead buffer size for Shadowsocks TCP decryption.
const SS_WIRE_RX_BUF: usize = if cfg!(feature = "ios-low-mem") {
    8 * 1024
} else {
    64 * 1024
};

/// Maximum plaintext bytes batched per `poll_write` (4 × 16 KiB on desktop).
const SS_WRITE_BATCH_CAP: usize = if cfg!(feature = "ios-low-mem") {
    MAX_SS_CHUNK_LEN
} else {
    MAX_SS_CHUNK_LEN * 4
};

/// Maximum permitted SIP022 timestamp clock skew in seconds.
pub const SS2022_MAX_TIME_SKEW_SECS: i64 = 30;

/// Shadowsocks outbound connector (AEAD 2017 & SIP022 SS-2022).
pub struct XoShadowsocksOutbound {
    label: String,
    endpoint: XoEndpoint,
    kind: CipherKind,
    key: Vec<u8>,
    transport: Arc<dyn XoTransport>,
}

impl XoShadowsocksOutbound {
    /// Create a Shadowsocks outbound deriving the master key according to the cipher category.
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        method: &str,
        password: &str,
        transport: Arc<dyn XoTransport>,
    ) -> Result<Self, XoError> {
        let kind = parse_cipher_kind(method)?;
        let key = derive_master_key(kind, password)?;
        Ok(Self {
            label: label.into(),
            endpoint,
            kind,
            key,
            transport,
        })
    }

    /// Return parsed `CipherKind`.
    #[must_use]
    pub const fn cipher_kind(&self) -> CipherKind {
        self.kind
    }
}

/// Map canonical method string into `shadowsocks_crypto::CipherKind`.
pub fn parse_cipher_kind(method: &str) -> Result<CipherKind, XoError> {
    match method.trim().to_ascii_lowercase().as_str() {
        "aes-128-gcm" => Ok(CipherKind::AES_128_GCM),
        "aes-256-gcm" => Ok(CipherKind::AES_256_GCM),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(CipherKind::CHACHA20_POLY1305),
        "2022-blake3-aes-128-gcm" => Ok(CipherKind::AEAD2022_BLAKE3_AES_128_GCM),
        "2022-blake3-aes-256-gcm" => Ok(CipherKind::AEAD2022_BLAKE3_AES_256_GCM),
        "2022-blake3-chacha20-poly1305" => Ok(CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305),
        other => Err(XoError::TransportError(format!(
            "unsupported Shadowsocks cipher '{other}'"
        ))),
    }
}

/// Derive master key: EVP_BytesToKey for v1 AEAD, Base64-decoded PSK for SIP022 SS-2022.
pub fn derive_master_key(kind: CipherKind, password: &str) -> Result<Vec<u8>, XoError> {
    match kind.category() {
        CipherCategory::Aead => {
            let mut key = vec![0u8; kind.key_len()];
            openssl_bytes_to_key(password.as_bytes(), &mut key);
            Ok(key)
        }
        CipherCategory::Aead2022 => {
            let psk = STANDARD
                .decode(password.trim())
                .or_else(|_| STANDARD_NO_PAD.decode(password.trim()))
                .map_err(|_| XoError::ProxyAuthFailed("invalid SS-2022 Base64 PSK".into()))?;
            if psk.len() != kind.key_len() {
                return Err(XoError::ProxyAuthFailed(format!(
                    "SS-2022 PSK length {} != required {}",
                    psk.len(),
                    kind.key_len()
                )));
            }
            Ok(psk)
        }
        _ => Err(XoError::TransportError("unsupported cipher category".into())),
    }
}

/// Validate a SIP022 Unix timestamp against local wall clock (`|delta| <= 30s`).
pub fn validate_ss2022_timestamp(ts_secs: u64, now_secs: u64) -> Result<(), XoError> {
    let delta = (ts_secs as i128).saturating_sub(now_secs as i128).abs();
    if delta > i128::from(SS2022_MAX_TIME_SKEW_SECS) {
        return Err(XoError::ReplayDetected(format!(
            "SS-2022 timestamp skew {delta}s exceeds {SS2022_MAX_TIME_SKEW_SECS}s"
        )));
    }
    Ok(())
}

/// Constant-time verification of echoed `request_salt` inside SIP022 TCP response header.
pub fn verify_ss2022_response_salt(expected: &[u8], echoed: &[u8]) -> Result<(), XoError> {
    if expected.len() != echoed.len() || expected.ct_eq(echoed).unwrap_u8() != 1 {
        return Err(XoError::ReplayDetected(
            "SS-2022 response header request_salt mismatch".into(),
        ));
    }
    Ok(())
}

fn fill_random(buf: &mut [u8]) -> Result<(), XoError> {
    getrandom::fill(buf).map_err(|e| XoError::TransportError(format!("csprng error: {e}")))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

enum SsCipher {
    V1(V1Cipher),
    V2(V2TcpCipher),
}

impl SsCipher {
    fn tag_len(&self) -> usize {
        match self {
            Self::V1(c) => c.tag_len(),
            Self::V2(c) => c.tag_len(),
        }
    }

    fn encrypt_in_place(&mut self, buf: &mut [u8]) {
        match self {
            Self::V1(c) => c.encrypt_packet(buf),
            Self::V2(c) => c.encrypt_packet(buf),
        }
    }

    fn decrypt_in_place(&mut self, buf: &mut [u8]) -> bool {
        match self {
            Self::V1(c) => c.decrypt_packet(buf),
            Self::V2(c) => c.decrypt_packet(buf),
        }
    }
}

/// Append a single framed AEAD chunk (`[2B BE len + tag][payload + tag]`)
/// into `out` using in-place encryption (zero per-chunk heap allocation).
fn seal_chunk_into(cipher: &mut SsCipher, payload: &[u8], out: &mut Vec<u8>) -> Result<(), XoError> {
    if payload.len() > MAX_SS_CHUNK_LEN {
        return Err(XoError::TransportError("SS chunk exceeds 0x3FFF".into()));
    }
    let tag = cipher.tag_len();
    let hdr_len = 2 + tag;
    let body_len = payload.len() + tag;
    let base = out.len();
    out.resize(base + hdr_len + body_len, 0);
    if let Some(len_bytes) = out.get_mut(base..base + 2) {
        len_bytes.copy_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    if let Some(hdr_slice) = out.get_mut(base..base + hdr_len) {
        cipher.encrypt_in_place(hdr_slice);
    }
    let body_start = base + hdr_len;
    if let Some(dst) = out.get_mut(body_start..body_start + payload.len()) {
        dst.copy_from_slice(payload);
    }
    if let Some(body_slice) = out.get_mut(body_start..body_start + body_len) {
        cipher.encrypt_in_place(body_slice);
    }
    Ok(())
}

impl XoOutbound for XoShadowsocksOutbound {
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
            let salt_len = self.kind.salt_len();
            let mut req_salt = vec![0u8; salt_len];
            fill_random(&mut req_salt)?;

            let mut target_wire = Vec::with_capacity(32);
            target.encode_socks5(&mut target_wire)?;

            match self.kind.category() {
                CipherCategory::Aead => {
                    let mut enc = SsCipher::V1(V1Cipher::new(self.kind, &self.key, &req_salt));
                    // Coalesce req_salt + encrypted target address chunk in ONE contiguous write.
                    let mut preamble = Vec::with_capacity(salt_len + target_wire.len() + 64);
                    preamble.extend_from_slice(&req_salt);
                    seal_chunk_into(&mut enc, &target_wire, &mut preamble)?;
                    stream.write_all(&preamble).await?;
                    stream.flush().await?;

                    // Lazy read-cipher initialization upon first server salt arrival.
                    Ok(Box::new(XoSsTcpStream::new(
                        stream,
                        self.kind,
                        self.key.clone(),
                        enc,
                        None,
                    )) as Box<dyn XoStream>)
                }
                CipherCategory::Aead2022 => {
                    let mut enc = SsCipher::V2(V2TcpCipher::new(self.kind, &self.key, &req_salt));
                    let tag = enc.tag_len();
                    // SIP022 TCP fixed-length request header: [type=0x00 (1)][timestamp (8)][var_len (2)]
                    let var_len = target_wire.len() + 2; // addr + padding_len(2)
                    let mut preamble =
                        Vec::with_capacity(salt_len + 11 + tag + var_len + tag);
                    preamble.extend_from_slice(&req_salt);

                    let fixed_start = preamble.len();
                    preamble.resize(fixed_start + 11 + tag, 0);
                    if let Some(t) = preamble.get_mut(fixed_start) {
                        *t = 0x00; // Client stream type
                    }
                    if let Some(ts) = preamble.get_mut(fixed_start + 1..fixed_start + 9) {
                        ts.copy_from_slice(&current_unix_secs().to_be_bytes());
                    }
                    if let Some(vl) = preamble.get_mut(fixed_start + 9..fixed_start + 11) {
                        vl.copy_from_slice(&(var_len as u16).to_be_bytes());
                    }
                    if let Some(fixed_hdr) = preamble.get_mut(fixed_start..fixed_start + 11 + tag) {
                        enc.encrypt_in_place(fixed_hdr);
                    }

                    let var_start = preamble.len();
                    preamble.resize(var_start + var_len + tag, 0);
                    if let Some(dst) = preamble.get_mut(var_start..var_start + target_wire.len()) {
                        dst.copy_from_slice(&target_wire);
                    }
                    // padding_len = 0 (2 zero bytes already set)
                    if let Some(var_hdr) = preamble.get_mut(var_start..var_start + var_len + tag) {
                        enc.encrypt_in_place(var_hdr);
                    }

                    // Single contiguous write for req_salt + fixed_hdr + var_hdr.
                    stream.write_all(&preamble).await?;
                    stream.flush().await?;

                    Ok(Box::new(XoSsTcpStream::new(
                        stream,
                        self.kind,
                        self.key.clone(),
                        enc,
                        Some(req_salt),
                    )) as Box<dyn XoStream>)
                }
                _ => Err(XoError::TransportError("unsupported SS category".into())),
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        let host = self.endpoint.host.clone();
        let port = self.endpoint.port;
        let kind = self.kind;
        let key = self.key.clone();
        let _ = &ctx.target;
        Box::pin(async move {
            let addrs = crate::transport::cached_resolve_endpoint(host.as_str(), port).await?;
            let server_addr: SocketAddr = addrs
                .into_iter()
                .next()
                .ok_or_else(|| XoError::DnsNoRecord(host.clone()))?;
            let sock = crate::transport::bind_udp_matching(server_addr).await?;
            sock.connect(server_addr).await?;
            let mut sid_bytes = [0u8; 8];
            fill_random(&mut sid_bytes)?;
            let session_id = u64::from_be_bytes(sid_bytes);
            Ok(Box::new(XoSsUdpRelay {
                socket: Arc::new(sock),
                kind,
                key,
                session_id,
                next_packet_id: AtomicU64::new(0),
            }) as Box<dyn XoUdpRelay>)
        })
    }
}

enum SsRxPhase {
    /// Waiting for server salt (`salt_len` bytes).
    RespSalt { buf: Vec<u8>, pos: usize },
    /// SIP022 SS-2022 response header (`1 + 8 + salt_len + 2 + tag` bytes).
    Resp2022Hdr { buf: Vec<u8>, pos: usize },
    /// SIP022 SS-2022 initial payload chunk (`init_len + tag` bytes).
    Resp2022Init { buf: Vec<u8>, pos: usize, init_len: usize },
    /// Encrypted chunk length header (`2 + tag` bytes).
    ChunkLen { buf: [u8; 34], pos: usize, total: usize },
    /// Encrypted chunk payload (`plen + tag` bytes).
    ChunkBody { pos: usize, plen: usize, total: usize },
    /// Stream reached clean EOF.
    Eof,
}

/// Zero-allocation, wire-buffered encrypted Shadowsocks TCP stream.
///
/// Replaces per-chunk boxed futures and `tokio::io::split` locks with a direct
/// `poll_read` state machine backed by a 64 KiB desktop (`8 KiB` iOS) wire
/// readahead buffer and 4× batched multi-chunk writes.
pub struct XoSsTcpStream {
    inner: Box<dyn XoStream>,
    kind: CipherKind,
    key: Vec<u8>,
    enc: SsCipher,
    dec: Option<SsCipher>,
    expected_req_salt: Option<Vec<u8>>,
    // Wire readahead buffer
    wire_rx_buf: Vec<u8>,
    wire_rx_pos: usize,
    wire_rx_len: usize,
    // Decryption state + reusable buffers
    rx_phase: SsRxPhase,
    chunk_scratch: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
    // Batched write buffer
    pending_write: Vec<u8>,
    write_pos: usize,
}

impl XoSsTcpStream {
    fn new(
        inner: Box<dyn XoStream>,
        kind: CipherKind,
        key: Vec<u8>,
        enc: SsCipher,
        expected_req_salt: Option<Vec<u8>>,
    ) -> Self {
        let salt_len = kind.salt_len();
        Self {
            inner,
            kind,
            key,
            enc,
            dec: None,
            expected_req_salt,
            wire_rx_buf: vec![0u8; SS_WIRE_RX_BUF],
            wire_rx_pos: 0,
            wire_rx_len: 0,
            rx_phase: SsRxPhase::RespSalt {
                buf: vec![0u8; salt_len],
                pos: 0,
            },
            chunk_scratch: Vec::new(),
            read_buf: Vec::new(),
            read_pos: 0,
            pending_write: Vec::new(),
            write_pos: 0,
        }
    }

    /// Fill `dst[pos..total]` from the wire readahead buffer, reading from `inner`
    /// in large chunks only when the readahead buffer is empty.
    fn fill_from_wire(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut [u8],
        pos: &mut usize,
    ) -> Poll<io::Result<bool>> {
        while *pos < dst.len() {
            if self.wire_rx_pos < self.wire_rx_len {
                let avail = self.wire_rx_len - self.wire_rx_pos;
                let need = dst.len() - *pos;
                let take = avail.min(need);
                if let (Some(src), Some(out)) = (
                    self.wire_rx_buf.get(self.wire_rx_pos..self.wire_rx_pos + take),
                    dst.get_mut(*pos..*pos + take),
                ) {
                    out.copy_from_slice(src);
                }
                self.wire_rx_pos = self.wire_rx_pos.saturating_add(take);
                *pos = pos.saturating_add(take);
                continue;
            }
            self.wire_rx_pos = 0;
            self.wire_rx_len = 0;
            let mut rbuf = ReadBuf::new(&mut self.wire_rx_buf);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(false));
                    }
                    self.wire_rx_len = n;
                }
            }
        }
        Poll::Ready(Ok(true))
    }
}

impl AsyncRead for XoSsTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut total_copied = 0usize;

        loop {
            if this.read_pos < this.read_buf.len() {
                let rem = this.read_buf.get(this.read_pos..).unwrap_or(&[]);
                let n = rem.len().min(buf.remaining());
                if let Some(src) = rem.get(..n) {
                    buf.put_slice(src);
                }
                this.read_pos = this.read_pos.saturating_add(n);
                total_copied = total_copied.saturating_add(n);
                if this.read_pos >= this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            // Take ownership of phase temporarily to borrow `this.fill_from_wire` cleanly.
            let phase = std::mem::replace(&mut this.rx_phase, SsRxPhase::Eof);
            match phase {
                SsRxPhase::Eof => {
                    this.rx_phase = SsRxPhase::Eof;
                    return Poll::Ready(Ok(()));
                }
                SsRxPhase::RespSalt { buf: mut buf_s, mut pos } => {
                    let filled = this.fill_from_wire(cx, &mut buf_s, &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.rx_phase = SsRxPhase::RespSalt { buf: buf_s, pos };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.rx_phase = SsRxPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => match this.kind.category() {
                            CipherCategory::Aead => {
                                let dec = SsCipher::V1(V1Cipher::new(this.kind, &this.key, &buf_s));
                                let hdr_total = 2 + dec.tag_len();
                                this.dec = Some(dec);
                                this.rx_phase = SsRxPhase::ChunkLen {
                                    buf: [0u8; 34],
                                    pos: 0,
                                    total: hdr_total,
                                };
                            }
                            CipherCategory::Aead2022 => {
                                let dec = SsCipher::V2(V2TcpCipher::new(this.kind, &this.key, &buf_s));
                                let tag = dec.tag_len();
                                let salt_len = this.kind.salt_len();
                                let hdr_total = 1 + 8 + salt_len + 2 + tag;
                                this.dec = Some(dec);
                                this.rx_phase = SsRxPhase::Resp2022Hdr {
                                    buf: vec![0u8; hdr_total],
                                    pos: 0,
                                };
                            }
                            _ => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "unsupported SS category",
                                )));
                            }
                        },
                    }
                }
                SsRxPhase::Resp2022Hdr { buf: mut buf_h, mut pos } => {
                    let filled = this.fill_from_wire(cx, &mut buf_h, &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.rx_phase = SsRxPhase::Resp2022Hdr { buf: buf_h, pos };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.rx_phase = SsRxPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let Some(dec) = this.dec.as_mut() else {
                                return Poll::Ready(Err(io::Error::other("missing SS-2022 dec")));
                            };
                            if !dec.decrypt_in_place(&mut buf_h) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "SS-2022 response header decryption failed",
                                )));
                            }
                            if buf_h.first().copied() != Some(0x01) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "SS-2022 response header invalid type",
                                )));
                            }
                            let ts_bytes: [u8; 8] = buf_h
                                .get(1..9)
                                .and_then(|s| s.try_into().ok())
                                .ok_or_else(|| {
                                    io::Error::new(io::ErrorKind::InvalidData, "bad ts")
                                })?;
                            let ts = u64::from_be_bytes(ts_bytes);
                            if let Err(e) = validate_ss2022_timestamp(ts, current_unix_secs()) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    e.to_string(),
                                )));
                            }
                            let salt_len = this.kind.salt_len();
                            if let Some(exp_salt) = &this.expected_req_salt {
                                let echoed = buf_h.get(9..9 + salt_len).unwrap_or(&[]);
                                if let Err(e) = verify_ss2022_response_salt(exp_salt, echoed) {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )));
                                }
                            }
                            let init_len_slice =
                                buf_h.get(9 + salt_len..11 + salt_len).unwrap_or(&[0, 0]);
                            let init_len = u16::from_be_bytes([
                                init_len_slice.first().copied().unwrap_or(0),
                                init_len_slice.get(1).copied().unwrap_or(0),
                            ]) as usize;
                            let tag = dec.tag_len();
                            if init_len > 0 {
                                this.rx_phase = SsRxPhase::Resp2022Init {
                                    buf: vec![0u8; init_len + tag],
                                    pos: 0,
                                    init_len,
                                };
                            } else {
                                this.rx_phase = SsRxPhase::ChunkLen {
                                    buf: [0u8; 34],
                                    pos: 0,
                                    total: 2 + tag,
                                };
                            }
                        }
                    }
                }
                SsRxPhase::Resp2022Init {
                    buf: mut buf_i,
                    mut pos,
                    init_len,
                } => {
                    let filled = this.fill_from_wire(cx, &mut buf_i, &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.rx_phase = SsRxPhase::Resp2022Init {
                                buf: buf_i,
                                pos,
                                init_len,
                            };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.rx_phase = SsRxPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let Some(dec) = this.dec.as_mut() else {
                                return Poll::Ready(Err(io::Error::other("missing SS-2022 dec")));
                            };
                            if !dec.decrypt_in_place(&mut buf_i) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "SS-2022 initial payload decrypt failed",
                                )));
                            }
                            let tag = dec.tag_len();
                            buf_i.truncate(init_len);
                            let take = buf_i.len().min(buf.remaining());
                            if let Some(src) = buf_i.get(..take) {
                                buf.put_slice(src);
                            }
                            total_copied = total_copied.saturating_add(take);
                            if take < buf_i.len() {
                                this.read_buf = buf_i;
                                this.read_pos = take;
                            }
                            this.rx_phase = SsRxPhase::ChunkLen {
                                buf: [0u8; 34],
                                pos: 0,
                                total: 2 + tag,
                            };
                            if buf.remaining() == 0 {
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
                SsRxPhase::ChunkLen {
                    buf: mut buf_l,
                    mut pos,
                    total,
                } => {
                    let target_slice = buf_l.get_mut(..total).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "SS tag len exceeds cap")
                    })?;
                    let filled = this.fill_from_wire(cx, target_slice, &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.rx_phase = SsRxPhase::ChunkLen {
                                buf: buf_l,
                                pos,
                                total,
                            };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.rx_phase = SsRxPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let Some(dec) = this.dec.as_mut() else {
                                return Poll::Ready(Err(io::Error::other("missing SS dec")));
                            };
                            let Some(len_slice) = buf_l.get_mut(..total) else {
                                return Poll::Ready(Err(io::Error::other("bad SS len slice")));
                            };
                            if !dec.decrypt_in_place(len_slice) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "SS AEAD chunk length decryption failed",
                                )));
                            }
                            let plen = u16::from_be_bytes([buf_l[0], buf_l[1]]) as usize;
                            if plen > MAX_SS_CHUNK_LEN {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "SS chunk length exceeds 0x3FFF",
                                )));
                            }
                            let body_total = plen + dec.tag_len();
                            this.chunk_scratch.resize(body_total, 0);
                            this.rx_phase = SsRxPhase::ChunkBody {
                                pos: 0,
                                plen,
                                total: body_total,
                            };
                        }
                    }
                }
                SsRxPhase::ChunkBody {
                    mut pos,
                    plen,
                    total,
                } => {
                    let mut scratch = std::mem::take(&mut this.chunk_scratch);
                    if scratch.len() < total {
                        scratch.resize(total, 0);
                    }
                    let filled = this.fill_from_wire(cx, &mut scratch[..total], &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.chunk_scratch = scratch;
                            this.rx_phase = SsRxPhase::ChunkBody { pos, plen, total };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => {
                            this.chunk_scratch = scratch;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(false)) => {
                            this.chunk_scratch = scratch;
                            this.rx_phase = SsRxPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let Some(dec) = this.dec.as_mut() else {
                                this.chunk_scratch = scratch;
                                return Poll::Ready(Err(io::Error::other("missing SS dec")));
                            };
                            if !dec.decrypt_in_place(&mut scratch[..total]) {
                                this.chunk_scratch = scratch;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "SS AEAD chunk payload decryption failed",
                                )));
                            }
                            let hdr_total = 2 + dec.tag_len();
                            let plain = scratch.get(..plen).unwrap_or(&[]);
                            let take = plain.len().min(buf.remaining());
                            if let Some(src) = plain.get(..take) {
                                buf.put_slice(src);
                            }
                            total_copied = total_copied.saturating_add(take);
                            if take < plain.len()
                                && let Some(rem) = plain.get(take..)
                            {
                                this.read_buf.clear();
                                this.read_buf.extend_from_slice(rem);
                                this.read_pos = 0;
                            }
                            this.chunk_scratch = scratch;
                            this.rx_phase = SsRxPhase::ChunkLen {
                                buf: [0u8; 34],
                                pos: 0,
                                total: hdr_total,
                            };
                            if buf.remaining() == 0 {
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for XoSsTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.write_pos < this.pending_write.len() {
            let rem = this.pending_write.get(this.write_pos..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.pending_write.clear();
        this.write_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Batch up to 4 × 16 KiB chunks into one contiguous write buffer (desktop).
        let batch_len = buf.len().min(SS_WRITE_BATCH_CAP);
        let mut offset = 0usize;
        while offset < batch_len {
            let chunk_len = (batch_len - offset).min(MAX_SS_CHUNK_LEN);
            let slice = buf.get(offset..offset + chunk_len).unwrap_or(&[]);
            seal_chunk_into(&mut this.enc, slice, &mut this.pending_write)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            offset = offset.saturating_add(chunk_len);
        }

        while this.write_pos < this.pending_write.len() {
            let rem = this.pending_write.get(this.write_pos..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Ready(Ok(batch_len)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.pending_write.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(batch_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_pos < this.pending_write.len() {
            let rem = this.pending_write.get(this.write_pos..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.pending_write.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct XoSsUdpRelay {
    socket: Arc<UdpSocket>,
    kind: CipherKind,
    key: Vec<u8>,
    session_id: u64,
    next_packet_id: AtomicU64,
}

impl XoUdpRelay for XoSsUdpRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>> {
        let mut addr_wire = Vec::with_capacity(32);
        let enc_res = dst.encode_socks5(&mut addr_wire);
        let payload_vec = payload.to_vec();
        Box::pin(async move {
            enc_res?;
            match self.kind.category() {
                CipherCategory::Aead => {
                    let salt_len = self.kind.salt_len();
                    let mut salt = vec![0u8; salt_len];
                    fill_random(&mut salt)?;
                    let mut cipher = V1Cipher::new(self.kind, &self.key, &salt);
                    let plain_len = addr_wire.len() + payload_vec.len();
                    let mut body = vec![0u8; plain_len + cipher.tag_len()];
                    if let Some(a) = body.get_mut(..addr_wire.len()) {
                        a.copy_from_slice(&addr_wire);
                    }
                    if let Some(p) = body.get_mut(addr_wire.len()..plain_len) {
                        p.copy_from_slice(&payload_vec);
                    }
                    cipher.encrypt_packet(&mut body);
                    let mut pkt = Vec::with_capacity(salt.len() + body.len());
                    pkt.extend_from_slice(&salt);
                    pkt.extend_from_slice(&body);
                    let _ = self.socket.send(&pkt).await?;
                    Ok(())
                }
                CipherCategory::Aead2022 => {
                    let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
                    let ts = current_unix_secs();
                    let cipher = V2UdpCipher::new(self.kind, &self.key, self.session_id);
                    let tag = self.kind.tag_len();

                    if self.kind == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 {
                        // XChaCha20-Poly1305: 24B random nonce + AEAD(session_id(8)+packet_id(8)+type(1)+ts(8)+padlen(2)+addr+payload)
                        let mut nonce = [0u8; 24];
                        fill_random(&mut nonce)?;
                        let plain_len = 8 + 8 + 1 + 8 + 2 + addr_wire.len() + payload_vec.len();
                        let mut body = vec![0u8; plain_len + tag];
                        if let Some(s) = body.get_mut(0..8) {
                            s.copy_from_slice(&self.session_id.to_be_bytes());
                        }
                        if let Some(p) = body.get_mut(8..16) {
                            p.copy_from_slice(&packet_id.to_be_bytes());
                        }
                        if let Some(ty) = body.get_mut(16) {
                            *ty = 0x00;
                        }
                        if let Some(t) = body.get_mut(17..25) {
                            t.copy_from_slice(&ts.to_be_bytes());
                        }
                        // padlen = 0 at [25..27]
                        let a_start = 27;
                        if let Some(a) = body.get_mut(a_start..a_start + addr_wire.len()) {
                            a.copy_from_slice(&addr_wire);
                        }
                        let p_start = a_start + addr_wire.len();
                        if let Some(p) = body.get_mut(p_start..p_start + payload_vec.len()) {
                            p.copy_from_slice(&payload_vec);
                        }
                        cipher.encrypt_packet(&nonce, &mut body);
                        let mut pkt = Vec::with_capacity(24 + body.len());
                        pkt.extend_from_slice(&nonce);
                        pkt.extend_from_slice(&body);
                        let _ = self.socket.send(&pkt).await?;
                    } else {
                        // AES-*-GCM SIP022 UDP: 16B header (session_id(8)+packet_id(8)) + AEAD body using nonce=packet_id padded
                        let mut nonce = [0u8; 12];
                        if let Some(n) = nonce.get_mut(4..12) {
                            n.copy_from_slice(&packet_id.to_be_bytes());
                        }
                        let plain_len = 1 + 8 + 2 + addr_wire.len() + payload_vec.len();
                        let mut body = vec![0u8; plain_len + tag];
                        if let Some(ty) = body.get_mut(0) {
                            *ty = 0x00;
                        }
                        if let Some(t) = body.get_mut(1..9) {
                            t.copy_from_slice(&ts.to_be_bytes());
                        }
                        let a_start = 11;
                        if let Some(a) = body.get_mut(a_start..a_start + addr_wire.len()) {
                            a.copy_from_slice(&addr_wire);
                        }
                        let p_start = a_start + addr_wire.len();
                        if let Some(p) = body.get_mut(p_start..p_start + payload_vec.len()) {
                            p.copy_from_slice(&payload_vec);
                        }
                        cipher.encrypt_packet(&nonce, &mut body);
                        let mut pkt = Vec::with_capacity(16 + body.len());
                        pkt.extend_from_slice(&self.session_id.to_be_bytes());
                        pkt.extend_from_slice(&packet_id.to_be_bytes());
                        pkt.extend_from_slice(&body);
                        let _ = self.socket.send(&pkt).await?;
                    }
                    Ok(())
                }
                _ => Err(XoError::TransportError("unsupported SS UDP category".into())),
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>> {
        Box::pin(async move {
            let mut raw = vec![0u8; 65_535];
            let n = self.socket.recv(&mut raw).await?;
            let pkt = raw
                .get(..n)
                .ok_or_else(|| XoError::TransportError("SS UDP recv overflow".into()))?;

            match self.kind.category() {
                CipherCategory::Aead => {
                    let salt_len = self.kind.salt_len();
                    let tag = self.kind.tag_len();
                    if pkt.len() < salt_len + tag {
                        return Err(XoError::TransportError("SS UDP packet too short".into()));
                    }
                    let salt = pkt.get(..salt_len).unwrap_or(&[]);
                    let mut body = pkt.get(salt_len..).unwrap_or(&[]).to_vec();
                    let mut cipher = V1Cipher::new(self.kind, &self.key, salt);
                    if !cipher.decrypt_packet(&mut body) {
                        return Err(XoError::TransportError("SS UDP decrypt failed".into()));
                    }
                    body.truncate(body.len().saturating_sub(tag));
                    let (addr, consumed) = XoTargetAddr::decode_socks5_slice(&body)?;
                    let payload = body.get(consumed..).unwrap_or(&[]);
                    let copy_len = payload.len().min(buf.len());
                    if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), payload.get(..copy_len)) {
                        dst.copy_from_slice(src);
                    }
                    Ok((copy_len, addr))
                }
                CipherCategory::Aead2022 => {
                    let tag = self.kind.tag_len();
                    if self.kind == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 {
                        if pkt.len() < 24 + tag + 27 {
                            return Err(XoError::TransportError("SS-2022 chacha UDP too short".into()));
                        }
                        let nonce = pkt.get(..24).unwrap_or(&[]);
                        let mut body = pkt.get(24..).unwrap_or(&[]).to_vec();
                        let cipher = V2UdpCipher::new(self.kind, &self.key, 0);
                        if !cipher.decrypt_packet(nonce, &mut body) {
                            return Err(XoError::TransportError("SS-2022 chacha UDP decrypt failed".into()));
                        }
                        body.truncate(body.len().saturating_sub(tag));
                        let ts_bytes: [u8; 8] = body
                            .get(17..25)
                            .and_then(|s| s.try_into().ok())
                            .ok_or_else(|| XoError::TransportError("missing ts".into()))?;
                        validate_ss2022_timestamp(u64::from_be_bytes(ts_bytes), current_unix_secs())?;
                        // client_session_id echoed at [25..33], pad_len at [33..35]
                        let pad_len = u16::from_be_bytes([
                            body.get(33).copied().unwrap_or(0),
                            body.get(34).copied().unwrap_or(0),
                        ]) as usize;
                        let addr_start = 35usize.saturating_add(pad_len);
                        let rest = body.get(addr_start..).unwrap_or(&[]);
                        let (addr, consumed) = XoTargetAddr::decode_socks5_slice(rest)?;
                        let payload = rest.get(consumed..).unwrap_or(&[]);
                        let copy_len = payload.len().min(buf.len());
                        if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), payload.get(..copy_len)) {
                            dst.copy_from_slice(src);
                        }
                        Ok((copy_len, addr))
                    } else {
                        if pkt.len() < 16 + tag + 19 {
                            return Err(XoError::TransportError("SS-2022 aes UDP too short".into()));
                        }
                        let sid_bytes: [u8; 8] = pkt
                            .get(0..8)
                            .and_then(|s| s.try_into().ok())
                            .ok_or_else(|| XoError::TransportError("missing sid".into()))?;
                        let pid_bytes: [u8; 8] = pkt
                            .get(8..16)
                            .and_then(|s| s.try_into().ok())
                            .ok_or_else(|| XoError::TransportError("missing pid".into()))?;
                        let mut nonce = [0u8; 12];
                        if let Some(n) = nonce.get_mut(4..12) {
                            n.copy_from_slice(&pid_bytes);
                        }
                        let mut body = pkt.get(16..).unwrap_or(&[]).to_vec();
                        let cipher = V2UdpCipher::new(self.kind, &self.key, u64::from_be_bytes(sid_bytes));
                        if !cipher.decrypt_packet(&nonce, &mut body) {
                            return Err(XoError::TransportError("SS-2022 aes UDP decrypt failed".into()));
                        }
                        body.truncate(body.len().saturating_sub(tag));
                        let ts_bytes: [u8; 8] = body
                            .get(1..9)
                            .and_then(|s| s.try_into().ok())
                            .ok_or_else(|| XoError::TransportError("missing ts".into()))?;
                        validate_ss2022_timestamp(u64::from_be_bytes(ts_bytes), current_unix_secs())?;
                        let pad_len = u16::from_be_bytes([
                            body.get(17).copied().unwrap_or(0),
                            body.get(18).copied().unwrap_or(0),
                        ]) as usize;
                        let addr_start = 19usize.saturating_add(pad_len);
                        let rest = body.get(addr_start..).unwrap_or(&[]);
                        let (addr, consumed) = XoTargetAddr::decode_socks5_slice(rest)?;
                        let payload = rest.get(consumed..).unwrap_or(&[]);
                        let copy_len = payload.len().min(buf.len());
                        if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), payload.get(..copy_len)) {
                            dst.copy_from_slice(src);
                        }
                        Ok((copy_len, addr))
                    }
                }
                _ => Err(XoError::TransportError("unsupported SS UDP category".into())),
            }
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn ss2022_timestamp_and_salt_guards_reject_replay_and_skew() {
        assert!(validate_ss2022_timestamp(1000, 1020).is_ok());
        assert_eq!(
            validate_ss2022_timestamp(1000, 1031).unwrap_err().code(),
            "XO_REPLAY_DETECTED"
        );
        assert!(verify_ss2022_response_salt(b"1234567890abcdef", b"1234567890abcdef").is_ok());
        assert_eq!(
            verify_ss2022_response_salt(b"1234567890abcdef", b"1234567890abcdee")
                .unwrap_err()
                .code(),
            "XO_REPLAY_DETECTED"
        );
    }

    #[test]
    fn v1_and_v2_cipher_key_derivation_and_chunk_roundtrip() {
        let k_v1 = derive_master_key(CipherKind::AES_256_GCM, "my-pass").unwrap();
        assert_eq!(k_v1.len(), 32);

        let psk32 = STANDARD.encode([0x42u8; 32]);
        let k_v2 = derive_master_key(CipherKind::AEAD2022_BLAKE3_AES_256_GCM, &psk32).unwrap();
        assert_eq!(k_v2.len(), 32);

        let salt = [7u8; 32];
        let mut enc = SsCipher::V2(V2TcpCipher::new(
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            &k_v2,
            &salt,
        ));
        let mut dec = SsCipher::V2(V2TcpCipher::new(
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            &k_v2,
            &salt,
        ));
        let mut sealed = Vec::new();
        seal_chunk_into(&mut enc, b"hello ss2022", &mut sealed).unwrap();
        let tag = dec.tag_len();
        let mut len_part = sealed[..2 + tag].to_vec();
        assert!(dec.decrypt_in_place(&mut len_part));
        let plen = u16::from_be_bytes([len_part[0], len_part[1]]) as usize;
        assert_eq!(plen, 12);
        let mut body_part = sealed[2 + tag..].to_vec();
        assert!(dec.decrypt_in_place(&mut body_part));
        assert_eq!(&body_part[..plen], b"hello ss2022");
    }

    #[tokio::test]
    async fn ss_tcp_stream_wire_readahead_and_batched_write_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let key = derive_master_key(CipherKind::AES_256_GCM, "test-pass").unwrap();
        let req_salt = [0x11u8; 32];
        let resp_salt = [0x22u8; 32];
        let enc_client = SsCipher::V1(V1Cipher::new(CipherKind::AES_256_GCM, &key, &req_salt));
        let mut dec_server = SsCipher::V1(V1Cipher::new(CipherKind::AES_256_GCM, &key, &req_salt));
        let mut enc_server = SsCipher::V1(V1Cipher::new(CipherKind::AES_256_GCM, &key, &resp_salt));

        let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
        let mut client = XoSsTcpStream::new(
            Box::new(client_io),
            CipherKind::AES_256_GCM,
            key,
            enc_client,
            None,
        );

        // Send 40 KiB (> 2 SS chunks) in a single write to test 4x batched chunking + readahead.
        let payload: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();
        let payload_expected = payload.clone();

        let server_task = tokio::spawn(async move {
            // Read and decrypt all chunks sent by client until 40_000 bytes received
            let mut got = Vec::with_capacity(40_000);
            let tag = dec_server.tag_len();
            while got.len() < 40_000 {
                let mut lbuf = vec![0u8; 2 + tag];
                server_io.read_exact(&mut lbuf).await.unwrap();
                assert!(dec_server.decrypt_in_place(&mut lbuf));
                let plen = u16::from_be_bytes([lbuf[0], lbuf[1]]) as usize;
                let mut body = vec![0u8; plen + tag];
                server_io.read_exact(&mut body).await.unwrap();
                assert!(dec_server.decrypt_in_place(&mut body));
                got.extend_from_slice(&body[..plen]);
            }
            assert_eq!(got, payload_expected);

            // Echo back with resp_salt + multiple chunks in one burst
            let mut wire = Vec::new();
            wire.extend_from_slice(&resp_salt);
            for chunk in got.chunks(MAX_SS_CHUNK_LEN) {
                seal_chunk_into(&mut enc_server, chunk, &mut wire).unwrap();
            }
            server_io.write_all(&wire).await.unwrap();
            server_io.flush().await.unwrap();
        });

        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();

        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        server_task.await.unwrap();
    }
}
