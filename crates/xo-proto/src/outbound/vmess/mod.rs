//! `XoVmessOutbound` — Tier 2 VMess AEAD client (strictly enforces `alterId == 0`).

pub mod header;
pub mod kdf;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;
use xo_core::XoError;

use crate::addr::XoEndpoint;
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay};
use crate::transport::grpc::{XoGrpcConfig, XoGrpcH2Pool, dial_grpc_pooled};
use crate::transport::httpupgrade::upgrade_http_upgrade;
use crate::transport::ws::{XoWsConfig, upgrade_websocket};
use header::{XoVmessSecurity, open_vmess_response_header, seal_vmess_aead_header};

/// Wire readahead buffer size for VMess AEAD stream decryption.
const VMESS_WIRE_RX_BUF: usize = if cfg!(feature = "ios-low-mem") {
    8 * 1024
} else {
    64 * 1024
};

const VMESS_CHUNK_MAX_PLAIN: usize = 16_000;

/// Maximum plaintext bytes batched per `poll_write` (4 × 16 KiB on desktop).
const VMESS_WRITE_BATCH_CAP: usize = if cfg!(feature = "ios-low-mem") {
    VMESS_CHUNK_MAX_PLAIN
} else {
    VMESS_CHUNK_MAX_PLAIN * 4
};

/// Carrier transport layer wrapped beneath VMess AEAD.
#[derive(Debug, Clone)]
pub enum XoVmessCarrier {
    /// Raw TCP (optionally wrapped by TLS).
    Raw,
    /// WebSocket framing over TLS/plain TCP.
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

/// VMess AEAD outbound connector with carrier support, first-packet coalescing,
/// 64 KiB wire readahead, and multi-chunk batched writes.
pub struct XoVmessOutbound {
    label: String,
    endpoint: XoEndpoint,
    uuid_bytes: [u8; 16],
    security_cipher: XoVmessSecurity,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
    carrier: XoVmessCarrier,
    grpc_pool: Arc<XoGrpcH2Pool>,
}

impl XoVmessOutbound {
    /// Construct a validated VMess AEAD outbound; explicitly rejects legacy `alterId > 0`.
    pub fn new(
        label: String,
        endpoint: XoEndpoint,
        uuid_str: &str,
        alter_id: u16,
        security_cipher_str: &str,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Result<Self, XoError> {
        if alter_id != 0 {
            return Err(XoError::InvalidConfig(
                "Legacy VMess MD5 alterId > 0 is unsupported; use AEAD alterId=0".into(),
            ));
        }
        let parsed = Uuid::parse_str(uuid_str.trim())
            .map_err(|_| XoError::InvalidConfig("invalid VMess UUID".into()))?;
        let security_cipher = XoVmessSecurity::parse(security_cipher_str)?;
        Ok(Self {
            label,
            endpoint,
            uuid_bytes: *parsed.as_bytes(),
            security_cipher,
            transport,
            security,
            carrier: XoVmessCarrier::Raw,
            grpc_pool: Arc::new(XoGrpcH2Pool::new()),
        })
    }

    /// Attach a carrier transport (`WebSocket` / `HttpUpgrade` / `Grpc`).
    #[must_use]
    pub fn with_carrier(mut self, carrier: XoVmessCarrier) -> Self {
        self.carrier = carrier;
        self
    }

    async fn open_carrier(&self, ctx: &mut XoDialContext) -> Result<Box<dyn XoStream>, XoError> {
        match &self.carrier {
            XoVmessCarrier::Raw => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let secured = self.security.wrap(raw, &self.endpoint.host).await?;
                Ok(secured.stream)
            }
            XoVmessCarrier::WebSocket(ws_cfg) => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let sni = if ws_cfg.host.trim().is_empty() {
                    self.endpoint.host.as_str()
                } else {
                    ws_cfg.host.as_str()
                };
                let secured = self.security.wrap(raw, sni).await?;
                upgrade_websocket(secured.stream, ws_cfg, None).await
            }
            XoVmessCarrier::HttpUpgrade {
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
            XoVmessCarrier::Grpc(grpc_cfg) => {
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
}

impl XoOutbound for XoVmessOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        Box::pin(async move {
            let stream = self.open_carrier(ctx).await?;

            let mut rng_buf = [0u8; 45];
            getrandom::fill(&mut rng_buf)
                .map_err(|e| XoError::TransportError(format!("vmess rng: {e}")))?;
            let mut rand_bytes = [0u8; 4];
            rand_bytes.copy_from_slice(&rng_buf[0..4]);
            let mut conn_nonce = [0u8; 8];
            conn_nonce.copy_from_slice(&rng_buf[4..12]);
            let mut req_key = [0u8; 16];
            req_key.copy_from_slice(&rng_buf[12..28]);
            let mut req_iv = [0u8; 16];
            req_iv.copy_from_slice(&rng_buf[28..44]);
            let resp_auth_v = rng_buf[44];
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let sealed = seal_vmess_aead_header(
                &self.uuid_bytes,
                self.security_cipher,
                &ctx.target,
                false,
                ts,
                u32::from_be_bytes(rand_bytes),
                conn_nonce,
                req_key,
                req_iv,
                resp_auth_v,
            )?;
            // Coalesce sealed AEAD request header with the first encrypted payload chunk.
            let wrapped = XoVmessAeadStream::new_with_header(
                stream,
                self.security_cipher,
                sealed.req_key,
                sealed.req_iv,
                sealed.resp_auth_v,
                sealed.wire_bytes,
            )?;
            Ok(Box::new(wrapped) as Box<dyn XoStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async {
            Err(XoError::InvalidConfig(
                "VMess UDP relay requires session codec binding".into(),
            ))
        })
    }
}

enum VmessChunkCipher {
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
    Plain,
}

impl VmessChunkCipher {
    fn from_security(sec: XoVmessSecurity, key_16: &[u8; 16]) -> Result<Self, XoError> {
        match sec {
            XoVmessSecurity::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(key_16)
                    .map_err(|_| XoError::InvalidConfig("vmess aes-128-gcm key init".into()))?;
                Ok(Self::Aes128Gcm(Box::new(c)))
            }
            XoVmessSecurity::ChaCha20Poly1305 => {
                let k1 = md5_16(key_16);
                let k2 = md5_16(&k1);
                let mut key32 = [0u8; 32];
                key32[..16].copy_from_slice(&k1);
                key32[16..].copy_from_slice(&k2);
                let c = ChaCha20Poly1305::new_from_slice(&key32)
                    .map_err(|_| XoError::InvalidConfig("vmess chacha20 key init".into()))?;
                Ok(Self::ChaCha20Poly1305(Box::new(c)))
            }
            XoVmessSecurity::None | XoVmessSecurity::Zero => Ok(Self::Plain),
        }
    }

    fn is_aead(&self) -> bool {
        !matches!(self, Self::Plain)
    }

    fn seal(&self, count: u16, iv: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>, io::Error> {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv[2..12]);
        match self {
            Self::Aes128Gcm(c) => c
                .encrypt(&AesNonce::from(nonce), plain)
                .map_err(|_| io::Error::other("vmess aes-128-gcm seal failed")),
            Self::ChaCha20Poly1305(c) => c
                .encrypt(&ChaChaNonce::from(nonce), plain)
                .map_err(|_| io::Error::other("vmess chacha20 seal failed")),
            Self::Plain => Ok(plain.to_vec()),
        }
    }

    fn open(&self, count: u16, iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, io::Error> {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv[2..12]);
        match self {
            Self::Aes128Gcm(c) => c
                .decrypt(&AesNonce::from(nonce), ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vmess aes-128-gcm open failed")),
            Self::ChaCha20Poly1305(c) => c
                .decrypt(&ChaChaNonce::from(nonce), ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vmess chacha20 open failed")),
            Self::Plain => Ok(ct.to_vec()),
        }
    }
}

fn md5_16(input: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    let d = md5::Md5::digest(input);
    let mut out = [0u8; 16];
    out.copy_from_slice(d.as_slice());
    out
}

fn sha256_16(input: &[u8]) -> [u8; 16] {
    let d = Sha256::digest(input);
    let mut out = [0u8; 16];
    if let Some(s) = d.as_slice().get(..16) {
        out.copy_from_slice(s);
    }
    out
}

/// Minimal FIPS 202 SHAKE128 XOF stream for VMess AEAD `Opt(M)` chunk length masking.
struct ShakeMask {
    state: [u64; 25],
    buf: [u8; 168],
    pos: usize,
}

impl ShakeMask {
    fn new(iv: &[u8; 16]) -> Self {
        const RATE: usize = 168;
        let mut block = [0u8; RATE];
        block[..16].copy_from_slice(iv);
        block[16] = 0x1f;
        block[RATE - 1] |= 0x80;
        let mut state = [0u64; 25];
        for (i, chunk) in block.chunks_exact(8).enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            state[i] ^= u64::from_le_bytes(b);
        }
        keccak_f1600(&mut state);
        let mut buf = [0u8; RATE];
        for (i, w) in state.iter().take(RATE / 8).enumerate() {
            buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Self { state, buf, pos: 0 }
    }

    fn next_u16(&mut self) -> u16 {
        let b0 = self.next_byte();
        let b1 = self.next_byte();
        u16::from_be_bytes([b0, b1])
    }

    fn next_byte(&mut self) -> u8 {
        if self.pos >= 168 {
            keccak_f1600(&mut self.state);
            for (i, w) in self.state.iter().take(21).enumerate() {
                self.buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
            }
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }
}

fn keccak_f1600(st: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a,
        0x8000_0000_8000_8000, 0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
        0x8000_0000_8000_8081, 0x8000_0000_0000_8009, 0x0000_0000_0000_008a,
        0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
        0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089,
        0x8000_0000_0000_8003, 0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
        0x0000_0000_0000_800a, 0x8000_0000_8000_000a, 0x8000_0000_8000_8081,
        0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];

    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let t = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                st[y + x] ^= t;
            }
        }
        let mut last = st[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = st[j];
            st[j] = last.rotate_left(RHO[i]);
            last = tmp;
        }
        for y in (0..25).step_by(5) {
            let t = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
            for x in 0..5 {
                st[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

enum VmessReadPhase {
    RespLenHdr { buf: [u8; 18], pos: usize },
    RespBodyHdr { enc_len_18: [u8; 18], buf: [u8; 20], pos: usize },
    ChunkLen { buf: [u8; 2], pos: usize },
    ChunkBody { pos: usize, total: usize },
    Eof,
}

/// Framed VMess AEAD data-plane stream (`AES-128-GCM` / `ChaCha20-Poly1305` / `none`)
/// with 64 KiB wire readahead (`8 KiB` iOS), multi-chunk coalescing reads, and
/// 4× batched multi-chunk writes.
pub struct XoVmessAeadStream {
    inner: Box<dyn XoStream>,
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    expected_resp_v: u8,
    tx_cipher: VmessChunkCipher,
    rx_cipher: VmessChunkCipher,
    tx_mask: ShakeMask,
    rx_mask: ShakeMask,
    tx_count: u16,
    rx_count: u16,
    // Wire readahead buffer
    wire_rx_buf: Vec<u8>,
    wire_rx_pos: usize,
    wire_rx_len: usize,
    // Read buffers
    read_phase: VmessReadPhase,
    chunk_scratch: Vec<u8>,
    read_plain: Vec<u8>,
    read_plain_off: usize,
    // Write buffers (holds optional coalesced AEAD header on first write)
    pending_header: Option<Vec<u8>>,
    write_buf: Vec<u8>,
    write_off: usize,
    eof_sent: bool,
}

impl XoVmessAeadStream {
    /// Wrap a post-header VMess transport stream with AEAD chunk encryption & response verification.
    pub fn new(
        inner: Box<dyn XoStream>,
        security: XoVmessSecurity,
        req_key: [u8; 16],
        req_iv: [u8; 16],
        expected_resp_v: u8,
    ) -> Result<Self, XoError> {
        Self::new_with_header(inner, security, req_key, req_iv, expected_resp_v, Vec::new())
    }

    /// Wrap a VMess transport stream with an optional sealed request header
    /// coalesced into the first encrypted chunk write.
    pub fn new_with_header(
        inner: Box<dyn XoStream>,
        security: XoVmessSecurity,
        req_key: [u8; 16],
        req_iv: [u8; 16],
        expected_resp_v: u8,
        header: Vec<u8>,
    ) -> Result<Self, XoError> {
        let resp_key = sha256_16(&req_key);
        let resp_iv = sha256_16(&req_iv);
        let tx_cipher = VmessChunkCipher::from_security(security, &req_key)?;
        let rx_cipher = VmessChunkCipher::from_security(security, &resp_key)?;
        Ok(Self {
            inner,
            req_iv,
            resp_key,
            resp_iv,
            expected_resp_v,
            tx_cipher,
            rx_cipher,
            tx_mask: ShakeMask::new(&req_iv),
            rx_mask: ShakeMask::new(&resp_iv),
            tx_count: 0,
            rx_count: 0,
            wire_rx_buf: vec![0u8; VMESS_WIRE_RX_BUF],
            wire_rx_pos: 0,
            wire_rx_len: 0,
            read_phase: VmessReadPhase::RespLenHdr {
                buf: [0u8; 18],
                pos: 0,
            },
            chunk_scratch: Vec::new(),
            read_plain: Vec::new(),
            read_plain_off: 0,
            pending_header: if header.is_empty() { None } else { Some(header) },
            write_buf: Vec::new(),
            write_off: 0,
            eof_sent: false,
        })
    }

    fn encode_chunk_to_write_buf(&mut self, plain: &[u8]) -> Result<(), io::Error> {
        let ct = self.tx_cipher.seal(self.tx_count, &self.req_iv, plain)?;
        self.tx_count = self.tx_count.wrapping_add(1);
        let wire_len = u16::try_from(ct.len())
            .map_err(|_| io::Error::other("vmess chunk exceeds u16"))?;
        let masked_len = wire_len ^ self.tx_mask.next_u16();
        self.write_buf.extend_from_slice(&masked_len.to_be_bytes());
        self.write_buf.extend_from_slice(&ct);
        Ok(())
    }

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

impl AsyncRead for XoVmessAeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Server-speaks-first safety (SSH/SMTP/MySQL): if read is polled while the
        // VMess AEAD request header hasn't been flushed yet, flush it immediately.
        if this.pending_header.is_some() {
            match Pin::new(&mut *this).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        let mut total_copied = 0usize;

        loop {
            if this.read_plain_off < this.read_plain.len() {
                let rem = this.read_plain.get(this.read_plain_off..).unwrap_or(&[]);
                let take = rem.len().min(buf.remaining());
                if let Some(slice) = rem.get(..take) {
                    buf.put_slice(slice);
                    this.read_plain_off = this.read_plain_off.saturating_add(take);
                    total_copied = total_copied.saturating_add(take);
                }
                if this.read_plain_off >= this.read_plain.len() {
                    this.read_plain.clear();
                    this.read_plain_off = 0;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            let phase = std::mem::replace(&mut this.read_phase, VmessReadPhase::Eof);
            match phase {
                VmessReadPhase::Eof => {
                    this.read_phase = VmessReadPhase::Eof;
                    return Poll::Ready(Ok(()));
                }
                VmessReadPhase::RespLenHdr { buf: mut buf_h, mut pos } => {
                    let filled = this.fill_from_wire(cx, &mut buf_h, &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.read_phase = VmessReadPhase::RespLenHdr { buf: buf_h, pos };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.read_phase = VmessReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            this.read_phase = VmessReadPhase::RespBodyHdr {
                                enc_len_18: buf_h,
                                buf: [0u8; 20],
                                pos: 0,
                            };
                        }
                    }
                }
                VmessReadPhase::RespBodyHdr {
                    enc_len_18,
                    buf: mut buf_b,
                    mut pos,
                } => {
                    let filled = this.fill_from_wire(cx, &mut buf_b, &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.read_phase = VmessReadPhase::RespBodyHdr {
                                enc_len_18,
                                buf: buf_b,
                                pos,
                            };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.read_phase = VmessReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let v = open_vmess_response_header(
                                &this.resp_key,
                                &this.resp_iv,
                                &enc_len_18,
                                &buf_b,
                            )
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                            if v != this.expected_resp_v {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VMess response auth_v mismatch",
                                )));
                            }
                            this.read_phase = VmessReadPhase::ChunkLen {
                                buf: [0u8; 2],
                                pos: 0,
                            };
                        }
                    }
                }
                VmessReadPhase::ChunkLen { buf: mut buf_l, mut pos } => {
                    let filled = this.fill_from_wire(cx, &mut buf_l, &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.read_phase = VmessReadPhase::ChunkLen { buf: buf_l, pos };
                            return if total_copied > 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => {
                            this.read_phase = VmessReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let masked = u16::from_be_bytes(buf_l);
                            let len = usize::from(masked ^ this.rx_mask.next_u16());
                            let tag_len = if this.rx_cipher.is_aead() { 16 } else { 0 };
                            if len == tag_len {
                                this.read_phase = VmessReadPhase::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            if len < tag_len {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VMess chunk length smaller than AEAD tag",
                                )));
                            }
                            this.chunk_scratch.resize(len, 0);
                            this.read_phase = VmessReadPhase::ChunkBody { pos: 0, total: len };
                        }
                    }
                }
                VmessReadPhase::ChunkBody { mut pos, total } => {
                    let mut scratch = std::mem::take(&mut this.chunk_scratch);
                    if scratch.len() < total {
                        scratch.resize(total, 0);
                    }
                    let filled = this.fill_from_wire(cx, &mut scratch[..total], &mut pos);
                    match filled {
                        Poll::Pending => {
                            this.chunk_scratch = scratch;
                            this.read_phase = VmessReadPhase::ChunkBody { pos, total };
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
                            this.read_phase = VmessReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {
                            let plain =
                                this.rx_cipher.open(this.rx_count, &this.resp_iv, &scratch[..total])?;
                            this.chunk_scratch = scratch;
                            this.rx_count = this.rx_count.wrapping_add(1);
                            let take = plain.len().min(buf.remaining());
                            if let Some(src) = plain.get(..take) {
                                buf.put_slice(src);
                            }
                            total_copied = total_copied.saturating_add(take);
                            if take < plain.len() {
                                this.read_plain = plain;
                                this.read_plain_off = take;
                            }
                            this.read_phase = VmessReadPhase::ChunkLen {
                                buf: [0u8; 2],
                                pos: 0,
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

impl AsyncWrite for XoVmessAeadStream {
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
                        "VMess inner write returned 0",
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

        if let Some(hdr) = this.pending_header.take() {
            this.write_buf.extend_from_slice(&hdr);
        }

        // Batch up to 4 × 16 KiB VMess chunks into one contiguous write buffer.
        let batch_len = buf.len().min(VMESS_WRITE_BATCH_CAP);
        let mut offset = 0usize;
        while offset < batch_len {
            let chunk_len = (batch_len - offset).min(VMESS_CHUNK_MAX_PLAIN);
            let slice = buf.get(offset..offset + chunk_len).unwrap_or(&[]);
            this.encode_chunk_to_write_buf(slice)?;
            offset = offset.saturating_add(chunk_len);
        }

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
        Poll::Ready(Ok(batch_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(hdr) = this.pending_header.take() {
            let mut merged = hdr;
            merged.extend_from_slice(&this.write_buf[this.write_off..]);
            this.write_buf = merged;
            this.write_off = 0;
        }
        while this.write_off < this.write_buf.len() {
            let rem = this.write_buf.get(this.write_off..).unwrap_or(&[]);
            match Pin::new(&mut this.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess flush write returned 0",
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
        if !this.eof_sent {
            if let Some(hdr) = this.pending_header.take() {
                this.write_buf.extend_from_slice(&hdr);
            }
            let _ = this.encode_chunk_to_write_buf(&[]);
            this.eof_sent = true;
        }
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
