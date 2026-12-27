//! VLESS wire encoding/decoding (`[version=0][16B UUID][addons_len][addons][cmd][port BE][atyp][addr]`)
//! supporting `cmd = 1 (TCP) / 2 (UDP) / 3 (Mux)`, response header stripping, and
//! explicit `XoError::FeatureDeferred` when `mlkem768x25519plus.*` encryption is configured.

pub mod encryption;
pub mod vision;
pub mod xudp;

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay};
use crate::transport::grpc::{XoGrpcConfig, XoGrpcH2Pool, dial_grpc_pooled};
use crate::transport::httpupgrade::upgrade_http_upgrade;
use crate::transport::ws::{XoWsConfig, upgrade_websocket};
use crate::transport::xhttp::{XoH2MuxPool, XoXHttpConfig, dial_xhttp_pooled};

/// Carrier transport layer wrapped beneath VLESS (and optional VLESS Encryption).
#[derive(Debug, Clone)]
pub enum XoVlessCarrier {
    /// Raw TCP (optionally wrapped by TLS / REALITY).
    Raw,
    /// HTTP/2 XHTTP (SplitHTTP) `stream-one` / `stream-up` / `packet-up`.
    XHttp(XoXHttpConfig),
    /// WebSocket framing over TLS/plain TCP.
    WebSocket(XoWsConfig),
    /// HTTPUpgrade `101 Switching Protocols` framing.
    HttpUpgrade {
        path: String,
        host: Option<String>,
        headers: std::collections::BTreeMap<String, String>,
    },
    /// HTTP/2 gRPC (`gun` / `multiMode`).
    Grpc(XoGrpcConfig),
}

/// VLESS command codes (note: VLESS order is `cmd -> port -> atyp -> addr`!).
pub const VLESS_CMD_TCP: u8 = 0x01;
/// VLESS UDP command.
pub const VLESS_CMD_UDP: u8 = 0x02;
/// VLESS Mux (`Mux.Cool` / `XUDP`) command.
pub const VLESS_CMD_MUX: u8 = 0x03;

/// Parse a hyphenated or bare hex UUID string into 16 raw bytes.
pub fn parse_uuid_bytes(raw: &str) -> Result<[u8; 16], XoError> {
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(XoError::ProxyAuthFailed("VLESS UUID must be 32 hex digits".into()));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 16];
    for i in 0..16 {
        let pair = bytes
            .get(i * 2..i * 2 + 2)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| XoError::ProxyAuthFailed("VLESS UUID invalid UTF-8".into()))?;
        let val = u8::from_str_radix(pair, 16)
            .map_err(|_| XoError::ProxyAuthFailed("VLESS UUID invalid hex".into()))?;
        if let Some(slot) = out.get_mut(i) {
            *slot = val;
        }
    }
    Ok(out)
}

/// Encode a VLESS request header.
///
/// Exact byte order (different from SOCKS5!):
/// `[0x00 version][16B uuid][addons_len][addons][cmd][port BE][atyp][addr]`
pub fn encode_vless_request(
    uuid: &[u8; 16],
    cmd: u8,
    target: &XoTargetAddr,
    flow: Option<&str>,
) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(64);
    out.push(0x00); // version
    out.extend_from_slice(uuid);

    // Optional protobuf Addons (`field 1 = string flow`) written inline (zero extra alloc).
    if let Some(f) = flow.filter(|s| !s.is_empty()) {
        let len_pos = out.len();
        out.push(0x00); // addons length placeholder
        out.push(0x0a); // field 1, wire type 2
        crate::transport::grpc::encode_varint(f.len() as u64, &mut out);
        out.extend_from_slice(f.as_bytes());
        let addons_len = out.len().saturating_sub(len_pos + 1);
        if let Some(slot) = out.get_mut(len_pos) {
            *slot = addons_len as u8;
        }
    } else {
        out.push(0x00);
    }

    out.push(cmd);
    if cmd == VLESS_CMD_MUX {
        // Mux.Cool ignores target port/addr in outer VLESS header; emit port=0, atyp=domain "v1.mux.cool"
        out.extend_from_slice(&0u16.to_be_bytes());
        out.push(0x02);
        let mux_host = b"v1.mux.cool";
        out.push(mux_host.len() as u8);
        out.extend_from_slice(mux_host);
        return Ok(out);
    }

    out.extend_from_slice(&target.port().to_be_bytes());
    match target {
        XoTargetAddr::Ipv4(ip, _) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        XoTargetAddr::Domain(dom, _) => {
            if dom.is_empty() || dom.len() > 255 {
                return Err(XoError::TransportError("VLESS domain len invalid".into()));
            }
            out.push(0x02);
            out.push(dom.len() as u8);
            out.extend_from_slice(dom.as_bytes());
        }
        XoTargetAddr::Ipv6(ip, _) => {
            out.push(0x03);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(out)
}

/// Read and validate the VLESS response header (`[version=0][addons_len][addons]`).
pub async fn read_vless_response_header<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>, XoError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x00 {
        return Err(XoError::TransportError(format!(
            "unexpected VLESS response version 0x{:02x}",
            head[0]
        )));
    }
    let alen = head[1] as usize;
    let mut addons = vec![0u8; alen];
    if alen > 0 {
        stream.read_exact(&mut addons).await?;
    }
    Ok(addons)
}

/// VLESS outbound connector supporting TCP, Vision flow control, XHTTP,
/// WebSocket, gRPC, HTTPUpgrade, post-quantum `mlkem768x25519plus` VLESS Encryption, and XUDP relay.
pub struct XoVlessOutbound {
    label: String,
    endpoint: XoEndpoint,
    uuid: [u8; 16],
    flow: Option<String>,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
    carrier: XoVlessCarrier,
    xhttp_pool: Arc<XoH2MuxPool>,
    grpc_pool: Arc<XoGrpcH2Pool>,
    encryption: Option<encryption::XoVlessEncryptionClient>,
}

impl XoVlessOutbound {
    /// Construct a VLESS outbound, supporting `"none"` and Xray-core
    /// `mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>...` encryption.
    /// Raw key material is always redacted from error messages.
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        uuid_str: &str,
        encryption_spec: &str,
        flow: Option<String>,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Result<Self, XoError> {
        let enc_clean = encryption_spec.trim();
        let encryption = if enc_clean.is_empty() || enc_clean.eq_ignore_ascii_case("none") {
            None
        } else {
            let parsed = encryption::XoVlessEncryptionConfig::parse(enc_clean).map_err(|e| {
                XoError::InvalidConfig(format!(
                    "VLESS encryption '{}' invalid: {e}",
                    encryption::redact_encryption_spec(enc_clean)
                ))
            })?;
            parsed.map(encryption::XoVlessEncryptionClient::new)
        };
        let uuid = parse_uuid_bytes(uuid_str)?;
        Ok(Self {
            label: label.into(),
            endpoint,
            uuid,
            flow,
            transport,
            security,
            carrier: XoVlessCarrier::Raw,
            xhttp_pool: Arc::new(XoH2MuxPool::new()),
            grpc_pool: Arc::new(XoGrpcH2Pool::new()),
            encryption,
        })
    }

    /// Attach XHTTP (SplitHTTP) framing so VLESS streams tunnel over HTTP/2.
    #[must_use]
    pub fn with_xhttp(mut self, cfg: XoXHttpConfig) -> Self {
        self.carrier = XoVlessCarrier::XHttp(cfg);
        self
    }

    /// Attach a carrier transport (`XHttp` / `WebSocket` / `HttpUpgrade` / `Grpc`).
    #[must_use]
    pub fn with_carrier(mut self, carrier: XoVlessCarrier) -> Self {
        self.carrier = carrier;
        self
    }

    async fn open_carrier(&self, ctx: &mut XoDialContext) -> Result<Box<dyn XoStream>, XoError> {
        match &self.carrier {
            XoVlessCarrier::Raw => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let secured = self.security.wrap(raw, &self.endpoint.host).await?;
                Ok(secured.stream)
            }
            XoVlessCarrier::XHttp(xhttp) => {
                dial_xhttp_pooled(
                    &self.endpoint,
                    &self.transport,
                    &self.security,
                    xhttp,
                    &self.xhttp_pool,
                    ctx,
                )
                .await
            }
            XoVlessCarrier::WebSocket(ws_cfg) => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let sni = if ws_cfg.host.trim().is_empty() {
                    self.endpoint.host.as_str()
                } else {
                    ws_cfg.host.as_str()
                };
                let secured = self.security.wrap(raw, sni).await?;
                upgrade_websocket(secured.stream, ws_cfg, None).await
            }
            XoVlessCarrier::HttpUpgrade {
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
            XoVlessCarrier::Grpc(grpc_cfg) => {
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

    async fn open_stream(
        &self,
        ctx: &mut XoDialContext,
    ) -> Result<(Box<dyn XoStream>, bool, Option<Arc<AtomicBool>>), XoError> {
        let carrier = self.open_carrier(ctx).await?;
        if let Some(ref enc) = self.encryption {
            let (s, used_0rtt, direct_flag) = enc.handshake_with_bypass(carrier).await?;
            Ok((s, used_0rtt, Some(direct_flag)))
        } else {
            Ok((carrier, false, None))
        }
    }
}

fn is_vision_flow(flow: Option<&str>) -> bool {
    flow.map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|s| s == "xtls-rprx-vision" || s == "xtls-rprx-vision-udp443")
}

fn wire_flow_addon(flow: Option<&str>) -> Option<&str> {
    let f = flow?.trim();
    if f.eq_ignore_ascii_case("xtls-rprx-vision-udp443") {
        Some("xtls-rprx-vision")
    } else if f.is_empty() {
        None
    } else {
        Some(f)
    }
}

impl XoOutbound for XoVlessOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let addon_flow = wire_flow_addon(self.flow.as_deref());
            let use_vision = is_vision_flow(self.flow.as_deref());
            let header = encode_vless_request(&self.uuid, VLESS_CMD_TCP, &target, addon_flow)?;
            let (stream, _used_0rtt, direct_bypass) = self.open_stream(ctx).await?;
            // Return lazily wrapped stream IMMEDIATELY without blocking on the VLESS
            // response header: Xray-core buffers `[0x00, 0x00]` via `SetFlushNext()`
            // until the target responds, which requires the client's TLS ClientHello
            // to be sent first (preventing a 100% HTTPS CONNECT deadlock).
            Ok(Box::new(XoVlessStream::new_with_bypass(
                stream,
                header,
                self.uuid,
                use_vision,
                direct_bypass,
            )) as Box<dyn XoStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        let target = ctx.target.clone();
        let src = ctx.inbound_source;
        let flow = self.flow.clone();
        Box::pin(async move {
            if !vision::allow_udp_443(flow.as_deref(), target.port()) {
                return Err(XoError::TransportError(
                    "xtls-rprx-vision blocks udp/443 (use xtls-rprx-vision-udp443 to allow)".into(),
                ));
            }
            let addon_flow = wire_flow_addon(flow.as_deref());
            let use_vision = is_vision_flow(flow.as_deref());
            let (stream, _used_0rtt, direct_bypass) = self.open_stream(ctx).await?;
            let header = encode_vless_request(&self.uuid, VLESS_CMD_MUX, &target, addon_flow)?;
            let vless_stream =
                XoVlessStream::new_with_bypass(stream, header, self.uuid, use_vision, direct_bypass);
            let global_id = xudp::compute_global_id(&src);
            Ok(Box::new(xudp::XoXudpRelay::new(Box::new(vless_stream), global_id)) as Box<dyn XoUdpRelay>)
        })
    }
}

/// Lazy VLESS stream wrapper that:
/// 1. Coalesces the VLESS request header ahead of the first outgoing payload (zero extra RTT).
/// 2. Strips the VLESS response header `[0x00][addons_len][addons]` lazily on first read
///    (eliminates the deadlock against Xray-core's `bufferWriter.SetFlushNext()`).
/// 3. When `xtls-rprx-vision` is active, wraps the first outgoing block in Vision framing
///    (`[16B UUID][CMD_PADDING_END=0x01][clen][plen][content][pad]`) and unframes incoming
///    Vision blocks (`CMD_PADDING_CONTINUE` / `END` / `DIRECT`) matching `proxy/proxy.go`.
pub struct XoVlessStream {
    inner: Box<dyn XoStream>,
    uuid: [u8; 16],
    pending_req_header: Option<Vec<u8>>,
    use_vision: bool,
    vision_out: vision::XoVisionCodec,
    write_buf: Vec<u8>,
    write_pos: usize,

    // Read state machine
    in_buf: Vec<u8>,
    in_pos: usize,
    read_stage: VlessReadStage,
    vision_cmd: u8,
    vision_rem_content: usize,
    vision_rem_padding: usize,
    direct_read_bypass: Option<Arc<AtomicBool>>,
    read_scratch: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VlessReadStage {
    RespHead,
    RespAddons(usize),
    VisionInit,
    VisionHeader,
    VisionContent,
    VisionPadding,
    Raw,
}

impl XoVlessStream {
    #[must_use]
    pub fn new(
        inner: Box<dyn XoStream>,
        req_header: Vec<u8>,
        uuid: [u8; 16],
        use_vision: bool,
    ) -> Self {
        Self::new_with_bypass(inner, req_header, uuid, use_vision, None)
    }

    #[must_use]
    pub fn new_with_bypass(
        inner: Box<dyn XoStream>,
        req_header: Vec<u8>,
        uuid: [u8; 16],
        use_vision: bool,
        direct_read_bypass: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            inner,
            uuid,
            pending_req_header: Some(req_header),
            use_vision,
            vision_out: vision::XoVisionCodec::new(uuid, vision::XoVisionPaddingConfig::default()),
            write_buf: Vec::new(),
            write_pos: 0,
            in_buf: Vec::with_capacity(4096),
            in_pos: 0,
            read_stage: VlessReadStage::RespHead,
            vision_cmd: 0,
            vision_rem_content: 0,
            vision_rem_padding: 0,
            direct_read_bypass,
            read_scratch: Vec::new(),
        }
    }

    fn finish_vision_block(&mut self) {
        if self.vision_cmd == vision::CMD_PADDING_CONTINUE {
            self.read_stage = VlessReadStage::VisionHeader;
        } else {
            if self.vision_cmd == vision::CMD_PADDING_DIRECT
                && let Some(ref flag) = self.direct_read_bypass
            {
                flag.store(true, Ordering::Release);
            }
            self.read_stage = VlessReadStage::Raw;
        }
    }

    fn drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let Some(rem) = self.write_buf.get(self.write_pos..) else {
                break;
            };
            match Pin::new(&mut self.inner).poll_write(cx, rem) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos = self.write_pos.saturating_add(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn avail(&self) -> usize {
        self.in_buf.len().saturating_sub(self.in_pos)
    }

    fn compact_in(&mut self) {
        if self.in_pos > 0 {
            if self.in_pos >= self.in_buf.len() {
                self.in_buf.clear();
                self.in_pos = 0;
            } else if self.in_pos >= 4096 {
                self.in_buf.drain(..self.in_pos);
                self.in_pos = 0;
            }
        }
    }

    fn poll_read_more(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.compact_in();
        if self.read_scratch.is_empty() {
            let cap = if cfg!(feature = "ios-low-mem") {
                8 * 1024
            } else {
                64 * 1024
            };
            self.read_scratch.resize(cap, 0);
        }
        let mut rb = ReadBuf::new(&mut self.read_scratch);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n > 0 {
                    self.in_buf.extend_from_slice(rb.filled());
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for XoVlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.read_stage {
                VlessReadStage::RespHead => {
                    if this.avail() < 2 {
                        match this.poll_read_more(cx) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let ver = this.in_buf.get(this.in_pos).copied().unwrap_or(0xff);
                    let alen = this.in_buf.get(this.in_pos + 1).copied().unwrap_or(0) as usize;
                    this.in_pos = this.in_pos.saturating_add(2);
                    if ver != 0x00 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VLESS response version 0x{ver:02x}"),
                        )));
                    }
                    if alen > 0 {
                        this.read_stage = VlessReadStage::RespAddons(alen);
                    } else if this.use_vision {
                        this.read_stage = VlessReadStage::VisionInit;
                    } else {
                        this.read_stage = VlessReadStage::Raw;
                    }
                }
                VlessReadStage::RespAddons(rem) => {
                    if this.avail() == 0 {
                        match this.poll_read_more(cx) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let take = this.avail().min(rem);
                    this.in_pos = this.in_pos.saturating_add(take);
                    let left = rem.saturating_sub(take);
                    if left == 0 {
                        this.read_stage = if this.use_vision {
                            VlessReadStage::VisionInit
                        } else {
                            VlessReadStage::Raw
                        };
                    } else {
                        this.read_stage = VlessReadStage::RespAddons(left);
                    }
                }
                VlessReadStage::VisionInit => {
                    let avail = this.avail();
                    if avail > 0 && avail < 16 {
                        let got = this.in_buf.get(this.in_pos..this.in_pos + avail);
                        let exp = this.uuid.get(..avail);
                        if got != exp {
                            this.read_stage = VlessReadStage::Raw;
                            continue;
                        }
                    }
                    if avail < 21 {
                        match this.poll_read_more(cx) {
                            Poll::Ready(Ok(0)) => {
                                // Stream closed before 21 bytes; pass through whatever arrived.
                                this.read_stage = VlessReadStage::Raw;
                                if this.avail() == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                continue;
                            }
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let prefix = this.in_buf.get(this.in_pos..this.in_pos + 16);
                    if prefix == Some(this.uuid.as_slice()) {
                        this.in_pos = this.in_pos.saturating_add(16);
                        this.read_stage = VlessReadStage::VisionHeader;
                    } else {
                        this.read_stage = VlessReadStage::Raw;
                    }
                }
                VlessReadStage::VisionHeader => {
                    if this.avail() < 5 {
                        match this.poll_read_more(cx) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let base = this.in_pos;
                    this.vision_cmd = this.in_buf.get(base).copied().unwrap_or(0);
                    this.vision_rem_content = u16::from_be_bytes([
                        this.in_buf.get(base + 1).copied().unwrap_or(0),
                        this.in_buf.get(base + 2).copied().unwrap_or(0),
                    ]) as usize;
                    this.vision_rem_padding = u16::from_be_bytes([
                        this.in_buf.get(base + 3).copied().unwrap_or(0),
                        this.in_buf.get(base + 4).copied().unwrap_or(0),
                    ]) as usize;
                    this.in_pos = base.saturating_add(5);
                    if this.vision_rem_content > 0 {
                        this.read_stage = VlessReadStage::VisionContent;
                    } else if this.vision_rem_padding > 0 {
                        this.read_stage = VlessReadStage::VisionPadding;
                    } else {
                        this.finish_vision_block();
                    }
                }
                VlessReadStage::VisionContent => {
                    if this.avail() == 0 {
                        match this.poll_read_more(cx) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let take = this.avail().min(this.vision_rem_content).min(buf.remaining());
                    if let Some(slice) = this.in_buf.get(this.in_pos..this.in_pos + take) {
                        buf.put_slice(slice);
                    }
                    this.in_pos = this.in_pos.saturating_add(take);
                    this.vision_rem_content = this.vision_rem_content.saturating_sub(take);
                    if this.vision_rem_content == 0 {
                        if this.vision_rem_padding > 0 {
                            this.read_stage = VlessReadStage::VisionPadding;
                        } else {
                            this.finish_vision_block();
                        }
                    }
                    this.compact_in();
                    return Poll::Ready(Ok(()));
                }
                VlessReadStage::VisionPadding => {
                    if this.avail() == 0 {
                        match this.poll_read_more(cx) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let take = this.avail().min(this.vision_rem_padding);
                    this.in_pos = this.in_pos.saturating_add(take);
                    this.vision_rem_padding = this.vision_rem_padding.saturating_sub(take);
                    if this.vision_rem_padding == 0 {
                        this.finish_vision_block();
                    }
                }
                VlessReadStage::Raw => {
                    if this.avail() > 0 {
                        let take = this.avail().min(buf.remaining());
                        if let Some(slice) = this.in_buf.get(this.in_pos..this.in_pos + take) {
                            buf.put_slice(slice);
                        }
                        this.in_pos = this.in_pos.saturating_add(take);
                        this.compact_in();
                        return Poll::Ready(Ok(()));
                    }
                    // Release framing scratch memory once permanently in Raw passthrough.
                    if this.read_scratch.capacity() > 0 {
                        this.read_scratch = Vec::new();
                    }
                    if this.in_buf.capacity() > 0 {
                        this.in_buf = Vec::new();
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl AsyncWrite for XoVlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        if let Some(req_hdr) = this.pending_req_header.take() {
            let take = buf.len().min(8192);
            let payload = buf.get(..take).unwrap_or(&[]);
            let mut framed = Vec::with_capacity(req_hdr.len() + payload.len() + 64);
            framed.extend_from_slice(&req_hdr);
            if this.use_vision {
                let (cmd, long_pad) = this.vision_out.classify_outgoing(payload);
                match this
                    .vision_out
                    .encode_block_with_hint(payload, cmd, long_pad)
                {
                    Ok(block) => framed.extend_from_slice(&block),
                    Err(e) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e.to_string(),
                        )));
                    }
                }
            } else {
                framed.extend_from_slice(payload);
            }
            this.write_buf = framed;
            this.write_pos = 0;
            if let Poll::Ready(Err(e)) = this.drain_write(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(take));
        }

        if this.use_vision && this.vision_out.is_padding_active() {
            let take = buf.len().min(8192);
            let payload = buf.get(..take).unwrap_or(&[]);
            let (cmd, long_pad) = this.vision_out.classify_outgoing(payload);
            match this
                .vision_out
                .encode_block_with_hint(payload, cmd, long_pad)
            {
                Ok(block) => {
                    this.write_buf = block;
                    this.write_pos = 0;
                    if let Poll::Ready(Err(e)) = this.drain_write(cx) {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Ready(Ok(take));
                }
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    )));
                }
            }
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(req_hdr) = this.pending_req_header.take() {
            this.write_buf = req_hdr;
            this.write_pos = 0;
        }
        match this.drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn vless_lazy_stream_with_vision_avoids_response_deadlock() {
        let uuid = parse_uuid_bytes("11111111-1111-4111-8111-111111111111").unwrap();
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let req_hdr = encode_vless_request(
            &uuid,
            VLESS_CMD_TCP,
            &XoTargetAddr::from_host_port("www.youtube.com", 443),
            Some("xtls-rprx-vision"),
        )
        .unwrap();

        // Simulate Xray-core server: waits for VLESS header + Vision block FIRST,
        // only THEN replies with unpadded `[0x00, 0x00]` + Vision-framed payload + raw data.
        let srv = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server_io.read(&mut buf).await.unwrap();
            let got = &buf[..n];
            // Verify VLESS header prefix and Vision block immediately follow
            assert!(got.starts_with(&[0x00]));
            let addons_len = got[17] as usize;
            let host_len = got[18 + addons_len + 1 + 2 + 1] as usize;
            let vision_off = 18 + addons_len + 1 + 2 + 1 + 1 + host_len;
            let (cmd, content, _consumed) =
                vision::XoVisionCodec::decode_block(&got[vision_off..], Some(&uuid))
                    .unwrap()
                    .unwrap();
            assert_eq!(cmd, vision::CMD_PADDING_END);
            assert_eq!(content, b"CLIENT_HELLO");

            // Reply with VLESS response `[0x00, 0x00]` + server Vision block + raw tail
            let mut srv_vis = vision::XoVisionCodec::new(uuid, vision::XoVisionPaddingConfig::default());
            let mut reply = vec![0x00, 0x00];
            reply.extend_from_slice(&srv_vis.encode_block(b"SRV_HELLO:", vision::CMD_PADDING_END).unwrap());
            reply.extend_from_slice(b"RAW_TAIL");
            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut st = XoVlessStream::new(Box::new(client_io), req_hdr, uuid, true);
        st.write_all(b"CLIENT_HELLO").await.unwrap();
        st.flush().await.unwrap();
        let mut out = [0u8; 18];
        st.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"SRV_HELLO:RAW_TAIL");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vision_cmd_padding_direct_signals_enc_bypass() {
        let uuid = parse_uuid_bytes("22222222-2222-4222-8222-222222222222").unwrap();
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let bypass = Arc::new(AtomicBool::new(false));
        let req_hdr = encode_vless_request(
            &uuid,
            VLESS_CMD_TCP,
            &XoTargetAddr::from_host_port("github.com", 443),
            Some("xtls-rprx-vision"),
        )
        .unwrap();

        let srv = tokio::spawn(async move {
            let mut srv_vis = vision::XoVisionCodec::new(uuid, vision::XoVisionPaddingConfig::default());
            let mut reply = vec![0x00, 0x00];
            reply.extend_from_slice(&srv_vis.encode_block(b"TLS_APPDATA:", vision::CMD_PADDING_DIRECT).unwrap());
            reply.extend_from_slice(b"RAW_AFTER_DIRECT");
            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut st = XoVlessStream::new_with_bypass(
            Box::new(client_io),
            req_hdr,
            uuid,
            true,
            Some(Arc::clone(&bypass)),
        );
        let mut out = [0u8; 28];
        st.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"TLS_APPDATA:RAW_AFTER_DIRECT");
        assert!(bypass.load(Ordering::Acquire));
        srv.await.unwrap();
    }
}
