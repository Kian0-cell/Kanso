//! Xray gRPC (`gun` / `multiMode`) transport over `h2 >= 0.4.21` (`RUSTSEC-2026-0258` patched).
//!
//! Verified wire layout:
//! - HTTP/2 path: `/{serviceName}/Tun` (single) or `/{serviceName}/TunMulti` (`multiMode`).
//! - Headers: `:method = POST`, `content-type: application/grpc`, `te: trailers`.
//! - Frame: `[1B compressed=0x00][4B msg_len BE][protobuf Hunk]`, where `Hunk` encodes
//!   field 1 (`tag = 0x0a`, wire type 2) + `varint(data.len())` + raw data bytes.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use xo_core::XoError;

/// Encode raw stream bytes into a 5-byte gRPC frame wrapping protobuf `Hunk { bytes data = 1; }`
/// using a single heap allocation.
#[must_use]
pub fn encode_grpc_gun_frame(data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len().saturating_add(17));
    frame.push(0x00); // uncompressed flag
    frame.extend_from_slice(&0u32.to_be_bytes()); // length placeholder
    frame.push(0x0a); // field 1, wire type 2 (length-delimited)
    encode_varint(data.len() as u64, &mut frame);
    frame.extend_from_slice(data);
    let proto_len = frame.len().saturating_sub(5) as u32;
    if let Some(len_slot) = frame.get_mut(1..5) {
        len_slot.copy_from_slice(&proto_len.to_be_bytes());
    }
    frame
}

/// Decode one complete 5-byte gRPC gun frame from `buf`.
/// Returns `Ok(Some((payload, bytes_consumed)))`, `Ok(None)` if incomplete, or `Err` on corruption.
pub fn decode_grpc_gun_frame(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, XoError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let comp = buf.first().copied().unwrap_or(0);
    if comp != 0x00 {
        return Err(XoError::TransportError(format!(
            "unsupported gRPC compression flag 0x{comp:02x}"
        )));
    }
    let len_bytes = buf.get(1..5).unwrap_or(&[]);
    let msg_len = u32::from_be_bytes([
        len_bytes.first().copied().unwrap_or(0),
        len_bytes.get(1).copied().unwrap_or(0),
        len_bytes.get(2).copied().unwrap_or(0),
        len_bytes.get(3).copied().unwrap_or(0),
    ]) as usize;
    let total = 5usize
        .checked_add(msg_len)
        .ok_or_else(|| XoError::TransportError("gRPC frame len overflow".into()))?;
    if buf.len() < total {
        return Ok(None);
    }
    let proto = buf
        .get(5..total)
        .ok_or_else(|| XoError::TransportError("truncated gRPC protobuf payload".into()))?;
    let payload = decode_hunk_field1(proto)?;
    Ok(Some((payload, total)))
}

/// Zero-copy span decoder: returns `Ok(Some((payload_range_in_buf, total_consumed)))`.
fn peek_grpc_gun_frame_span(buf: &[u8]) -> Result<Option<(std::ops::Range<usize>, usize)>, XoError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let comp = buf.first().copied().unwrap_or(0);
    if comp != 0x00 {
        return Err(XoError::TransportError(format!(
            "unsupported gRPC compression flag 0x{comp:02x}"
        )));
    }
    let len_bytes = buf.get(1..5).unwrap_or(&[]);
    let msg_len = u32::from_be_bytes([
        len_bytes.first().copied().unwrap_or(0),
        len_bytes.get(1).copied().unwrap_or(0),
        len_bytes.get(2).copied().unwrap_or(0),
        len_bytes.get(3).copied().unwrap_or(0),
    ]) as usize;
    let total = 5usize
        .checked_add(msg_len)
        .ok_or_else(|| XoError::TransportError("gRPC frame len overflow".into()))?;
    if buf.len() < total {
        return Ok(None);
    }
    let proto = buf
        .get(5..total)
        .ok_or_else(|| XoError::TransportError("truncated gRPC protobuf payload".into()))?;
    if proto.is_empty() {
        return Ok(Some((5..5, total)));
    }
    let tag = proto.first().copied().unwrap_or(0);
    if tag != 0x0a {
        return Err(XoError::TransportError(format!(
            "unexpected protobuf Hunk tag 0x{tag:02x}"
        )));
    }
    let rest = proto.get(1..).unwrap_or(&[]);
    let (data_len_u64, vlen) = decode_varint(rest)?;
    let data_len = usize::try_from(data_len_u64)
        .map_err(|_| XoError::TransportError("Hunk data_len exceeds usize".into()))?;
    let rel_start = 1usize
        .checked_add(vlen)
        .ok_or_else(|| XoError::TransportError("Hunk start overflow".into()))?;
    let rel_end = rel_start
        .checked_add(data_len)
        .ok_or_else(|| XoError::TransportError("Hunk end overflow".into()))?;
    if rel_end > proto.len() {
        return Err(XoError::TransportError("truncated Hunk field 1".into()));
    }
    Ok(Some((5 + rel_start..5 + rel_end, total)))
}

/// Build the canonical Xray gRPC request path.
#[must_use]
pub fn grpc_tun_path(service_name: &str, multi_mode: bool) -> String {
    let svc = service_name.trim().trim_matches('/');
    let method = if multi_mode { "TunMulti" } else { "Tun" };
    format!("/{svc}/{method}")
}

/// Configuration for live gRPC (`gun` / `multiMode`) client streams.
#[derive(Debug, Clone)]
pub struct XoGrpcConfig {
    /// gRPC service name (e.g. `"GunService"`).
    pub service_name: String,
    /// Optional `:authority` override.
    pub authority: Option<String>,
    /// Use `TunMulti` path when `true`, `Tun` otherwise.
    pub multi_mode: bool,
}

const GRPC_MAX_WRITE_CHUNK: usize = if cfg!(feature = "ios-low-mem") {
    16 * 1024
} else {
    256 * 1024
};
const GRPC_H2_STREAM_WINDOW: u32 = if cfg!(feature = "ios-low-mem") {
    1024 * 1024
} else {
    32 * 1024 * 1024
};
const GRPC_H2_CONN_WINDOW: u32 = if cfg!(feature = "ios-low-mem") {
    2 * 1024 * 1024
} else {
    128 * 1024 * 1024
};
const GRPC_H2_MAX_FRAME_SIZE: u32 = if cfg!(feature = "ios-low-mem") {
    16 * 1024
} else {
    1024 * 1024
};
const GRPC_H2_MAX_SEND_BUF: usize = if cfg!(feature = "ios-low-mem") {
    128 * 1024
} else {
    16 * 1024 * 1024
};
const GRPC_POOL_MAX_CONNS: usize = if cfg!(feature = "ios-low-mem") { 2 } else { 16 };
const GRPC_POOL_MAX_CONCURRENCY: usize = if cfg!(feature = "ios-low-mem") { 16 } else { 128 };
const GRPC_POOL_MAX_REUSABLE: Duration = Duration::from_secs(1800);

/// Shared HTTP/2 connection pool for gRPC (`gun` / `multiMode`) streams.
///
/// Reuses warm TCP+TLS+H2 sockets across concurrent proxy streams (eliminating
/// per-stream TCP+TLS+H2 handshakes), scales horizontally in the background
/// when load per socket reaches 4 streams, and keeps NAT mappings alive via
/// 25-second HTTP/2 `PING` keepalive frames.
pub struct XoGrpcH2Pool {
    entries: Mutex<Vec<GrpcPoolEntry>>,
    dial_lock: Mutex<()>,
}

struct GrpcPoolEntry {
    sender: h2::client::SendRequest<Bytes>,
    active_streams: Arc<AtomicUsize>,
    alive: Arc<AtomicBool>,
    created_at: Instant,
}

impl GrpcPoolEntry {
    fn is_healthy(&self) -> bool {
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        let active = self.active_streams.load(Ordering::Acquire);
        if self.created_at.elapsed() >= GRPC_POOL_MAX_REUSABLE && active == 0 {
            return false;
        }
        true
    }
}

struct GrpcPoolLease {
    active_streams: Arc<AtomicUsize>,
    alive: Arc<AtomicBool>,
}

impl GrpcPoolLease {
    fn mark_dead(&self) {
        self.alive.store(false, Ordering::Release);
    }
}

impl Drop for GrpcPoolLease {
    fn drop(&mut self) {
        self.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Default for XoGrpcH2Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl XoGrpcH2Pool {
    /// Create an empty gRPC HTTP/2 connection pool.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            dial_lock: Mutex::new(()),
        }
    }

    async fn try_reuse(&self) -> (Option<(h2::client::SendRequest<Bytes>, GrpcPoolLease)>, bool) {
        let mut entries = self.entries.lock().await;
        entries.retain(GrpcPoolEntry::is_healthy);
        let mut best_idx: Option<usize> = None;
        let mut best_active = usize::MAX;
        for (idx, e) in entries.iter().enumerate() {
            if !e.alive.load(Ordering::Acquire) {
                continue;
            }
            let active = e.active_streams.load(Ordering::Acquire);
            if active < GRPC_POOL_MAX_CONCURRENCY && active < best_active {
                best_active = active;
                best_idx = Some(idx);
            }
        }
        if let Some(idx) = best_idx {
            let should_prewarm = entries.len() < GRPC_POOL_MAX_CONNS && best_active >= 4;
            if let Some(entry) = entries.get_mut(idx) {
                entry.active_streams.fetch_add(1, Ordering::AcqRel);
                return (
                    Some((
                        entry.sender.clone(),
                        GrpcPoolLease {
                            active_streams: Arc::clone(&entry.active_streams),
                            alive: Arc::clone(&entry.alive),
                        },
                    )),
                    should_prewarm,
                );
            }
        }
        (None, false)
    }

    fn spawn_h2_driver(
        mut conn: h2::client::Connection<Box<dyn crate::traits::XoStream>, Bytes>,
        alive: Arc<AtomicBool>,
    ) {
        let mut ping_pong = conn.ping_pong();
        tokio::spawn(async move {
            let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
            ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ping_interval.tick().await;
            let mut conn_fut = Box::pin(conn);
            let mut awaiting_pong = false;
            loop {
                tokio::select! {
                    res = &mut conn_fut => {
                        if let Err(err) = res {
                            tracing::debug!(target: "xo::proto", error = %err, "gRPC h2 connection closed");
                        }
                        break;
                    }
                    _ = ping_interval.tick() => {
                        if let Some(ref mut pp) = ping_pong {
                            if awaiting_pong {
                                tracing::debug!(target: "xo::proto", "gRPC h2 keepalive pong timeout");
                                break;
                            }
                            if pp.send_ping(h2::Ping::opaque()).is_ok() {
                                awaiting_pong = true;
                            } else {
                                break;
                            }
                        }
                    }
                    pong = std::future::poll_fn(|cx| {
                        match ping_pong.as_mut() {
                            Some(pp) if awaiting_pong => pp.poll_pong(cx),
                            _ => Poll::Pending,
                        }
                    }) => {
                        match pong {
                            Ok(_) => awaiting_pong = false,
                            Err(_) => break,
                        }
                    }
                }
            }
            alive.store(false, Ordering::Release);
        });
    }

    async fn dial_fresh(
        &self,
        endpoint: &crate::addr::XoEndpoint,
        authority: &str,
        transport: &Arc<dyn crate::traits::XoTransport>,
        security: &Arc<dyn crate::traits::XoSecurity>,
        ctx: &mut crate::traits::XoDialContext,
    ) -> Result<(h2::client::SendRequest<Bytes>, GrpcPoolLease), XoError> {
        let raw = transport.dial(endpoint, ctx).await?;
        let secured = security.wrap(raw, authority).await?;
        let (h2_send, conn) = h2::client::Builder::new()
            .initial_window_size(GRPC_H2_STREAM_WINDOW)
            .initial_connection_window_size(GRPC_H2_CONN_WINDOW)
            .max_frame_size(GRPC_H2_MAX_FRAME_SIZE)
            .max_send_buffer_size(GRPC_H2_MAX_SEND_BUF)
            .max_concurrent_reset_streams(256)
            .enable_push(false)
            .handshake(secured.stream)
            .await
            .map_err(|e| XoError::TransportError(format!("gRPC h2 handshake: {e}")))?;

        let alive = Arc::new(AtomicBool::new(true));
        let active_streams = Arc::new(AtomicUsize::new(1));
        Self::spawn_h2_driver(conn, Arc::clone(&alive));

        let lease = GrpcPoolLease {
            active_streams: Arc::clone(&active_streams),
            alive: Arc::clone(&alive),
        };
        let mut entries = self.entries.lock().await;
        entries.retain(GrpcPoolEntry::is_healthy);
        entries.push(GrpcPoolEntry {
            sender: h2_send.clone(),
            active_streams,
            alive,
            created_at: Instant::now(),
        });
        Ok((h2_send, lease))
    }

    async fn prewarm_one(
        self: Arc<Self>,
        endpoint: crate::addr::XoEndpoint,
        authority: String,
        transport: Arc<dyn crate::traits::XoTransport>,
        security: Arc<dyn crate::traits::XoSecurity>,
    ) {
        let Ok(_guard) = self.dial_lock.try_lock() else {
            return;
        };
        {
            let mut entries = self.entries.lock().await;
            entries.retain(GrpcPoolEntry::is_healthy);
            if entries.len() >= GRPC_POOL_MAX_CONNS {
                return;
            }
        }
        let mut bg_ctx = crate::traits::XoDialContext {
            target: crate::addr::XoTargetAddr::Domain(authority.clone(), endpoint.port),
            inbound_source: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            network: crate::traits::XoNetwork::Tcp,
            sniffed_domain: None,
            cancel: tokio_util::sync::CancellationToken::new(),
            timing: crate::traits::XoStageTiming::default(),
        };
        let Ok(raw) = transport.dial(&endpoint, &mut bg_ctx).await else {
            return;
        };
        let Ok(secured) = security.wrap(raw, &authority).await else {
            return;
        };
        let Ok((h2_send, conn)) = h2::client::Builder::new()
            .initial_window_size(GRPC_H2_STREAM_WINDOW)
            .initial_connection_window_size(GRPC_H2_CONN_WINDOW)
            .max_frame_size(GRPC_H2_MAX_FRAME_SIZE)
            .max_send_buffer_size(GRPC_H2_MAX_SEND_BUF)
            .max_concurrent_reset_streams(256)
            .enable_push(false)
            .handshake(secured.stream)
            .await
        else {
            return;
        };
        let alive = Arc::new(AtomicBool::new(true));
        Self::spawn_h2_driver(conn, Arc::clone(&alive));
        let mut entries = self.entries.lock().await;
        entries.retain(GrpcPoolEntry::is_healthy);
        if entries.len() < GRPC_POOL_MAX_CONNS {
            entries.push(GrpcPoolEntry {
                sender: h2_send,
                active_streams: Arc::new(AtomicUsize::new(0)),
                alive,
                created_at: Instant::now(),
            });
        }
    }

    async fn acquire(
        self: &Arc<Self>,
        endpoint: &crate::addr::XoEndpoint,
        authority: &str,
        transport: &Arc<dyn crate::traits::XoTransport>,
        security: &Arc<dyn crate::traits::XoSecurity>,
        ctx: &mut crate::traits::XoDialContext,
    ) -> Result<(h2::client::SendRequest<Bytes>, GrpcPoolLease), XoError> {
        let (reused, should_prewarm) = self.try_reuse().await;
        if let Some(hit) = reused {
            if should_prewarm {
                let pool_bg = Arc::clone(self);
                let ep_bg = endpoint.clone();
                let auth_bg = authority.to_owned();
                let tr_bg = Arc::clone(transport);
                let sec_bg = Arc::clone(security);
                tokio::spawn(async move {
                    pool_bg.prewarm_one(ep_bg, auth_bg, tr_bg, sec_bg).await;
                });
            }
            return Ok(hit);
        }

        let _dial_guard = self.dial_lock.lock().await;
        let (reused_after_lock, _) = self.try_reuse().await;
        if let Some(hit) = reused_after_lock {
            return Ok(hit);
        }
        self.dial_fresh(endpoint, authority, transport, security, ctx)
            .await
    }
}

/// Dial an `XoStream` tunnelled over a pooled HTTP/2 gRPC (`gun` / `multiMode`) connection.
pub async fn dial_grpc_pooled(
    endpoint: &crate::addr::XoEndpoint,
    transport: &Arc<dyn crate::traits::XoTransport>,
    security: &Arc<dyn crate::traits::XoSecurity>,
    cfg: &XoGrpcConfig,
    pool: &Arc<XoGrpcH2Pool>,
    ctx: &mut crate::traits::XoDialContext,
) -> Result<Box<dyn crate::traits::XoStream>, XoError> {
    let authority = cfg
        .authority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&endpoint.host)
        .to_owned();

    // Retry once transparently if a pooled H2 connection died right before send_request.
    for attempt in 0..2 {
        let (h2_send, lease) = pool
            .acquire(endpoint, &authority, transport, security, ctx)
            .await?;
        match open_grpc_stream_on_sender(h2_send, &authority, cfg, Some(lease)).await {
            Ok(stream) => return Ok(stream),
            Err(err) if attempt == 0 => {
                tracing::debug!(target: "xo::proto", error = %err, "retrying gRPC stream on fresh H2 socket");
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(XoError::TransportError(
        "gRPC pooled stream acquisition failed".into(),
    ))
}

/// Dial an `XoStream` tunnelled over HTTP/2 gRPC (`gun` / `multiMode`) on a dedicated connection.
pub async fn dial_grpc_stream(
    endpoint: &crate::addr::XoEndpoint,
    transport: &Arc<dyn crate::traits::XoTransport>,
    security: &Arc<dyn crate::traits::XoSecurity>,
    cfg: &XoGrpcConfig,
    ctx: &mut crate::traits::XoDialContext,
) -> Result<Box<dyn crate::traits::XoStream>, XoError> {
    let authority = cfg
        .authority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&endpoint.host)
        .to_owned();
    let raw = transport.dial(endpoint, ctx).await?;
    let secured = security.wrap(raw, &authority).await?;
    dial_grpc_over_io(secured.stream, &authority, cfg).await
}

/// Perform HTTP/2 handshake over an already-secured `XoStream` and expose a
/// zero-duplex direct gRPC `gun` `XoStream`.
pub async fn dial_grpc_over_io(
    io: Box<dyn crate::traits::XoStream>,
    authority: &str,
    cfg: &XoGrpcConfig,
) -> Result<Box<dyn crate::traits::XoStream>, XoError> {
    let (h2_send, conn) = h2::client::Builder::new()
        .initial_window_size(GRPC_H2_STREAM_WINDOW)
        .initial_connection_window_size(GRPC_H2_CONN_WINDOW)
        .max_frame_size(GRPC_H2_MAX_FRAME_SIZE)
        .max_send_buffer_size(GRPC_H2_MAX_SEND_BUF)
        .max_concurrent_reset_streams(256)
        .enable_push(false)
        .handshake(io)
        .await
        .map_err(|e| XoError::TransportError(format!("gRPC h2 handshake: {e}")))?;

    let alive = Arc::new(AtomicBool::new(true));
    XoGrpcH2Pool::spawn_h2_driver(conn, alive);
    open_grpc_stream_on_sender(h2_send, authority, cfg, None).await
}

async fn open_grpc_stream_on_sender(
    h2_send: h2::client::SendRequest<Bytes>,
    authority: &str,
    cfg: &XoGrpcConfig,
    lease: Option<GrpcPoolLease>,
) -> Result<Box<dyn crate::traits::XoStream>, XoError> {
    let mut sender = match h2_send.ready().await {
        Ok(s) => s,
        Err(e) => {
            if let Some(ref l) = lease {
                l.mark_dead();
            }
            return Err(XoError::TransportError(format!("gRPC h2 ready: {e}")));
        }
    };
    let req = build_grpc_request(authority, &cfg.service_name, cfg.multi_mode)?;
    let (resp_fut, send_stream) = match sender.send_request(req, false) {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(ref l) = lease {
                l.mark_dead();
            }
            return Err(XoError::TransportError(format!("gRPC send_request: {e}")));
        }
    };

    Ok(Box::new(XoGrpcDirectStream {
        rx_state: GrpcRxState::WaitingResp(resp_fut),
        wire_rx: BytesMut::with_capacity(if cfg!(feature = "ios-low-mem") {
            8 * 1024
        } else {
            64 * 1024
        }),
        plain_rx: BytesMut::new(),
        send: send_stream,
        pending_tx: Bytes::new(),
        eof_sent: false,
        _lease: lease,
    }) as Box<dyn crate::traits::XoStream>)
}

enum GrpcRxState {
    WaitingResp(h2::client::ResponseFuture),
    Streaming(h2::RecvStream),
    Eof,
}

/// Zero-duplex direct HTTP/2 gRPC `gun` stream (`AsyncRead` + `AsyncWrite`).
///
/// Decodes multiple consecutive gRPC frames directly from `h2::RecvStream` into
/// caller buffers using `BytesMut` (O(1) `advance`, zero O(n) `Vec::drain`),
/// and immediately resets the H2 stream on `Drop` so aborted connections never
/// leak server concurrency slots.
struct XoGrpcDirectStream {
    rx_state: GrpcRxState,
    wire_rx: BytesMut,
    plain_rx: BytesMut,
    send: h2::SendStream<Bytes>,
    pending_tx: Bytes,
    eof_sent: bool,
    _lease: Option<GrpcPoolLease>,
}

impl Drop for XoGrpcDirectStream {
    fn drop(&mut self) {
        if !self.eof_sent {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}

impl XoGrpcDirectStream {
    fn drain_decoded_frames(&mut self, buf: &mut ReadBuf<'_>) -> io::Result<usize> {
        let mut copied = 0usize;
        if !self.plain_rx.is_empty() {
            let n = self.plain_rx.len().min(buf.remaining());
            if let Some(src) = self.plain_rx.get(..n) {
                buf.put_slice(src);
            }
            self.plain_rx.advance(n);
            copied = copied.saturating_add(n);
            if buf.remaining() == 0 {
                return Ok(copied);
            }
        }

        loop {
            match peek_grpc_gun_frame_span(&self.wire_rx) {
                Ok(Some((range, consumed))) => {
                    let payload = self.wire_rx.get(range).unwrap_or(&[]);
                    if !payload.is_empty() {
                        let take = payload.len().min(buf.remaining());
                        if let Some(direct) = payload.get(..take) {
                            buf.put_slice(direct);
                            copied = copied.saturating_add(take);
                        }
                        if take < payload.len()
                            && let Some(spill) = payload.get(take..)
                        {
                            self.plain_rx.extend_from_slice(spill);
                        }
                    }
                    self.wire_rx.advance(consumed);
                    if buf.remaining() == 0 {
                        return Ok(copied);
                    }
                }
                Ok(None) => return Ok(copied),
                Err(err) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
                }
            }
        }
    }

    fn flush_pending_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_tx.is_empty() {
            self.send.reserve_capacity(self.pending_tx.len());
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC h2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(Some(Ok(0))) => return Poll::Pending,
                Poll::Ready(Some(Ok(cap))) => {
                    let take = self.pending_tx.len().min(cap);
                    let chunk = self.pending_tx.split_to(take);
                    if let Err(e) = self.send.send_data(chunk, false) {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for XoGrpcDirectStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut total_copied = this.drain_decoded_frames(buf)?;
        if total_copied > 0 && buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.rx_state {
                GrpcRxState::Eof => return Poll::Ready(Ok(())),
                GrpcRxState::WaitingResp(fut) => match Pin::new(fut).poll(cx) {
                    Poll::Pending => {
                        return if total_copied > 0 {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Pending
                        };
                    }
                    Poll::Ready(Err(e)) => {
                        this.rx_state = GrpcRxState::Eof;
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                    }
                    Poll::Ready(Ok(resp)) => {
                        if !resp.status().is_success() {
                            let status = resp.status();
                            this.rx_state = GrpcRxState::Eof;
                            return Poll::Ready(Err(io::Error::other(format!(
                                "gRPC server returned HTTP {status}"
                            ))));
                        }
                        this.rx_state = GrpcRxState::Streaming(resp.into_body());
                    }
                },
                GrpcRxState::Streaming(body) => match body.poll_data(cx) {
                    Poll::Pending => {
                        return if total_copied > 0 {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Pending
                        };
                    }
                    Poll::Ready(None) => {
                        this.rx_state = GrpcRxState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(Err(e))) => {
                        this.rx_state = GrpcRxState::Eof;
                        if total_copied > 0 {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                    }
                    Poll::Ready(Some(Ok(data))) => {
                        let len = data.len();
                        this.wire_rx.extend_from_slice(&data);
                        let _ = body.flow_control().release_capacity(len);
                        let got = this.drain_decoded_frames(buf)?;
                        total_copied = total_copied.saturating_add(got);
                        if buf.remaining() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                    }
                },
            }
        }
    }
}

impl AsyncWrite for XoGrpcDirectStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.flush_pending_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(GRPC_MAX_WRITE_CHUNK);
        let slice = buf.get(..take).unwrap_or(&[]);
        this.pending_tx = Bytes::from(encode_grpc_gun_frame(slice));
        match this.flush_pending_tx(cx) {
            Poll::Pending => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_pending_tx(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.eof_sent {
            this.eof_sent = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

/// Verify `h2` version compatibility at runtime using `http::Request`.
pub fn build_grpc_request(authority: &str, service_name: &str, multi_mode: bool) -> Result<http::Request<()>, XoError> {
    let path = grpc_tun_path(service_name, multi_mode);
    http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())
        .map_err(|e| XoError::TransportError(format!("gRPC request build error: {e}")))
}

/// Encode a `u64` as protobuf unsigned varint.
pub fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Decode a protobuf unsigned varint returning `(value, consumed)`.
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), XoError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if shift >= 64 {
            return Err(XoError::TransportError("protobuf varint overflow".into()));
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
        shift += 7;
    }
    Err(XoError::TransportError("truncated protobuf varint".into()))
}

fn decode_hunk_field1(proto: &[u8]) -> Result<Vec<u8>, XoError> {
    if proto.is_empty() {
        return Ok(Vec::new());
    }
    let tag = proto.first().copied().unwrap_or(0);
    if tag != 0x0a {
        return Err(XoError::TransportError(format!(
            "unexpected protobuf Hunk tag 0x{tag:02x}"
        )));
    }
    let rest = proto.get(1..).unwrap_or(&[]);
    let (data_len_u64, vlen) = decode_varint(rest)?;
    let data_len = usize::try_from(data_len_u64)
        .map_err(|_| XoError::TransportError("Hunk data_len exceeds usize".into()))?;
    let start = 1usize
        .checked_add(vlen)
        .ok_or_else(|| XoError::TransportError("Hunk start overflow".into()))?;
    let end = start
        .checked_add(data_len)
        .ok_or_else(|| XoError::TransportError("Hunk end overflow".into()))?;
    let payload = proto
        .get(start..end)
        .ok_or_else(|| XoError::TransportError("truncated Hunk field 1".into()))?;
    Ok(Bytes::copy_from_slice(payload).to_vec())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn grpc_gun_frame_roundtrip_and_path() {
        assert_eq!(grpc_tun_path("myservice", false), "/myservice/Tun");
        assert_eq!(grpc_tun_path("/myservice/", true), "/myservice/TunMulti");

        let frame = encode_grpc_gun_frame(b"hello-xray-grpc");
        assert_eq!(frame.first().copied(), Some(0x00));
        let (decoded, consumed) = decode_grpc_gun_frame(&frame).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(decoded, b"hello-xray-grpc");

        // Incomplete frame returns None without panicking
        assert!(decode_grpc_gun_frame(&frame[..4]).unwrap().is_none());
    }

    #[tokio::test]
    async fn grpc_gun_h2_echo_roundtrip() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                assert_eq!(req.uri().path(), "/myservice/Tun");
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut send = respond
                        .send_response(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap(),
                            false,
                        )
                        .unwrap();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        if send.send_data(chunk, false).is_err() {
                            break;
                        }
                    }
                    let _ = send.send_data(Bytes::new(), true);
                });
            }
        });
        let cfg = XoGrpcConfig {
            service_name: "myservice".into(),
            authority: Some("example.com".into()),
            multi_mode: false,
        };
        let mut s = dial_grpc_over_io(Box::new(client_io), "example.com", &cfg)
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"hello-grpc-gun").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 14];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-grpc-gun");
    }
}
