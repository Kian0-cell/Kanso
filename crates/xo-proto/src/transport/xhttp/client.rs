//! Live async XHTTP (SplitHTTP) client transport over `h2 0.4.21` with
//! `XMUX` HTTP/2 connection multiplexing, large desktop flow-control windows,
//! and immediate `Drop` stream cancellation (zero zombie streams).
//!
//! Supports all three Xray-core modes:
//! - `stream-one`: single bidirectional `POST /{path}/` stream
//! - `stream-up`: `GET /{path}/{uuid}` downlink + `POST /{path}/{uuid}` uplink stream
//! - `packet-up`: `GET /{path}/{uuid}` downlink + sequential `POST /{path}/{uuid}/{seq}` chunks
//!
//! Bridges `h2::SendStream` / `h2::RecvStream` to a standard `AsyncRead + AsyncWrite`
//! `XoStream` via `tokio::io::duplex` (zero `unsafe`, zero panics).

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use xo_core::{XoError, XoXHttpExtra, XoXHttpMode};

use crate::addr::XoEndpoint;
use crate::traits::{XoDialContext, XoSecurity, XoStream, XoTransport};

use super::packet_up::{packet_up_post_path, session_get_path};
use super::padding::{build_padding_referer, generate_x_padding, parse_padding_range};
use super::resolve_xhttp_mode;
use super::stream::{stream_one_path, stream_up_post_path};

/// Normalized XHTTP transport configuration attached to `XoVlessOutbound`.
#[derive(Debug, Clone)]
pub struct XoXHttpConfig {
    /// Configured operating mode (`Auto` resolves according to Xray-core rules).
    pub mode: XoXHttpMode,
    /// Base request path (e.g. `"/xhttp"`).
    pub path: String,
    /// Optional `Host` / `:authority` override.
    pub host: Option<String>,
    /// Extended options (`headers`, `x_padding_bytes`, `xmux`, `download_settings`).
    pub extra: Option<XoXHttpExtra>,
    /// Whether outer security layer is REALITY (affects `Auto` mode resolution).
    pub is_reality: bool,
}

#[cfg(not(feature = "ios-low-mem"))]
const DUPLEX_BUF_BYTES: usize = 8 * 1024 * 1024;
#[cfg(feature = "ios-low-mem")]
const DUPLEX_BUF_BYTES: usize = 64 * 1024;

#[cfg(not(feature = "ios-low-mem"))]
const CHUNK_BUF_BYTES: usize = 256 * 1024;
#[cfg(feature = "ios-low-mem")]
const CHUNK_BUF_BYTES: usize = 16 * 1024;

#[cfg(not(feature = "ios-low-mem"))]
const PACKET_UP_CHUNK_BYTES: usize = 1024 * 1024;
#[cfg(feature = "ios-low-mem")]
const PACKET_UP_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(not(feature = "ios-low-mem"))]
const H2_INITIAL_STREAM_WINDOW: u32 = 32 * 1024 * 1024;
#[cfg(feature = "ios-low-mem")]
const H2_INITIAL_STREAM_WINDOW: u32 = 1024 * 1024;

#[cfg(not(feature = "ios-low-mem"))]
const H2_INITIAL_CONN_WINDOW: u32 = 64 * 1024 * 1024;
#[cfg(feature = "ios-low-mem")]
const H2_INITIAL_CONN_WINDOW: u32 = 2 * 1024 * 1024;

#[cfg(not(feature = "ios-low-mem"))]
const H2_MAX_FRAME_SIZE: u32 = 256 * 1024;
#[cfg(feature = "ios-low-mem")]
const H2_MAX_FRAME_SIZE: u32 = 16 * 1024;

#[cfg(not(feature = "ios-low-mem"))]
const H2_MAX_SEND_BUF: usize = 4 * 1024 * 1024;
#[cfg(feature = "ios-low-mem")]
const H2_MAX_SEND_BUF: usize = 128 * 1024;

#[cfg(not(feature = "ios-low-mem"))]
const DEFAULT_XMUX_MAX_CONNS: usize = 8;
#[cfg(feature = "ios-low-mem")]
const DEFAULT_XMUX_MAX_CONNS: usize = 2;

#[cfg(not(feature = "ios-low-mem"))]
const DEFAULT_XMUX_MAX_CONCURRENCY: usize = 64;
#[cfg(feature = "ios-low-mem")]
const DEFAULT_XMUX_MAX_CONCURRENCY: usize = 16;

const DEFAULT_XMUX_MAX_REUSABLE_SECS: u64 = 1800;

/// Multiplexed HTTP/2 connection pool shared across all requests to an XHTTP outbound.
///
/// Uses singleflight dialing so a burst of concurrent browser requests (e.g. YouTube)
/// shares one warm TCP+TLS+H2 connection instead of hammering the server with dozens of
/// fresh handshakes.
pub struct XoH2MuxPool {
    entries: Mutex<Vec<MuxEntry>>,
    dial_lock: Mutex<()>,
}

struct MuxEntry {
    sender: h2::client::SendRequest<Bytes>,
    active_streams: Arc<AtomicUsize>,
    alive: Arc<AtomicBool>,
    created_at: Instant,
    total_used: u64,
    is_tls_h2: bool,
}

impl MuxEntry {
    fn is_healthy(&self, max_reusable: Duration, max_reuse_times: u64) -> bool {
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        let active = self.active_streams.load(Ordering::Acquire);
        if self.created_at.elapsed() >= max_reusable && active == 0 {
            return false;
        }
        if max_reuse_times > 0 && self.total_used >= max_reuse_times && active == 0 {
            return false;
        }
        true
    }
}

struct MuxLease {
    active_streams: Arc<AtomicUsize>,
    alive: Arc<AtomicBool>,
}

impl MuxLease {
    fn mark_dead(&self) {
        self.alive.store(false, Ordering::Release);
    }
}

impl Drop for MuxLease {
    fn drop(&mut self) {
        self.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Default for XoH2MuxPool {
    fn default() -> Self {
        Self::new()
    }
}

impl XoH2MuxPool {
    /// Create an empty XMUX HTTP/2 connection pool.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            dial_lock: Mutex::new(()),
        }
    }

    async fn try_reuse(
        &self,
        max_conns: usize,
        max_concurrency: usize,
        max_reusable: Duration,
        max_reuse_times: u64,
    ) -> Option<(h2::client::SendRequest<Bytes>, bool, MuxLease)> {
        let mut entries = self.entries.lock().await;
        entries.retain(|e| e.is_healthy(max_reusable, max_reuse_times));
        // Pick the live entry with the fewest active streams that still has room.
        let mut best_idx: Option<usize> = None;
        let mut best_active = usize::MAX;
        for (idx, e) in entries.iter().enumerate() {
            if !e.alive.load(Ordering::Acquire) {
                continue;
            }
            let active = e.active_streams.load(Ordering::Acquire);
            if active < max_concurrency && active < best_active {
                best_active = active;
                best_idx = Some(idx);
            }
        }
        // Spread across additional TCP+TLS+H2 connections once an entry carries 4+ active streams.
        if let Some(idx) = best_idx {
            let can_spread = entries.len() < max_conns && best_active >= 4;
            if !can_spread && let Some(entry) = entries.get_mut(idx) {
                entry.active_streams.fetch_add(1, Ordering::AcqRel);
                entry.total_used = entry.total_used.saturating_add(1);
                return Some((
                    entry.sender.clone(),
                    entry.is_tls_h2,
                    MuxLease {
                        active_streams: Arc::clone(&entry.active_streams),
                        alive: Arc::clone(&entry.alive),
                    },
                ));
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    async fn acquire(
        &self,
        endpoint: &XoEndpoint,
        authority: &str,
        transport: &Arc<dyn XoTransport>,
        security: &Arc<dyn XoSecurity>,
        cfg: &XoXHttpConfig,
        ctx: &mut XoDialContext,
        force_fresh: bool,
    ) -> Result<(h2::client::SendRequest<Bytes>, bool, MuxLease), XoError> {
        let (max_conns, max_concurrency, max_reusable, max_reuse_times) = resolve_xmux_limits(cfg);
        if !force_fresh
            && let Some(reused) = self
                .try_reuse(max_conns, max_concurrency, max_reusable, max_reuse_times)
                .await
        {
            return Ok(reused);
        }

        // Singleflight dial: prevents a thundering herd of 38 fresh TLS+H2 handshakes.
        let _dial_guard = self.dial_lock.lock().await;
        if !force_fresh
            && let Some(reused) = self
                .try_reuse(max_conns, max_concurrency, max_reusable, max_reuse_times)
                .await
        {
            return Ok(reused);
        }

        let raw = transport.dial(endpoint, ctx).await?;
        let secured = security.wrap(raw, authority).await?;
        let is_tls_h2 = secured
            .alpn
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case("h2"));
        if let Some(ref proto) = secured.alpn
            && !proto.eq_ignore_ascii_case("h2")
        {
            return Err(XoError::TransportError(format!(
                "XHTTP requires HTTP/2 (ALPN 'h2'), server negotiated '{proto}'"
            )));
        }

        let (sender, alive) = handshake_h2(secured.stream).await?;
        let active_streams = Arc::new(AtomicUsize::new(1));
        let lease = MuxLease {
            active_streams: Arc::clone(&active_streams),
            alive: Arc::clone(&alive),
        };
        let entry = MuxEntry {
            sender: sender.clone(),
            active_streams,
            alive,
            created_at: Instant::now(),
            total_used: 1,
            is_tls_h2,
        };
        let mut entries = self.entries.lock().await;
        entries.retain(|e| e.is_healthy(max_reusable, max_reuse_times));
        entries.push(entry);
        Ok((sender, is_tls_h2, lease))
    }
}

fn parse_range_max(raw: Option<&str>) -> Option<u64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((_, right)) = s.split_once('-') {
        right.trim().parse::<u64>().ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn resolve_xmux_limits(cfg: &XoXHttpConfig) -> (usize, usize, Duration, u64) {
    let xmux = cfg.extra.as_ref().and_then(|e| e.xmux.as_ref());
    let max_conns = xmux
        .and_then(|x| parse_range_max(x.max_connections.as_deref()))
        .filter(|v| *v > 0)
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_XMUX_MAX_CONNS)
        .clamp(1, if cfg!(feature = "ios-low-mem") { 2 } else { 32 });
    let max_conc = xmux
        .and_then(|x| parse_range_max(x.max_concurrency.as_deref()))
        .filter(|v| *v > 0)
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_XMUX_MAX_CONCURRENCY)
        .clamp(1, if cfg!(feature = "ios-low-mem") { 32 } else { 256 });
    let max_secs = xmux
        .and_then(|x| parse_range_max(x.h_max_reusable_secs.as_deref()))
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_XMUX_MAX_REUSABLE_SECS);
    let max_reuse = xmux
        .and_then(|x| parse_range_max(x.h_max_request_times.as_deref()))
        .unwrap_or(0);
    (max_conns, max_conc, Duration::from_secs(max_secs), max_reuse)
}

async fn handshake_h2(
    io: Box<dyn XoStream>,
) -> Result<(h2::client::SendRequest<Bytes>, Arc<AtomicBool>), XoError> {
    let (h2_send, conn) = h2::client::Builder::new()
        .initial_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_send_buffer_size(H2_MAX_SEND_BUF)
        .handshake(io)
        .await
        .map_err(|e| XoError::TransportError(format!("XHTTP h2 handshake: {e}")))?;

    let alive = Arc::new(AtomicBool::new(true));
    let alive_bg = Arc::clone(&alive);
    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(target: "xo::proto", error = %err, "XHTTP h2 connection closed");
        }
        alive_bg.store(false, Ordering::Release);
    });
    Ok((h2_send, alive))
}

/// Duplex bridge stream whose `Drop` immediately cancels the paired HTTP/2 pump tasks
/// and releases its XMUX active-stream lease (eliminating zombie streams).
struct XoXHttpBridgeStream {
    inner: DuplexStream,
    cancel: CancellationToken,
    _lease: Option<MuxLease>,
}

impl Drop for XoXHttpBridgeStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AsyncRead for XoXHttpBridgeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for XoXHttpBridgeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Dial an `XoStream` tunnelled through a shared `XoH2MuxPool` (retries once on stale H2 conn).
pub async fn dial_xhttp_pooled(
    endpoint: &XoEndpoint,
    transport: &Arc<dyn XoTransport>,
    security: &Arc<dyn XoSecurity>,
    cfg: &XoXHttpConfig,
    pool: &Arc<XoH2MuxPool>,
    ctx: &mut XoDialContext,
) -> Result<Box<dyn XoStream>, XoError> {
    let authority = cfg
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&endpoint.host)
        .to_owned();
    let has_dl = cfg
        .extra
        .as_ref()
        .and_then(|e| e.download_settings.as_ref())
        .is_some();

    for attempt in 0..2 {
        let force_fresh = attempt > 0;
        let (h2_send, is_tls_h2, lease) = pool
            .acquire(
                endpoint,
                &authority,
                transport,
                security,
                cfg,
                ctx,
                force_fresh,
            )
            .await?;
        let mode = resolve_xhttp_mode(cfg.mode, cfg.is_reality, is_tls_h2, has_dl);
        match open_xhttp_on_h2(h2_send, &authority, cfg, mode, Some(lease)).await {
            Ok(stream) => return Ok(stream),
            Err((err, Some(dead_lease))) if attempt == 0 => {
                dead_lease.mark_dead();
                tracing::debug!(
                    target: "xo::proto",
                    error = %err,
                    "XHTTP pooled H2 conn stale; retrying on fresh connection"
                );
            }
            Err((err, maybe_lease)) => {
                if let Some(dead_lease) = maybe_lease {
                    dead_lease.mark_dead();
                }
                return Err(err);
            }
        }
    }
    Err(XoError::TransportError(
        "XHTTP pooled dial exhausted retries".into(),
    ))
}

/// Dial a standalone unpooled `XoStream` tunnelled through HTTP/2 XHTTP.
pub async fn dial_xhttp_stream(
    endpoint: &XoEndpoint,
    transport: &Arc<dyn XoTransport>,
    security: &Arc<dyn XoSecurity>,
    cfg: &XoXHttpConfig,
    ctx: &mut XoDialContext,
) -> Result<Box<dyn XoStream>, XoError> {
    let authority = cfg
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&endpoint.host)
        .to_owned();

    let raw = transport.dial(endpoint, ctx).await?;
    let secured = security.wrap(raw, &authority).await?;
    let is_tls_h2 = secured
        .alpn
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("h2"));
    if let Some(ref proto) = secured.alpn
        && !proto.eq_ignore_ascii_case("h2")
    {
        return Err(XoError::TransportError(format!(
            "XHTTP requires HTTP/2 (ALPN 'h2'), server negotiated '{proto}'"
        )));
    }
    let has_dl = cfg
        .extra
        .as_ref()
        .and_then(|e| e.download_settings.as_ref())
        .is_some();
    let mode = resolve_xhttp_mode(cfg.mode, cfg.is_reality, is_tls_h2, has_dl);

    dial_xhttp_over_io(secured.stream, &authority, cfg, mode).await
}

/// Perform HTTP/2 handshake over an already-secured `XoStream` and start the XHTTP pump.
pub async fn dial_xhttp_over_io(
    io: Box<dyn XoStream>,
    authority: &str,
    cfg: &XoXHttpConfig,
    mode: XoXHttpMode,
) -> Result<Box<dyn XoStream>, XoError> {
    let (h2_send, _alive) = handshake_h2(io).await?;
    open_xhttp_on_h2(h2_send, authority, cfg, mode, None)
        .await
        .map_err(|(err, _)| err)
}

async fn open_xhttp_on_h2(
    h2_send: h2::client::SendRequest<Bytes>,
    authority: &str,
    cfg: &XoXHttpConfig,
    mode: XoXHttpMode,
    lease: Option<MuxLease>,
) -> Result<Box<dyn XoStream>, (XoError, Option<MuxLease>)> {
    let (min_pad, max_pad) = parse_padding_range(
        cfg.extra
            .as_ref()
            .and_then(|e| e.x_padding_bytes.as_deref()),
    );
    let extra_headers = cfg
        .extra
        .as_ref()
        .map(|e| e.headers.clone())
        .unwrap_or_default();

    let (client_io, bridge_io) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    let (bridge_rx, bridge_tx) = tokio::io::split(bridge_io);
    let cancel = CancellationToken::new();

    match mode {
        XoXHttpMode::StreamOne => {
            let mut sender = match h2_send.ready().await {
                Ok(s) => s,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP h2 ready: {e}")),
                        lease,
                    ));
                }
            };
            let path = stream_one_path(&cfg.path);
            let mut req = match build_xhttp_req(
                Method::POST,
                authority,
                &path,
                &extra_headers,
                min_pad,
                max_pad,
            ) {
                Ok(r) => r,
                Err(e) => return Err((e, lease)),
            };
            if !req.headers().contains_key("content-type") {
                req.headers_mut()
                    .insert("content-type", HeaderValue::from_static("application/grpc"));
            }
            let (resp_fut, send_stream) = match sender.send_request(req, false) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP stream-one send: {e}")),
                        lease,
                    ));
                }
            };

            spawn_stream_upload(bridge_rx, send_stream, cancel.clone());
            spawn_response_download(resp_fut, bridge_tx, cancel.clone());
        }
        XoXHttpMode::StreamUp | XoXHttpMode::Auto => {
            let uuid = match super::generate_session_uuid() {
                Ok(u) => u,
                Err(e) => return Err((e, lease)),
            };
            let mut get_sender = match h2_send.clone().ready().await {
                Ok(s) => s,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP h2 GET ready: {e}")),
                        lease,
                    ));
                }
            };
            let get_path = session_get_path(&cfg.path, &uuid);
            let get_req = match build_xhttp_req(
                Method::GET,
                authority,
                &get_path,
                &extra_headers,
                min_pad,
                max_pad,
            ) {
                Ok(r) => r,
                Err(e) => return Err((e, lease)),
            };
            let (get_resp, _) = match get_sender.send_request(get_req, true) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP stream-up GET: {e}")),
                        lease,
                    ));
                }
            };

            let mut post_sender = match h2_send.ready().await {
                Ok(s) => s,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP h2 POST ready: {e}")),
                        lease,
                    ));
                }
            };
            let post_path = stream_up_post_path(&cfg.path, &uuid);
            let mut post_req = match build_xhttp_req(
                Method::POST,
                authority,
                &post_path,
                &extra_headers,
                min_pad,
                max_pad,
            ) {
                Ok(r) => r,
                Err(e) => return Err((e, lease)),
            };
            if !post_req.headers().contains_key("content-type") {
                post_req
                    .headers_mut()
                    .insert("content-type", HeaderValue::from_static("application/grpc"));
            }
            let (post_resp, send_stream) = match post_sender.send_request(post_req, false) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP stream-up POST: {e}")),
                        lease,
                    ));
                }
            };
            let drain_cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = drain_cancel.cancelled() => {}
                    res = post_resp => {
                        match res {
                            Ok(resp) => {
                                if !resp.status().is_success() {
                                    tracing::warn!(
                                        target: "xo::proto",
                                        status = %resp.status(),
                                        "XHTTP stream-up POST returned non-2xx status"
                                    );
                                }
                                let mut body = resp.into_body();
                                loop {
                                    tokio::select! {
                                        () = drain_cancel.cancelled() => break,
                                        frame = body.data() => match frame {
                                            Some(Ok(data)) => {
                                                let _ = body.flow_control().release_capacity(data.len());
                                            }
                                            _ => break,
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::debug!(
                                    target: "xo::proto",
                                    error = %err,
                                    "XHTTP stream-up POST response closed"
                                );
                            }
                        }
                    }
                }
            });

            spawn_stream_upload(bridge_rx, send_stream, cancel.clone());
            spawn_response_download(get_resp, bridge_tx, cancel.clone());
        }
        XoXHttpMode::PacketUp => {
            let uuid = match super::generate_session_uuid() {
                Ok(u) => u,
                Err(e) => return Err((e, lease)),
            };
            let mut get_sender = match h2_send.clone().ready().await {
                Ok(s) => s,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP h2 GET ready: {e}")),
                        lease,
                    ));
                }
            };
            let get_path = session_get_path(&cfg.path, &uuid);
            let get_req = match build_xhttp_req(
                Method::GET,
                authority,
                &get_path,
                &extra_headers,
                min_pad,
                max_pad,
            ) {
                Ok(r) => r,
                Err(e) => return Err((e, lease)),
            };
            let (get_resp, _) = match get_sender.send_request(get_req, true) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err((
                        XoError::TransportError(format!("XHTTP packet-up GET: {e}")),
                        lease,
                    ));
                }
            };

            spawn_response_download(get_resp, bridge_tx, cancel.clone());
            spawn_packet_up_upload(
                bridge_rx,
                h2_send,
                authority.to_owned(),
                cfg.path.clone(),
                uuid,
                extra_headers,
                min_pad,
                max_pad,
                cancel.clone(),
            );
        }
    }

    Ok(Box::new(XoXHttpBridgeStream {
        inner: client_io,
        cancel,
        _lease: lease,
    }) as Box<dyn XoStream>)
}

fn build_xhttp_req(
    method: Method,
    authority: &str,
    path: &str,
    extra_headers: &BTreeMap<String, String>,
    min_pad: usize,
    max_pad: usize,
) -> Result<Request<()>, XoError> {
    let padding = generate_x_padding(min_pad, max_pad)?;
    let referer = build_padding_referer(authority, path, &padding);
    let uri = format!("https://{authority}{path}");
    let mut builder = Request::builder().method(method).uri(uri);

    let has_ua = extra_headers
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case("user-agent"));
    let has_referer = extra_headers
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case("referer"));
    let has_cache_control = extra_headers
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case("cache-control"));

    if !has_ua {
        builder = builder.header("user-agent", "Mozilla/5.0");
    }
    if !has_referer {
        builder = builder.header("referer", referer);
    }
    if !has_cache_control {
        builder = builder.header("cache-control", "no-store");
    }

    for (k, v) in extra_headers {
        let lower = k.trim().to_ascii_lowercase();
        if lower == "host" || lower == "content-length" || lower == "transfer-encoding" {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    builder
        .body(())
        .map_err(|e| XoError::TransportError(format!("XHTTP request build: {e}")))
}

fn spawn_stream_upload<R>(
    mut reader: R,
    mut send_stream: h2::SendStream<Bytes>,
    cancel: CancellationToken,
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK_BUF_BYTES];
        loop {
            let n = tokio::select! {
                () = cancel.cancelled() => {
                    send_stream.send_reset(h2::Reason::CANCEL);
                    break;
                }
                res = reader.read(&mut buf) => match res {
                    Ok(0) => {
                        let _ = send_stream.send_data(Bytes::new(), true);
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => {
                        send_stream.send_reset(h2::Reason::CANCEL);
                        break;
                    }
                }
            };
            let Some(slice) = buf.get(..n) else {
                break;
            };
            let mut offset = 0usize;
            while offset < slice.len() {
                let remaining = slice.len().saturating_sub(offset);
                send_stream.reserve_capacity(remaining);
                let granted = tokio::select! {
                    () = cancel.cancelled() => {
                        send_stream.send_reset(h2::Reason::CANCEL);
                        return;
                    }
                    cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx)) => match cap {
                        Some(Ok(c)) if c > 0 => c,
                        _ => return,
                    }
                };
                let take = remaining.min(granted);
                let end = offset.saturating_add(take);
                let Some(chunk) = slice.get(offset..end) else {
                    return;
                };
                if send_stream
                    .send_data(Bytes::copy_from_slice(chunk), false)
                    .is_err()
                {
                    return;
                }
                offset = end;
            }
        }
    });
}

fn spawn_response_download<W>(
    resp_fut: h2::client::ResponseFuture,
    mut writer: W,
    cancel: CancellationToken,
) where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let resp = tokio::select! {
            () = cancel.cancelled() => return,
            res = resp_fut => match res {
                Ok(r) => r,
                Err(err) => {
                    tracing::debug!(target: "xo::proto", error = %err, "XHTTP response error");
                    let _ = writer.shutdown().await;
                    return;
                }
            }
        };
        if !resp.status().is_success() {
            tracing::warn!(
                target: "xo::proto",
                status = %resp.status(),
                "XHTTP server returned non-2xx status"
            );
            let _ = writer.shutdown().await;
            return;
        }
        let mut body = resp.into_body();
        loop {
            let frame = tokio::select! {
                () = cancel.cancelled() => return,
                f = body.data() => f,
            };
            match frame {
                Some(Ok(data)) => {
                    let len = data.len();
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        wr = writer.write_all(&data) => {
                            if wr.is_err() {
                                break;
                            }
                        }
                    }
                    let _ = body.flow_control().release_capacity(len);
                }
                Some(Err(_)) | None => break,
            }
        }
        let _ = writer.shutdown().await;
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_packet_up_upload<R>(
    mut reader: R,
    h2_send: h2::client::SendRequest<Bytes>,
    authority: String,
    base_path: String,
    uuid: String,
    extra_headers: BTreeMap<String, String>,
    min_pad: usize,
    max_pad: usize,
    cancel: CancellationToken,
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; PACKET_UP_CHUNK_BYTES];
        let mut seq = 0u64;
        loop {
            let n = tokio::select! {
                () = cancel.cancelled() => break,
                res = reader.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            let Some(slice) = buf.get(..n) else {
                break;
            };
            let Ok(mut sender) = (tokio::select! {
                () = cancel.cancelled() => return,
                r = h2_send.clone().ready() => r,
            }) else {
                break;
            };
            let path = packet_up_post_path(&base_path, &uuid, seq);
            let Ok(req) = build_xhttp_req(
                Method::POST,
                &authority,
                &path,
                &extra_headers,
                min_pad,
                max_pad,
            ) else {
                break;
            };
            let Ok((resp_fut, mut post_body)) = sender.send_request(req, false) else {
                break;
            };
            if let Err(err) = post_body.send_data(Bytes::copy_from_slice(slice), true) {
                tracing::debug!(target: "xo::proto", seq, error = %err, "XHTTP packet-up POST body failed");
                break;
            }
            let res = tokio::select! {
                () = cancel.cancelled() => return,
                r = resp_fut => r,
            };
            match res {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        tracing::warn!(
                            target: "xo::proto",
                            seq,
                            status = %resp.status(),
                            "XHTTP packet-up POST returned non-2xx status"
                        );
                        break;
                    }
                }
                Err(err) => {
                    tracing::debug!(target: "xo::proto", seq, error = %err, "XHTTP packet-up POST response failed");
                    break;
                }
            }
            seq = seq.saturating_add(1);
        }
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use http::Response;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_h2_echo_server(mode_expect: &'static str) -> Box<dyn XoStream> {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            if mode_expect == "stream-one" {
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    assert_eq!(req.method(), Method::POST);
                    assert!(req.uri().path().ends_with('/'));
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let mut send = respond
                            .send_response(Response::builder().status(200).body(()).unwrap(), false)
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
            } else {
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(16);
                let mut dl_task_spawned = false;
                let (dl_tx, dl_rx) = tokio::sync::oneshot::channel::<h2::SendStream<Bytes>>();
                let mut dl_tx = Some(dl_tx);
                tokio::spawn(async move {
                    if let Ok(mut send) = dl_rx.await {
                        while let Some(chunk) = rx.recv().await {
                            if send.send_data(chunk, false).is_err() {
                                break;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    }
                });
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    if req.method() == Method::GET {
                        if !dl_task_spawned {
                            let send = respond
                                .send_response(
                                    Response::builder().status(200).body(()).unwrap(),
                                    false,
                                )
                                .unwrap();
                            if let Some(ch) = dl_tx.take() {
                                let _ = ch.send(send);
                            }
                            dl_task_spawned = true;
                        }
                    } else {
                        let mut body = req.into_body();
                        let tx_c = tx.clone();
                        tokio::spawn(async move {
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                let _ = tx_c.send(chunk).await;
                            }
                            let _ = respond.send_response(
                                Response::builder().status(200).body(()).unwrap(),
                                true,
                            );
                        });
                    }
                }
            }
        });
        Box::new(client_io)
    }

    #[tokio::test]
    async fn xhttp_stream_one_echo_roundtrip() {
        let server_io = spawn_h2_echo_server("stream-one").await;
        let cfg = XoXHttpConfig {
            mode: XoXHttpMode::StreamOne,
            path: "/xhttp".into(),
            host: Some("example.com".into()),
            extra: None,
            is_reality: false,
        };
        let mut s = dial_xhttp_over_io(server_io, "example.com", &cfg, XoXHttpMode::StreamOne)
            .await
            .unwrap();
        s.write_all(b"hello-xhttp-stream-one").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 22];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-xhttp-stream-one");
    }

    #[tokio::test]
    async fn xhttp_stream_up_echo_roundtrip() {
        let server_io = spawn_h2_echo_server("stream-up").await;
        let cfg = XoXHttpConfig {
            mode: XoXHttpMode::StreamUp,
            path: "/xhttp".into(),
            host: Some("example.com".into()),
            extra: None,
            is_reality: false,
        };
        let mut s = dial_xhttp_over_io(server_io, "example.com", &cfg, XoXHttpMode::StreamUp)
            .await
            .unwrap();
        s.write_all(b"hello-xhttp-stream-up").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 21];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-xhttp-stream-up");
    }

    #[tokio::test]
    async fn xhttp_packet_up_echo_roundtrip() {
        let server_io = spawn_h2_echo_server("packet-up").await;
        let cfg = XoXHttpConfig {
            mode: XoXHttpMode::PacketUp,
            path: "/xhttp".into(),
            host: Some("example.com".into()),
            extra: None,
            is_reality: false,
        };
        let mut s = dial_xhttp_over_io(server_io, "example.com", &cfg, XoXHttpMode::PacketUp)
            .await
            .unwrap();
        s.write_all(b"hello-xhttp-packet-up").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 21];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-xhttp-packet-up");
    }
}
