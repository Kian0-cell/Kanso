//! HTTPS diagnostic endpoint handler serving both ALPN `h2` (direct RFC 9113
//! responder honoring all 5 flow-control/graceful-close constraints) and `http/1.1`
//! (including `/v1/ws-echo`, strictly restricted to `http/1.1`).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;
use xo_core::XoError;
use xo_tls::XoJa4Report;

use crate::auth::XoAuthGuard;
use crate::config::XoEchodConfig;
use crate::h2_sniff::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS,
    FRAME_PING, FRAME_RST_STREAM, FRAME_SETTINGS, FRAME_WINDOW_UPDATE, H2_ERR_FLOW_CONTROL_ERROR,
    H2_ERR_NO_ERROR, XoH2Fingerprint, encode_h2_literal_headers, read_h2_frame, send_goaway,
    send_ping_ack, send_settings_ack, send_window_update, sniff_h2_initial_request, write_h2_frame,
};
use crate::metrics::XoEchodMetrics;

/// Pre-generated 64 KiB low-compressibility payload buffer (zero hot-path CSPRNG, non-zero).
#[derive(Clone)]
pub struct XoDownPayload(Bytes);

impl XoDownPayload {
    /// Generate a deterministic high-entropy 64 KiB read-only buffer via SplitMix64.
    #[must_use]
    pub fn generate() -> Self {
        let mut buf = vec![0u8; 64 * 1024];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut i = 0usize;
        while i < buf.len() {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = bytes.len().min(buf.len().saturating_sub(i));
            if let (Some(dst), Some(src)) = (buf.get_mut(i..i.saturating_add(take)), bytes.get(..take))
            {
                dst.copy_from_slice(src);
            }
            i = i.saturating_add(take);
        }
        Self(Bytes::from(buf))
    }

    /// Borrow the underlying immutable bytes slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Metadata collected prior to HTTP request dispatch.
#[derive(Debug, Clone)]
pub struct XoConnMeta {
    pub ja4: XoJa4Report,
    pub tls_version: String,
    pub alpn: String,
    pub cipher_suite: String,
    pub proxy_protocol_used: bool,
    pub client_addr: Option<SocketAddr>,
}

/// Shared state across `xo-echod` HTTP/1.1 and HTTP/2 connection handlers.
pub struct XoHttpState {
    pub config: XoEchodConfig,
    pub auth: Arc<XoAuthGuard>,
    pub metrics: Arc<XoEchodMetrics>,
    pub down_payload: XoDownPayload,
}

#[derive(Serialize)]
struct FpResponse {
    ja4: String,
    ja4_r: String,
    tls_version: String,
    alpn: String,
    cipher_suite: String,
    has_sni: bool,
    has_x25519_mlkem768: bool,
    proxy_protocol_used: bool,
    connection_reused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    h2: Option<XoH2Fingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip: Option<String>,
}

/// Handle an established TLS connection on ALPN `h2`.
pub async fn handle_h2_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    meta: XoConnMeta,
    state: Arc<XoHttpState>,
) -> Result<(), XoError> {
    let mut req = sniff_h2_initial_request(&mut stream).await?;
    let (path_only, query) = split_path_query(&req.path);
    let token = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-xo-token"))
        .map(|(_, v)| v.as_str());

    if !state.auth.check_rate_limit() {
        state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
        send_h2_simple_response(&mut stream, req.stream_id, 429, "application/json", br#"{"error":"rate_limited"}"#).await?;
        send_goaway(&mut stream, req.state.last_stream_id, H2_ERR_NO_ERROR).await?;
        return Ok(());
    }

    match (req.method.as_str(), path_only) {
        ("GET", "/v1/fp") => {
            state.metrics.fp_requests.fetch_add(1, Ordering::Relaxed);
            let body = build_fp_json(&meta, Some(req.fingerprint), query, state.config.echo_ip_default);
            send_h2_simple_response(&mut stream, req.stream_id, 200, "application/json", &body).await?;
        }
        ("GET", "/v1/ping") => {
            state.metrics.ping_requests.fetch_add(1, Ordering::Relaxed);
            let body = build_ping_json();
            send_h2_simple_response(&mut stream, req.stream_id, 200, "application/json", &body).await?;
        }
        ("GET", "/v1/down") => {
            if state.auth.verify_token(token, "GET", path_only).is_err() {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h2_simple_response(&mut stream, req.stream_id, 404, "text/plain", b"not found").await?;
                send_goaway(&mut stream, req.state.last_stream_id, H2_ERR_NO_ERROR).await?;
                return Ok(());
            }
            let Some(permit) = state.auth.try_acquire_speed_slot() else {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h2_simple_response(&mut stream, req.stream_id, 404, "text/plain", b"not found").await?;
                send_goaway(&mut stream, req.state.last_stream_id, H2_ERR_NO_ERROR).await?;
                return Ok(());
            };
            state.metrics.down_requests.fetch_add(1, Ordering::Relaxed);
            let requested = parse_query_u64(query, "bytes").unwrap_or(1_048_576);
            let total = requested.min(state.config.max_down_bytes);
            handle_h2_down_split(stream, req.stream_id, &mut req.state, &state.down_payload, total, permit).await?;
            return Ok(());
        }
        ("POST", "/v1/up") => {
            if state.auth.verify_token(token, "POST", path_only).is_err() {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h2_simple_response(&mut stream, req.stream_id, 404, "text/plain", b"not found").await?;
                send_goaway(&mut stream, req.state.last_stream_id, H2_ERR_NO_ERROR).await?;
                return Ok(());
            }
            let Some(permit) = state.auth.try_acquire_speed_slot() else {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h2_simple_response(&mut stream, req.stream_id, 404, "text/plain", b"not found").await?;
                send_goaway(&mut stream, req.state.last_stream_id, H2_ERR_NO_ERROR).await?;
                return Ok(());
            };
            state.metrics.up_requests.fetch_add(1, Ordering::Relaxed);
            handle_h2_up(&mut stream, req.stream_id, &mut req.state, req.end_stream, state.config.max_up_bytes, permit).await?;
        }
        ("GET", "/v1/ws-echo") => {
            // Constraint #5: WebSocket echo strictly serves ALPN http/1.1 only.
            send_h2_simple_response(
                &mut stream,
                req.stream_id,
                400,
                "application/json",
                br#"{"error":"ws-echo requires ALPN http/1.1"}"#,
            )
            .await?;
        }
        _ => {
            send_h2_simple_response(&mut stream, req.stream_id, 404, "text/plain", b"not found").await?;
        }
    }

    // Constraint #4: gracefully send GOAWAY after flushing response, then TLS close_notify.
    stream.flush().await?;
    send_goaway(&mut stream, req.state.last_stream_id, H2_ERR_NO_ERROR).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn send_h2_simple_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), XoError> {
    let cl = body.len().to_string();
    let hdr_block = encode_h2_literal_headers(
        status,
        &[("content-type", content_type), ("content-length", &cl)],
    );
    write_h2_frame(writer, FRAME_HEADERS, FLAG_END_HEADERS, stream_id, &hdr_block).await?;
    write_h2_frame(writer, FRAME_DATA, FLAG_END_STREAM, stream_id, body).await?;
    writer.flush().await?;
    Ok(())
}

/// Stream `/v1/down` over HTTP/2 using split reader/writer tasks so `RST_STREAM`,
/// `PING`, and `WINDOW_UPDATE` are serviced immediately even while `send_window > 0`.
async fn handle_h2_down_split<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    stream_id: u32,
    h2: &mut crate::h2_sniff::XoH2ConnState,
    payload: &XoDownPayload,
    total: u64,
    permit: OwnedSemaphorePermit,
) -> Result<(), XoError> {
    let _permit = permit;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let reader_task = tokio::spawn(async move {
        while let Ok(frame) = read_h2_frame(&mut reader, 1024 * 1024).await {
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    let cl = total.to_string();
    let hdr_block = encode_h2_literal_headers(
        200,
        &[
            ("content-type", "application/octet-stream"),
            ("content-length", &cl),
        ],
    );
    write_h2_frame(&mut writer, FRAME_HEADERS, FLAG_END_HEADERS, stream_id, &hdr_block).await?;
    writer.flush().await?;

    let src = payload.as_bytes();
    let mut sent: u64 = 0;
    let mut offset: usize = 0;
    let mut aborted = false;

    while sent < total {
        // Non-blocking drain of control frames (RST_STREAM / PING / WINDOW_UPDATE / SETTINGS).
        while let Ok(frame) = rx.try_recv() {
            match process_down_ctrl_frame(&mut writer, stream_id, h2, frame).await? {
                DownCtrl::Continue => {}
                DownCtrl::Abort => {
                    aborted = true;
                    break;
                }
            }
        }
        if aborted {
            break;
        }

        let win = h2.send_window_conn.min(h2.send_window_stream);
        if win <= 0 {
            let Some(frame) = rx.recv().await else {
                break;
            };
            if matches!(
                process_down_ctrl_frame(&mut writer, stream_id, h2, frame).await?,
                DownCtrl::Abort
            ) {
                break;
            }
            continue;
        }

        let rem = total.saturating_sub(sent);
        let max_chunk = (win as usize)
            .min(h2.peer_max_frame_size)
            .min(src.len().saturating_sub(offset))
            .min(usize::try_from(rem).unwrap_or(usize::MAX));
        let is_last = sent.saturating_add(max_chunk as u64) == total;
        let flags = if is_last { FLAG_END_STREAM } else { 0 };
        let chunk = src
            .get(offset..offset.saturating_add(max_chunk))
            .ok_or_else(|| XoError::Http2Protocol("down slice out of bounds".into()))?;

        if let Err(e) = h2.consume_send_window(max_chunk) {
            send_goaway(&mut writer, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
            reader_task.abort();
            return Err(e);
        }
        if let Err(e) = write_h2_frame(&mut writer, FRAME_DATA, flags, stream_id, chunk).await {
            reader_task.abort();
            return Err(e);
        }
        writer.flush().await?;

        sent = sent.saturating_add(max_chunk as u64);
        offset = (offset.saturating_add(max_chunk)) % src.len();
    }

    reader_task.abort();
    // Constraint #4: gracefully send GOAWAY after flushing response, then TLS close_notify.
    writer.flush().await?;
    send_goaway(&mut writer, h2.last_stream_id, H2_ERR_NO_ERROR).await?;
    let _ = writer.shutdown().await;
    Ok(())
}

enum DownCtrl {
    Continue,
    Abort,
}

async fn process_down_ctrl_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    h2: &mut crate::h2_sniff::XoH2ConnState,
    frame: crate::h2_sniff::XoH2Frame,
) -> Result<DownCtrl, XoError> {
    match frame.frame_type {
        FRAME_WINDOW_UPDATE => {
            let &[b0, b1, b2, b3] = frame.payload.as_slice() else {
                send_goaway(writer, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                return Err(XoError::Http2Protocol("invalid WINDOW_UPDATE len".into()));
            };
            let inc = u32::from_be_bytes([b0 & 0x7f, b1, b2, b3]);
            if let Err(e) = h2.apply_send_window_update(frame.stream_id, inc) {
                send_goaway(writer, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                return Err(e);
            }
        }
        FRAME_PING => {
            if (frame.flags & FLAG_ACK) == 0 {
                send_ping_ack(writer, &frame.payload).await?;
            }
        }
        FRAME_SETTINGS => {
            if (frame.flags & FLAG_ACK) == 0 {
                if let Err(e) = h2.apply_settings(&frame.payload, None) {
                    send_goaway(writer, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                    return Err(e);
                }
                send_settings_ack(writer).await?;
                writer.flush().await?;
            }
        }
        FRAME_RST_STREAM if frame.stream_id == stream_id => {
            return Ok(DownCtrl::Abort);
        }
        FRAME_GOAWAY => {
            return Ok(DownCtrl::Abort);
        }
        _ => {}
    }
    Ok(DownCtrl::Continue)
}

/// Sink `/v1/up` over HTTP/2 replenishing `WINDOW_UPDATE` on **both** `stream 0` and `stream_id`
/// with strict `checked_add`/`checked_sub` and `2^31 - 1` bounds.
async fn handle_h2_up<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    h2: &mut crate::h2_sniff::XoH2ConnState,
    initial_end_stream: bool,
    max_up_bytes: u64,
    permit: OwnedSemaphorePermit,
) -> Result<(), XoError> {
    let _permit = permit;
    let start = Instant::now();
    let mut received: u64 = 0;
    let mut done = initial_end_stream;

    while !done {
        let frame = read_h2_frame(stream, 1024 * 1024).await?;
        match frame.frame_type {
            FRAME_DATA if frame.stream_id == stream_id => {
                let n = frame.payload.len();
                received = received.saturating_add(n as u64);
                if received > max_up_bytes {
                    send_goaway(stream, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                    return Err(XoError::Http2Protocol("upload exceeded max_up_bytes".into()));
                }
                if n > 0 {
                    if let Err(e) = h2.consume_recv_window(n) {
                        send_goaway(stream, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                        return Err(e);
                    }
                    // Constraint #2: replenish BOTH connection (stream 0) and stream windows.
                    let inc = u32::try_from(n)
                        .map_err(|_| XoError::Http2Protocol("DATA len overflow".into()))?;
                    if let Err(e) = h2.replenish_recv_window(inc) {
                        send_goaway(stream, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                        return Err(e);
                    }
                    send_window_update(stream, 0, inc).await?;
                    send_window_update(stream, stream_id, inc).await?;
                    stream.flush().await?;
                }
                if (frame.flags & FLAG_END_STREAM) != 0 {
                    done = true;
                }
            }
            FRAME_PING => {
                if (frame.flags & FLAG_ACK) == 0 {
                    send_ping_ack(stream, &frame.payload).await?;
                }
            }
            FRAME_SETTINGS => {
                if (frame.flags & FLAG_ACK) == 0 {
                    if let Err(e) = h2.apply_settings(&frame.payload, None) {
                        send_goaway(stream, h2.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                        return Err(e);
                    }
                    send_settings_ack(stream).await?;
                    stream.flush().await?;
                }
            }
            FRAME_RST_STREAM if frame.stream_id == stream_id => {
                return Ok(());
            }
            FRAME_GOAWAY => return Ok(()),
            _ => {}
        }
    }

    let elapsed_us = start.elapsed().as_micros() as u64;
    let body = serde_json::json!({
        "received_bytes": received,
        "server_elapsed_us": elapsed_us,
    });
    let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
    send_h2_simple_response(stream, stream_id, 200, "application/json", &body_bytes).await
}

/// Handle an established TLS connection on ALPN `http/1.1` (including `/v1/ws-echo`).
pub async fn handle_h1_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    meta: XoConnMeta,
    state: Arc<XoHttpState>,
) -> Result<(), XoError> {
    let mut buf = Vec::with_capacity(4_096);
    let mut tmp = [0u8; 2_048];
    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(XoError::TransportError("http/1.1 header exceeded 64 KiB".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        if let Some(s) = tmp.get(..n) {
            buf.extend_from_slice(s);
        }
    };

    let head = std::str::from_utf8(buf.get(..header_end).unwrap_or(&[]))
        .map_err(|_| XoError::TransportError("non-utf8 http/1.1 request".into()))?;
    let leftover = buf.get(header_end.saturating_add(4)..).unwrap_or(&[]).to_vec();

    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut rl_parts = req_line.split_whitespace();
    let method = rl_parts.next().unwrap_or("");
    let target = rl_parts.next().unwrap_or("/");
    let (path_only, query) = split_path_query(target);

    let mut token: Option<String> = None;
    let mut content_len: u64 = 0;
    let mut is_ws_upgrade = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("x-xo-token") {
                token = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("upgrade") && val.eq_ignore_ascii_case("websocket") {
                is_ws_upgrade = true;
            }
        }
    }

    if !state.auth.check_rate_limit() {
        state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
        send_h1_response(&mut stream, 429, "Too Many Requests", "application/json", br#"{"error":"rate_limited"}"#).await?;
        return Ok(());
    }

    match (method, path_only) {
        ("GET", "/v1/fp") => {
            state.metrics.fp_requests.fetch_add(1, Ordering::Relaxed);
            let body = build_fp_json(&meta, None, query, state.config.echo_ip_default);
            send_h1_response(&mut stream, 200, "OK", "application/json", &body).await?;
            let _ = stream.shutdown().await;
        }
        ("GET", "/v1/ping") => {
            state.metrics.ping_requests.fetch_add(1, Ordering::Relaxed);
            let body = build_ping_json();
            send_h1_response(&mut stream, 200, "OK", "application/json", &body).await?;
            let _ = stream.shutdown().await;
        }
        ("GET", "/v1/down") => {
            if state.auth.verify_token(token.as_deref(), "GET", path_only).is_err() {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h1_response(&mut stream, 404, "Not Found", "text/plain", b"not found").await?;
                let _ = stream.shutdown().await;
                return Ok(());
            }
            let Some(_permit) = state.auth.try_acquire_speed_slot() else {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h1_response(&mut stream, 404, "Not Found", "text/plain", b"not found").await?;
                let _ = stream.shutdown().await;
                return Ok(());
            };
            state.metrics.down_requests.fetch_add(1, Ordering::Relaxed);
            let requested = parse_query_u64(query, "bytes").unwrap_or(1_048_576);
            let total = requested.min(state.config.max_down_bytes);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(hdr.as_bytes()).await?;
            let src = state.down_payload.as_bytes();
            let mut sent = 0u64;
            while sent < total {
                let take = (total.saturating_sub(sent) as usize).min(src.len());
                if let Some(chunk) = src.get(..take) {
                    stream.write_all(chunk).await?;
                }
                sent = sent.saturating_add(take as u64);
            }
            stream.flush().await?;
            let _ = stream.shutdown().await;
        }
        ("POST", "/v1/up") => {
            if state.auth.verify_token(token.as_deref(), "POST", path_only).is_err() {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h1_response(&mut stream, 404, "Not Found", "text/plain", b"not found").await?;
                return Ok(());
            }
            let Some(_permit) = state.auth.try_acquire_speed_slot() else {
                state.metrics.rejected_requests.fetch_add(1, Ordering::Relaxed);
                send_h1_response(&mut stream, 404, "Not Found", "text/plain", b"not found").await?;
                return Ok(());
            };
            state.metrics.up_requests.fetch_add(1, Ordering::Relaxed);
            let target_len = content_len.min(state.config.max_up_bytes);
            if content_len > state.config.max_up_bytes {
                send_h1_response(&mut stream, 413, "Payload Too Large", "text/plain", b"too large").await?;
                return Ok(());
            }
            let start = Instant::now();
            let mut received = leftover.len() as u64;
            let mut sink_buf = [0u8; 32 * 1024];
            while received < target_len {
                let want = (target_len.saturating_sub(received) as usize).min(sink_buf.len());
                let Some(slice) = sink_buf.get_mut(..want) else { break; };
                let n = stream.read(slice).await?;
                if n == 0 {
                    break;
                }
                received = received.saturating_add(n as u64);
            }
            let body = serde_json::json!({
                "received_bytes": received,
                "server_elapsed_us": start.elapsed().as_micros() as u64,
            });
            let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
            send_h1_response(&mut stream, 200, "OK", "application/json", &body_bytes).await?;
            let _ = stream.shutdown().await;
        }
        ("GET", "/v1/ws-echo") if is_ws_upgrade => {
            // Re-prepend raw HTTP request bytes so tokio-tungstenite completes RFC 6455 handshake.
            let replay = crate::prefixed_stream::XoPrefixedStream::new(stream, buf);
            let mut ws = tokio_tungstenite::accept_async(replay)
                .await
                .map_err(|e| XoError::TransportError(format!("ws-echo upgrade failed: {e}")))?;
            while let Some(msg_res) = ws.next().await {
                let Ok(msg) = msg_res else { break; };
                if msg.is_close() {
                    let _ = ws.close(None).await;
                    break;
                }
                if (msg.is_text() || msg.is_binary() || msg.is_ping()) && ws.send(msg).await.is_err() {
                    break;
                }
            }
        }
        _ => {
            send_h1_response(&mut stream, 404, "Not Found", "text/plain", b"not found").await?;
            let _ = stream.shutdown().await;
        }
    }

    Ok(())
}

async fn send_h1_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), XoError> {
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(hdr.as_bytes()).await?;
    writer.write_all(body).await?;
    writer.flush().await?;
    Ok(())
}

fn build_fp_json(
    meta: &XoConnMeta,
    h2: Option<XoH2Fingerprint>,
    query: &str,
    default_echo_ip: bool,
) -> Vec<u8> {
    let echo_mode = parse_query_str(query, "echo_ip");
    let client_ip = match echo_mode {
        Some("true") => meta.client_addr.map(|a| a.ip().to_string()),
        Some("masked") => meta.client_addr.map(|a| mask_ip(a.ip())),
        Some("false") => None,
        None if default_echo_ip => meta.client_addr.map(|a| a.ip().to_string()),
        _ => None,
    };
    let resp = FpResponse {
        ja4: meta.ja4.ja4.clone(),
        ja4_r: meta.ja4.ja4_r.clone(),
        tls_version: meta.tls_version.clone(),
        alpn: meta.alpn.clone(),
        cipher_suite: meta.cipher_suite.clone(),
        has_sni: meta.ja4.has_sni,
        has_x25519_mlkem768: meta.ja4.has_x25519_mlkem768,
        proxy_protocol_used: meta.proxy_protocol_used,
        connection_reused: false,
        h2,
        client_ip,
    };
    serde_json::to_vec(&resp).unwrap_or_default()
}

fn build_ping_json() -> Vec<u8> {
    let ts_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    serde_json::to_vec(&serde_json::json!({
        "ok": true,
        "server_ts_us": ts_us,
    }))
    .unwrap_or_default()
}

fn mask_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

fn split_path_query(raw: &str) -> (&str, &str) {
    raw.split_once('?').unwrap_or((raw, ""))
}

fn parse_query_str<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
    parse_query_str(query, key)?.parse().ok()
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
