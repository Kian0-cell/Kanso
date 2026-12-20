//! Live async XHTTP (SplitHTTP) client transport over `h2 0.4.21`.
//!
//! Supports all three Xray-core modes:
//! - `stream-one`: single bidirectional `POST /{path}/` stream
//! - `stream-up`: `GET /{path}/{uuid}` downlink + `POST /{path}/{uuid}` uplink stream
//! - `packet-up`: `GET /{path}/{uuid}` downlink + sequential `POST /{path}/{uuid}/{seq}` chunks
//!
//! Bridges `h2::SendStream` / `h2::RecvStream` to a standard `AsyncRead + AsyncWrite`
//! `XoStream` via `tokio::io::duplex` (zero `unsafe`, zero panics).

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

const DUPLEX_BUF_BYTES: usize = if cfg!(feature = "ios-low-mem") {
    32 * 1024
} else {
    128 * 1024
};
const CHUNK_BUF_BYTES: usize = 16 * 1024;
const PACKET_UP_CHUNK_BYTES: usize = 32 * 1024;

/// Dial an `XoStream` tunnelled through HTTP/2 XHTTP (`stream-one` / `stream-up` / `packet-up`).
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
    let (h2_send, conn) = h2::client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .handshake(io)
        .await
        .map_err(|e| XoError::TransportError(format!("XHTTP h2 handshake: {e}")))?;

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(target: "xo::proto", error = %err, "XHTTP h2 connection closed");
        }
    });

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

    match mode {
        XoXHttpMode::StreamOne => {
            let mut sender = h2_send
                .ready()
                .await
                .map_err(|e| XoError::TransportError(format!("XHTTP h2 ready: {e}")))?;
            let path = stream_one_path(&cfg.path);
            let mut req = build_xhttp_req(
                Method::POST,
                authority,
                &path,
                &extra_headers,
                min_pad,
                max_pad,
            )?;
            if !req.headers().contains_key("content-type") {
                req.headers_mut()
                    .insert("content-type", HeaderValue::from_static("application/grpc"));
            }
            let (resp_fut, send_stream) = sender
                .send_request(req, false)
                .map_err(|e| XoError::TransportError(format!("XHTTP stream-one send: {e}")))?;

            spawn_stream_upload(bridge_rx, send_stream);
            spawn_response_download(resp_fut, bridge_tx);
        }
        XoXHttpMode::StreamUp | XoXHttpMode::Auto => {
            let uuid = super::generate_session_uuid()?;
            let mut get_sender = h2_send
                .clone()
                .ready()
                .await
                .map_err(|e| XoError::TransportError(format!("XHTTP h2 GET ready: {e}")))?;
            let get_path = session_get_path(&cfg.path, &uuid);
            let get_req = build_xhttp_req(
                Method::GET,
                authority,
                &get_path,
                &extra_headers,
                min_pad,
                max_pad,
            )?;
            let (get_resp, _) = get_sender
                .send_request(get_req, true)
                .map_err(|e| XoError::TransportError(format!("XHTTP stream-up GET: {e}")))?;

            let mut post_sender = h2_send
                .ready()
                .await
                .map_err(|e| XoError::TransportError(format!("XHTTP h2 POST ready: {e}")))?;
            let post_path = stream_up_post_path(&cfg.path, &uuid);
            let mut post_req = build_xhttp_req(
                Method::POST,
                authority,
                &post_path,
                &extra_headers,
                min_pad,
                max_pad,
            )?;
            if !post_req.headers().contains_key("content-type") {
                post_req
                    .headers_mut()
                    .insert("content-type", HeaderValue::from_static("application/grpc"));
            }
            let (post_resp, send_stream) = post_sender
                .send_request(post_req, false)
                .map_err(|e| XoError::TransportError(format!("XHTTP stream-up POST: {e}")))?;
            tokio::spawn(async move {
                match post_resp.await {
                    Ok(resp) => {
                        if !resp.status().is_success() {
                            tracing::warn!(
                                target: "xo::proto",
                                status = %resp.status(),
                                "XHTTP stream-up POST returned non-2xx status"
                            );
                        }
                        let mut body = resp.into_body();
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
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
            });

            spawn_stream_upload(bridge_rx, send_stream);
            spawn_response_download(get_resp, bridge_tx);
        }
        XoXHttpMode::PacketUp => {
            let uuid = super::generate_session_uuid()?;
            let mut get_sender = h2_send
                .clone()
                .ready()
                .await
                .map_err(|e| XoError::TransportError(format!("XHTTP h2 GET ready: {e}")))?;
            let get_path = session_get_path(&cfg.path, &uuid);
            let get_req = build_xhttp_req(
                Method::GET,
                authority,
                &get_path,
                &extra_headers,
                min_pad,
                max_pad,
            )?;
            let (get_resp, _) = get_sender
                .send_request(get_req, true)
                .map_err(|e| XoError::TransportError(format!("XHTTP packet-up GET: {e}")))?;

            spawn_response_download(get_resp, bridge_tx);
            spawn_packet_up_upload(
                bridge_rx,
                h2_send,
                authority.to_owned(),
                cfg.path.clone(),
                uuid,
                extra_headers,
                min_pad,
                max_pad,
            );
        }
    }

    Ok(Box::new(client_io) as Box<dyn XoStream>)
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
    let mut builder = Request::builder()
        .method(method)
        .uri(uri);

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

fn spawn_stream_upload<R>(mut reader: R, mut send_stream: h2::SendStream<Bytes>)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK_BUF_BYTES];
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) => {
                    let _ = send_stream.send_data(Bytes::new(), true);
                    break;
                }
                Ok(n) => n,
                Err(_) => {
                    let _ = send_stream.send_data(Bytes::new(), true);
                    break;
                }
            };
            let Some(slice) = buf.get(..n) else {
                break;
            };
            let mut offset = 0usize;
            while offset < slice.len() {
                let remaining = slice.len().saturating_sub(offset);
                send_stream.reserve_capacity(remaining);
                let granted = match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                    Some(Ok(cap)) if cap > 0 => cap,
                    _ => return,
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

fn spawn_response_download<W>(resp_fut: h2::client::ResponseFuture, mut writer: W)
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let resp = match resp_fut.await {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(target: "xo::proto", error = %err, "XHTTP response error");
                let _ = writer.shutdown().await;
                return;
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
        while let Some(frame) = body.data().await {
            match frame {
                Ok(data) => {
                    let len = data.len();
                    if writer.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = body.flow_control().release_capacity(len);
                }
                Err(_) => break,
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
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; PACKET_UP_CHUNK_BYTES];
        let mut seq = 0u64;
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let Some(slice) = buf.get(..n) else {
                break;
            };
            let Ok(mut sender) = h2_send.clone().ready().await else {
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
            match resp_fut.await {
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
                // Accept GET + POST streams while continuously driving `conn.accept()`.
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
