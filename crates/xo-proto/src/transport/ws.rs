//! WebSocket transport wrapper built on `tokio-tungstenite 0.30.0` over any
//! `xo-tls` stream (never pulls `ring`), supporting `max_early_data` & `early_data_header_name`.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream};
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use xo_core::XoError;

use crate::traits::XoStream;

/// CDN/reverse-proxy-safe max WebSocket binary frame size (`64 KiB` desktop, `16 KiB` iOS).
const WS_MAX_FRAME_WRITE_BYTES: usize = if cfg!(feature = "ios-low-mem") {
    16 * 1024
} else {
    64 * 1024
};

/// WebSocket client framing configuration.
#[derive(Debug, Clone)]
pub struct XoWsConfig {
    /// Request path (e.g. `"/ws"`).
    pub path: String,
    /// Host header override.
    pub host: String,
    /// Extra HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Optional 0-RTT early data byte limit.
    pub max_early_data: Option<u32>,
    /// Optional header carrying Base64URL early data (e.g. `"Sec-WebSocket-Protocol"`).
    pub early_data_header_name: Option<String>,
}

/// Upgrade an already-connected stream into a WebSocket binary byte stream.
pub async fn upgrade_websocket(
    stream: Box<dyn XoStream>,
    cfg: &XoWsConfig,
    early_data: Option<&[u8]>,
) -> Result<Box<dyn XoStream>, XoError> {
    let uri = format!("ws://{}{}", cfg.host, normalize_ws_path(&cfg.path));
    let mut builder = Request::builder().uri(&uri).header("Host", &cfg.host);
    let mut has_ua = false;
    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        if !k.eq_ignore_ascii_case("host") {
            builder = builder.header(k.as_str(), v.as_str());
        }
    }
    if !has_ua {
        builder = builder.header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
        );
    }
    if let (Some(max_ed), Some(hdr_name), Some(data)) = (
        cfg.max_early_data,
        cfg.early_data_header_name.as_deref(),
        early_data,
    ) && !data.is_empty()
    {
        let take = data.len().min(max_ed as usize);
        if let Some(slice) = data.get(..take) {
            let encoded = URL_SAFE_NO_PAD.encode(slice);
            builder = builder.header(hdr_name, encoded);
        }
    }

    let req = builder
        .body(())
        .map_err(|e| XoError::TransportError(format!("ws request build: {e}")))?;

    let ws_cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .write_buffer_size(if cfg!(feature = "ios-low-mem") {
            32 * 1024
        } else {
            512 * 1024
        })
        .max_write_buffer_size(if cfg!(feature = "ios-low-mem") {
            256 * 1024
        } else {
            8 * 1024 * 1024
        });
    let (ws, _resp) = tokio_tungstenite::client_async_with_config(req, stream, Some(ws_cfg))
        .await
        .map_err(|e| XoError::TransportError(format!("ws handshake failed: {e}")))?;

    Ok(Box::new(XoWsByteStream {
        ws,
        read_buf: Bytes::new(),
    }))
}

fn normalize_ws_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

/// Zero-copy `AsyncRead` + `AsyncWrite` adapter over a `WebSocketStream`.
///
/// Stores incoming `Bytes` frames directly (zero `.to_vec()` per frame) and
/// coalesces multiple immediately-ready frames per `poll_read` call.
pub struct XoWsByteStream {
    ws: WebSocketStream<Box<dyn XoStream>>,
    read_buf: Bytes,
}

impl AsyncRead for XoWsByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut total_copied = 0usize;

        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            if let Some(src) = this.read_buf.get(..n) {
                buf.put_slice(src);
            }
            this.read_buf.advance(n);
            total_copied = total_copied.saturating_add(n);
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        loop {
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Pending => {
                    if total_copied > 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    if total_copied > 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(mut data) => {
                        let n = data.len().min(buf.remaining());
                        if let Some(src) = data.get(..n) {
                            buf.put_slice(src);
                        }
                        data.advance(n);
                        total_copied = total_copied.saturating_add(n);
                        if !data.is_empty() {
                            this.read_buf = data;
                            return Poll::Ready(Ok(()));
                        }
                        if buf.remaining() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Message::Text(text) => {
                        let mut data = Bytes::from(text);
                        let n = data.len().min(buf.remaining());
                        if let Some(src) = data.get(..n) {
                            buf.put_slice(src);
                        }
                        data.advance(n);
                        total_copied = total_copied.saturating_add(n);
                        if !data.is_empty() {
                            this.read_buf = data;
                            return Poll::Ready(Ok(()));
                        }
                        if buf.remaining() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Message::Close(_) => return Poll::Ready(Ok(())),
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                },
            }
        }
    }
}

impl AsyncWrite for XoWsByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let mut written = 0usize;
        while written < buf.len() {
            match Pin::new(&mut this.ws).poll_ready(cx) {
                Poll::Pending => {
                    return if written > 0 {
                        Poll::Ready(Ok(written))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(e)) => {
                    return if written > 0 {
                        Poll::Ready(Ok(written))
                    } else {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
                    };
                }
                Poll::Ready(Ok(())) => {}
            }
            let take = (buf.len() - written).min(WS_MAX_FRAME_WRITE_BYTES);
            let slice = buf.get(written..written + take).unwrap_or(&[]);
            let msg = Message::Binary(Bytes::copy_from_slice(slice));
            if let Err(e) = Pin::new(&mut this.ws).start_send(msg) {
                return if written > 0 {
                    Poll::Ready(Ok(written))
                } else {
                    Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
                };
            }
            written = written.saturating_add(take);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_close(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}
