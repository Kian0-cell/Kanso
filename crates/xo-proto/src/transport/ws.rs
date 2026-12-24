//! WebSocket transport wrapper built on `tokio-tungstenite 0.30.0` over any
//! `xo-tls` stream (never pulls `ring`), supporting `max_early_data` & `early_data_header_name`.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{Sink, Stream};
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use xo_core::XoError;

use crate::traits::XoStream;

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
    for (k, v) in &cfg.headers {
        if !k.eq_ignore_ascii_case("host") {
            builder = builder.header(k.as_str(), v.as_str());
        }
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
            256 * 1024
        })
        .max_write_buffer_size(if cfg!(feature = "ios-low-mem") {
            256 * 1024
        } else {
            4 * 1024 * 1024
        });
    let (ws, _resp) = tokio_tungstenite::client_async_with_config(req, stream, Some(ws_cfg))
        .await
        .map_err(|e| XoError::TransportError(format!("ws handshake failed: {e}")))?;

    Ok(Box::new(XoWsByteStream {
        ws,
        read_buf: Vec::new(),
        read_pos: 0,
    }))
}

fn normalize_ws_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

/// AsyncRead + AsyncWrite adapter over a `WebSocketStream`.
pub struct XoWsByteStream {
    ws: WebSocketStream<Box<dyn XoStream>>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl AsyncRead for XoWsByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_pos < this.read_buf.len() {
            let rem = this.read_buf.get(this.read_pos..).unwrap_or(&[]);
            let n = rem.len().min(buf.remaining());
            if let Some(src) = rem.get(..n) {
                buf.put_slice(src);
            }
            this.read_pos += n;
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        let bytes = data.to_vec();
                        let n = bytes.len().min(buf.remaining());
                        if let Some(src) = bytes.get(..n) {
                            buf.put_slice(src);
                        }
                        this.read_buf = bytes;
                        this.read_pos = n;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Text(text) => {
                        let bytes = text.as_bytes().to_vec();
                        let n = bytes.len().min(buf.remaining());
                        if let Some(src) = bytes.get(..n) {
                            buf.put_slice(src);
                        }
                        this.read_buf = bytes;
                        this.read_pos = n;
                        return Poll::Ready(Ok(()));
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
        let this = self.get_mut();
        match Pin::new(&mut this.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
            }
            Poll::Ready(Ok(())) => {}
        }
        let msg = Message::Binary(bytes::Bytes::copy_from_slice(buf));
        if let Err(e) = Pin::new(&mut this.ws).start_send(msg) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
        }
        Poll::Ready(Ok(buf.len()))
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
