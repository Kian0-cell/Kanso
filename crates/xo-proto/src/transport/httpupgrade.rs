//! HTTPUpgrade transport (`101 Switching Protocols` followed by raw duplex bytes,
//! losslessly preserving any leftover bytes read alongside the HTTP response header).

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xo_core::XoError;

use crate::traits::XoStream;

/// Hard cap on HTTPUpgrade response header size.
const MAX_UPGRADE_HEADER_BYTES: usize = 32 * 1024;

/// Perform an HTTPUpgrade client handshake over an already-connected stream.
pub async fn upgrade_http_upgrade(
    stream: Box<dyn XoStream>,
    host: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
) -> Result<Box<dyn XoStream>, XoError> {
    upgrade_http_upgrade_with_early_data(stream, host, path, headers, None).await
}

/// Perform an HTTPUpgrade client handshake with optional 0-RTT early data
/// appended immediately after the `\r\n\r\n` upgrade request header.
pub async fn upgrade_http_upgrade_with_early_data(
    mut stream: Box<dyn XoStream>,
    host: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    early_data: Option<&[u8]>,
) -> Result<Box<dyn XoStream>, XoError> {
    let norm_path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut req = format!(
        "GET {norm_path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    let mut has_ua = false;
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if lower == "user-agent" {
            has_ua = true;
        }
        if !matches!(lower.as_str(), "host" | "connection" | "upgrade") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !has_ua {
        req.push_str("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36\r\n");
    }
    req.push_str("\r\n");

    if let Some(ed) = early_data.filter(|d| !d.is_empty()) {
        let mut combined = Vec::with_capacity(req.len().saturating_add(ed.len()));
        combined.extend_from_slice(req.as_bytes());
        combined.extend_from_slice(ed);
        stream.write_all(&combined).await?;
    } else {
        stream.write_all(req.as_bytes()).await?;
    }
    stream.flush().await?;

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_UPGRADE_HEADER_BYTES {
            return Err(XoError::TransportError(
                "HTTPUpgrade response header exceeds 32 KiB".into(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(XoError::TransportError(
                "EOF waiting for HTTPUpgrade 101 response".into(),
            ));
        }
        if let Some(slice) = tmp.get(..n) {
            buf.extend_from_slice(slice);
        }
    };

    let head = std::str::from_utf8(buf.get(..header_end).unwrap_or(&[]))
        .map_err(|_| XoError::TransportError("HTTPUpgrade header not UTF-8".into()))?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 101 ") {
        return Err(XoError::TransportError(format!(
            "HTTPUpgrade expected 101 Switching Protocols, got '{status_line}'"
        )));
    }
    let leftover = buf.get(header_end + 4..).unwrap_or(&[]).to_vec();

    Ok(Box::new(XoPrefixedStream {
        inner: stream,
        prefix: leftover,
        pos: 0,
    }))
}

/// Stream wrapper that yields `prefix` bytes before delegating to `inner`.
pub struct XoPrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for XoPrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rem = this.prefix.get(this.pos..).unwrap_or(&[]);
            let n = rem.len().min(buf.remaining());
            if let Some(src) = rem.get(..n) {
                buf.put_slice(src);
            }
            this.pos += n;
            if this.pos >= this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XoPrefixedStream<S> {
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
