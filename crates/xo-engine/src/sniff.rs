//! Lightweight on-demand HTTP `Host` and TLS `ClientHello` SNI sniffer.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xo_tls::{XoTlsRecordReassembler, parse_client_hello};

/// Wrapper stream that losslessly replays pre-read (sniffed) prefix bytes
/// before delegating subsequent reads to the inner `AsyncRead + AsyncWrite` stream.
pub struct XoPrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    offset: usize,
}

impl<S> XoPrefixedStream<S> {
    /// Wrap `inner` with `prefix` bytes that will be yielded first on `poll_read`.
    #[must_use]
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            offset: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XoPrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = self.prefix.get(self.offset..).unwrap_or(&[]);
            let take = remaining.len().min(buf.remaining());
            if let Some(slice) = remaining.get(..take) {
                buf.put_slice(slice);
                self.offset = self.offset.saturating_add(take);
            }
            if self.offset >= self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XoPrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Sniffed application protocol metadata extracted from initial stream bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoSniffResult {
    /// Detected protocol tag (`"tls"` or `"http"`).
    pub protocol: &'static str,
    /// Extracted hostname (ASCII lowercased, trailing `.` stripped).
    pub domain: String,
}

/// Inspect initial peeked bytes for a TLS SNI or HTTP/1.1 `Host` header.
///
/// Honors `skip_domains` (exact or suffix match) so sensitive pinned domains
/// are never overridden.
#[must_use]
pub fn sniff_prefix(bytes: &[u8], skip_domains: &[String]) -> Option<XoSniffResult> {
    if bytes.is_empty() {
        return None;
    }

    // 1. TLS ClientHello (record content type 0x16)
    let detected = if bytes.first().copied() == Some(0x16) {
        let mut re = XoTlsRecordReassembler::new();
        let rec = re.push(bytes).ok().flatten()?;
        let parsed = parse_client_hello(&rec).ok()?;
        let sni = parsed.sni?;
        let norm = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        Some(XoSniffResult {
            protocol: "tls",
            domain: norm,
        })
    } else {
        // 2. Plain HTTP/1.x Host header
        sniff_http_host(bytes).map(|domain| XoSniffResult {
            protocol: "http",
            domain,
        })
    }?;

    if detected.domain.is_empty() {
        return None;
    }
    if skip_domains.iter().any(|skip| {
        let s = skip.trim().trim_end_matches('.').to_ascii_lowercase();
        !s.is_empty() && (detected.domain == s || detected.domain.ends_with(&format!(".{s}")))
    }) {
        return None;
    }
    Some(detected)
}

fn sniff_http_host(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let first = text.lines().next()?;
    let is_http = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "]
        .iter()
        .any(|m| first.starts_with(m));
    if !is_http {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let host = v
                .trim()
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !host.is_empty() {
                return Some(host);
            }
        }
    }
    None
}
