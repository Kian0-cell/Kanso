//! Lossless `XoPrefixedStream` capturing and reassembling a complete TLS
//! `ClientHello` record (including fragmented PQ `X25519MLKEM768` hellos),
//! computing `JA4` / `JA4_r` via `xo-tls` (`ja4 0.3.3`), and replaying every
//! raw byte unmodified into `tokio_rustls::TlsAcceptor`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use xo_core::XoError;
use xo_tls::{XoJa4Report, XoTlsRecordReassembler, inspect_client_hello};

/// Timeout for reading the initial TLS ClientHello record.
pub const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// Stream wrapper that yields previously captured prefix bytes before seamlessly
/// delegating reads to the underlying stream.
pub struct XoPrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> XoPrefixedStream<S> {
    /// Wrap `inner` so `prefix` is replayed byte-for-byte before further reads.
    #[must_use]
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XoPrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = self.prefix.len().saturating_sub(self.pos);
            let take = rem.min(buf.remaining());
            let end = self.pos.saturating_add(take);
            if let Some(slice) = self.prefix.get(self.pos..end) {
                buf.put_slice(slice);
                self.pos = end;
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

/// Capture the first complete TLS ClientHello record (up to 64 KiB across arbitrary TCP
/// fragments), compute `XoJa4Report`, and return a lossless replayable `XoPrefixedStream`.
pub async fn capture_client_hello<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    timeout: Duration,
) -> Result<(XoPrefixedStream<S>, XoJa4Report), XoError> {
    let mut reasm = XoTlsRecordReassembler::new();
    let mut raw_seen = Vec::with_capacity(2_048);
    let mut chunk = [0u8; 2_048];

    let record = tokio::time::timeout(timeout, async {
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| XoError::TlsMalformedRecord(format!("read client hello: {e}")))?;
            if n == 0 {
                return Err(XoError::TlsMalformedRecord(
                    "eof before complete TLS ClientHello".into(),
                ));
            }
            let Some(slice) = chunk.get(..n) else {
                return Err(XoError::TlsMalformedRecord("read slice bounds error".into()));
            };
            raw_seen.extend_from_slice(slice);
            if raw_seen.len() > xo_tls::MAX_TLS_RECORD_BYTES.saturating_add(5) {
                return Err(XoError::TlsMalformedRecord(
                    "client hello exceeded max record cap".into(),
                ));
            }
            if let Some(full_record) = reasm.push(slice)? {
                return Ok(full_record);
            }
        }
    })
    .await
    .map_err(|_| XoError::TlsMalformedRecord("timeout reading TLS ClientHello".into()))??;

    let report = inspect_client_hello(&record, None)?;
    Ok((XoPrefixedStream::new(stream, raw_seen), report))
}
