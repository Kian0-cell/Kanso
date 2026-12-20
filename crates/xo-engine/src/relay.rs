//! Bounded-buffer bidirectional stream relay recording exact bytes, TTFB, and cancellation.

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use xo_core::ENGINE_RELAY_BUF_BYTES;

use crate::xray::XoEndReason;

/// Outcome metrics emitted once both directions complete or abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XoRelayResult {
    /// Bytes copied client → upstream.
    pub bytes_up: u64,
    /// Bytes copied upstream → client.
    pub bytes_down: u64,
    /// Microseconds until first downstream byte (0 if none received).
    pub t_ttfb_us: u64,
    /// Total relay duration in microseconds.
    pub duration_us: u64,
    /// Closing reason.
    pub end_reason: XoEndReason,
}

/// Relay bytes bidirectionally between `client` and `remote` using bounded buffers
/// (`32 KiB` standard / `8 KiB` `ios-low-mem`) while respecting `cancel` and `idle_timeout`.
pub async fn relay_bidirectional<C, R>(
    client: C,
    remote: R,
    cancel: CancellationToken,
    idle_timeout: Duration,
) -> XoRelayResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut r_rd, mut r_wr) = tokio::io::split(remote);

    let up_cancel = cancel.clone();
    let up_fut = async move {
        let mut buf = vec![0u8; ENGINE_RELAY_BUF_BYTES];
        let mut total = 0u64;
        loop {
            tokio::select! {
                () = up_cancel.cancelled() => {
                    return (total, XoEndReason::Reset);
                }
                res = tokio::time::timeout(idle_timeout, c_rd.read(&mut buf)) => {
                    match res {
                        Err(_) => return (total, XoEndReason::Timeout),
                        Ok(Err(_)) => return (total, XoEndReason::Reset),
                        Ok(Ok(0)) => {
                            let _ = r_wr.shutdown().await;
                            return (total, XoEndReason::Normal);
                        }
                        Ok(Ok(n)) => {
                            if let Some(slice) = buf.get(..n) {
                                if r_wr.write_all(slice).await.is_err() {
                                    return (total, XoEndReason::Reset);
                                }
                                total = total.saturating_add(n as u64);
                            }
                        }
                    }
                }
            }
        }
    };

    let down_cancel = cancel;
    let down_fut = async move {
        let mut buf = vec![0u8; ENGINE_RELAY_BUF_BYTES];
        let mut total = 0u64;
        let mut ttfb_us = 0u64;
        loop {
            tokio::select! {
                () = down_cancel.cancelled() => {
                    return (total, ttfb_us, XoEndReason::Reset);
                }
                res = tokio::time::timeout(idle_timeout, r_rd.read(&mut buf)) => {
                    match res {
                        Err(_) => return (total, ttfb_us, XoEndReason::Timeout),
                        Ok(Err(_)) => return (total, ttfb_us, XoEndReason::Reset),
                        Ok(Ok(0)) => {
                            let _ = c_wr.shutdown().await;
                            return (total, ttfb_us, XoEndReason::Normal);
                        }
                        Ok(Ok(n)) => {
                            if ttfb_us == 0 {
                                ttfb_us = start.elapsed().as_micros() as u64;
                            }
                            if let Some(slice) = buf.get(..n) {
                                if c_wr.write_all(slice).await.is_err() {
                                    return (total, ttfb_us, XoEndReason::Reset);
                                }
                                total = total.saturating_add(n as u64);
                            }
                        }
                    }
                }
            }
        }
    };

    let ((bytes_up, up_reason), (bytes_down, t_ttfb_us, down_reason)) =
        tokio::join!(up_fut, down_fut);

    let end_reason = if up_reason != XoEndReason::Normal {
        up_reason
    } else {
        down_reason
    };

    XoRelayResult {
        bytes_up,
        bytes_down,
        t_ttfb_us,
        duration_us: start.elapsed().as_micros() as u64,
        end_reason,
    }
}
