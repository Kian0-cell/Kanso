//! Bounded-buffer bidirectional stream relay recording exact bytes, TTFB, and cancellation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
/// (`ENGINE_RELAY_BUF_BYTES`) while respecting `cancel` and `idle_timeout`.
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
    relay_bidirectional_tracked(
        client,
        remote,
        cancel,
        idle_timeout,
        None,
        None,
        None,
        None,
    )
    .await
}

/// Relay bytes bidirectionally while streaming real-time byte increments into
/// optional global and per-connection atomic counters (zero extra allocations).
#[allow(clippy::too_many_arguments)]
pub async fn relay_bidirectional_tracked<C, R>(
    client: C,
    remote: R,
    cancel: CancellationToken,
    idle_timeout: Duration,
    global_up: Option<Arc<AtomicU64>>,
    global_down: Option<Arc<AtomicU64>>,
    conn_up: Option<Arc<AtomicU64>>,
    conn_down: Option<Arc<AtomicU64>>,
) -> XoRelayResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    const HALF_CLOSE_GRACE: Duration = Duration::from_secs(30);
    // Start each direction with a fast initial buffer (128 KiB on desktop,
    // bounded by ENGINE_RELAY_BUF_BYTES under ios-low-mem), then promote to
    // full `ENGINE_RELAY_BUF_BYTES` (1 MiB desktop) once bulk transfer begins.
    const INITIAL_BUF_BYTES: usize = if cfg!(feature = "ios-low-mem") {
        if ENGINE_RELAY_BUF_BYTES < 16 * 1024 {
            ENGINE_RELAY_BUF_BYTES
        } else {
            16 * 1024
        }
    } else if ENGINE_RELAY_BUF_BYTES < 128 * 1024 {
        ENGINE_RELAY_BUF_BYTES
    } else {
        128 * 1024
    };
    const PROMOTE_AFTER_BYTES: u64 = 64 * 1024;
    const BULK_FLUSH_WATERMARK: usize = 256 * 1024;

    let start = Instant::now();
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut r_rd, mut r_wr) = tokio::io::split(remote);
    let pair_cancel = cancel.child_token();
    let client_eof = Arc::new(AtomicBool::new(false));
    let remote_eof = Arc::new(AtomicBool::new(false));
    // Shared bidirectional activity timestamp (ms since `start`).
    // Prevents long-lived streaming / gRPC / AI responses (where only downstream
    // or only upstream is active for >90s) from being killed by the idle side.
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let up_cancel = pair_cancel.clone();
    let up_client_eof = Arc::clone(&client_eof);
    let up_remote_eof = Arc::clone(&remote_eof);
    let up_activity = Arc::clone(&last_activity_ms);
    let up_fut = async move {
        let mut buf = vec![0u8; INITIAL_BUF_BYTES];
        let mut promoted = INITIAL_BUF_BYTES >= ENGINE_RELAY_BUF_BYTES;
        let mut total = 0u64;
        let mut unflushed = 0usize;
        let timer = tokio::time::sleep(idle_timeout);
        tokio::pin!(timer);
        loop {
            let remote_closed = up_remote_eof.load(Ordering::Relaxed);
            let wait = if remote_closed {
                idle_timeout.min(HALF_CLOSE_GRACE)
            } else {
                idle_timeout
            };
            tokio::select! {
                biased;
                () = up_cancel.cancelled() => {
                    return (total, XoEndReason::Reset);
                }
                () = &mut timer => {
                    let now_ms = start.elapsed().as_millis() as u64;
                    let last_ms = up_activity.load(Ordering::Relaxed);
                    let idle_ms = now_ms.saturating_sub(last_ms);
                    let wait_ms = wait.as_millis() as u64;
                    if idle_ms >= wait_ms {
                        up_cancel.cancel();
                        return (total, XoEndReason::Timeout);
                    }
                    let remain = Duration::from_millis((wait_ms - idle_ms).max(100));
                    timer.as_mut().reset(tokio::time::Instant::now() + remain);
                }
                res = c_rd.read(&mut buf) => {
                    match res {
                        Err(_) => {
                            up_cancel.cancel();
                            return (total, XoEndReason::Reset);
                        }
                        Ok(0) => {
                            up_client_eof.store(true, Ordering::Relaxed);
                            let _ = r_wr.shutdown().await;
                            return (total, XoEndReason::Normal);
                        }
                        Ok(n) => {
                            if let Some(slice) = buf.get(..n) {
                                if r_wr.write_all(slice).await.is_err() {
                                    up_cancel.cancel();
                                    return (total, XoEndReason::Reset);
                                }
                                unflushed = unflushed.saturating_add(n);
                                // Flush immediately for interactive / partial reads (TLS ClientHello,
                                // gRPC/HTTP2 frames) and every 256 KiB during sustained bulk uploads.
                                if n < buf.len() || unflushed >= BULK_FLUSH_WATERMARK {
                                    if r_wr.flush().await.is_err() {
                                        up_cancel.cancel();
                                        return (total, XoEndReason::Reset);
                                    }
                                    unflushed = 0;
                                }
                                let add = n as u64;
                                total = total.saturating_add(add);
                                up_activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                                if let Some(ref g) = global_up {
                                    g.fetch_add(add, Ordering::Relaxed);
                                }
                                if let Some(ref c) = conn_up {
                                    c.fetch_add(add, Ordering::Relaxed);
                                }
                                if !promoted && total >= PROMOTE_AFTER_BYTES {
                                    buf.resize(ENGINE_RELAY_BUF_BYTES, 0);
                                    promoted = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    let down_cancel = pair_cancel;
    let down_client_eof = client_eof;
    let down_remote_eof = remote_eof;
    let down_activity = last_activity_ms;
    let down_fut = async move {
        let mut buf = vec![0u8; INITIAL_BUF_BYTES];
        let mut promoted = INITIAL_BUF_BYTES >= ENGINE_RELAY_BUF_BYTES;
        let mut total = 0u64;
        let mut unflushed = 0usize;
        let mut ttfb_us = 0u64;
        let timer = tokio::time::sleep(idle_timeout);
        tokio::pin!(timer);
        loop {
            let client_closed = down_client_eof.load(Ordering::Relaxed);
            let wait = if client_closed {
                idle_timeout.min(HALF_CLOSE_GRACE)
            } else {
                idle_timeout
            };
            tokio::select! {
                biased;
                () = down_cancel.cancelled() => {
                    return (total, ttfb_us, XoEndReason::Reset);
                }
                () = &mut timer => {
                    let now_ms = start.elapsed().as_millis() as u64;
                    let last_ms = down_activity.load(Ordering::Relaxed);
                    let idle_ms = now_ms.saturating_sub(last_ms);
                    let wait_ms = wait.as_millis() as u64;
                    if idle_ms >= wait_ms {
                        down_cancel.cancel();
                        return (total, ttfb_us, XoEndReason::Timeout);
                    }
                    let remain = Duration::from_millis((wait_ms - idle_ms).max(100));
                    timer.as_mut().reset(tokio::time::Instant::now() + remain);
                }
                res = r_rd.read(&mut buf) => {
                    match res {
                        Err(e) => {
                            tracing::debug!(target: "xo::engine", error = %e, "upstream relay read error");
                            down_cancel.cancel();
                            return (total, ttfb_us, XoEndReason::Reset);
                        }
                        Ok(0) => {
                            down_remote_eof.store(true, Ordering::Relaxed);
                            let _ = c_wr.shutdown().await;
                            return (total, ttfb_us, XoEndReason::Normal);
                        }
                        Ok(n) => {
                            if ttfb_us == 0 {
                                ttfb_us = start.elapsed().as_micros() as u64;
                            }
                            if let Some(slice) = buf.get(..n) {
                                if c_wr.write_all(slice).await.is_err() {
                                    down_cancel.cancel();
                                    return (total, ttfb_us, XoEndReason::Reset);
                                }
                                unflushed = unflushed.saturating_add(n);
                                if n < buf.len() || unflushed >= BULK_FLUSH_WATERMARK {
                                    if c_wr.flush().await.is_err() {
                                        down_cancel.cancel();
                                        return (total, ttfb_us, XoEndReason::Reset);
                                    }
                                    unflushed = 0;
                                }
                                let add = n as u64;
                                total = total.saturating_add(add);
                                down_activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                                if let Some(ref g) = global_down {
                                    g.fetch_add(add, Ordering::Relaxed);
                                }
                                if let Some(ref c) = conn_down {
                                    c.fetch_add(add, Ordering::Relaxed);
                                }
                                if !promoted && total >= PROMOTE_AFTER_BYTES {
                                    buf.resize(ENGINE_RELAY_BUF_BYTES, 0);
                                    promoted = true;
                                }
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
