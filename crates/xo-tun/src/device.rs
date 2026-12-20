//! Platform-agnostic batched L3 packet device trait and in-memory virtual TUN pair.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc;
use xo_core::XoError;
use xo_proto::XoBoxFuture;

use crate::pool::XoPacketBuf;

/// Platform-agnostic L3 TUN device interface supporting batched I/O.
///
/// Matches iOS `NEPacketTunnelProvider.packetFlow.{readPackets,writePackets}` and
/// Windows Wintun ring batching semantics.
pub trait XoPacketDevice: Send + 'static {
    /// Receive up to `max` IP packets into `out`, returning the count received (`0` on EOF).
    fn recv_batch<'a>(
        &'a mut self,
        out: &'a mut Vec<XoPacketBuf>,
        max: usize,
    ) -> XoBoxFuture<'a, Result<usize, XoError>>;

    /// Transmit a batch of IP packets, returning the number accepted (may be partial under backpressure).
    fn send_batch<'a>(&'a mut self, pkts: &'a [XoPacketBuf]) -> XoBoxFuture<'a, Result<usize, XoError>>;

    /// Interface MTU in bytes.
    fn mtu(&self) -> usize;
}

/// Fault/backpressure telemetry for `XoMemoryTunEndpoint`.
#[derive(Debug, Default)]
pub struct XoMemoryTunStats {
    /// Total packets dropped due to full bounded channel when `drop_on_full` is enabled.
    pub dropped_tx: AtomicU64,
    /// Total packets transmitted successfully.
    pub sent_tx: AtomicU64,
    /// Total packets received successfully.
    pub recv_rx: AtomicU64,
}

/// One end of a bounded bidirectional virtual TUN pair for deterministic E2E tests.
pub struct XoMemoryTunEndpoint {
    mtu: usize,
    rx: mpsc::Receiver<XoPacketBuf>,
    tx: mpsc::Sender<XoPacketBuf>,
    drop_on_full: bool,
    stats: Arc<XoMemoryTunStats>,
}

impl XoMemoryTunEndpoint {
    /// Non-blocking send used by test harnesses to inject packets or simulate full-queue drops.
    pub fn try_send(&self, pkt: XoPacketBuf) -> Result<(), XoError> {
        match self.tx.try_send(pkt) {
            Ok(()) => {
                self.stats.sent_tx.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats.dropped_tx.fetch_add(1, Ordering::Relaxed);
                Err(XoError::TunBackpressure("memory tun queue full".into()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(XoError::Io("memory tun peer closed".into()))
            }
        }
    }

    /// Receive a single packet asynchronously (test helper).
    pub async fn recv(&mut self) -> Option<XoPacketBuf> {
        let pkt = self.rx.recv().await?;
        self.stats.recv_rx.fetch_add(1, Ordering::Relaxed);
        Some(pkt)
    }

    /// Access shared counters.
    #[must_use]
    pub fn stats(&self) -> Arc<XoMemoryTunStats> {
        Arc::clone(&self.stats)
    }
}

impl XoPacketDevice for XoMemoryTunEndpoint {
    fn recv_batch<'a>(
        &'a mut self,
        out: &'a mut Vec<XoPacketBuf>,
        max: usize,
    ) -> XoBoxFuture<'a, Result<usize, XoError>> {
        Box::pin(async move {
            let limit = max.max(1);
            let Some(first) = self.rx.recv().await else {
                return Ok(0);
            };
            out.push(first);
            let mut count = 1usize;
            while count < limit {
                match self.rx.try_recv() {
                    Ok(pkt) => {
                        out.push(pkt);
                        count = count.saturating_add(1);
                    }
                    Err(_) => break,
                }
            }
            self.stats
                .recv_rx
                .fetch_add(count as u64, Ordering::Relaxed);
            Ok(count)
        })
    }

    fn send_batch<'a>(
        &'a mut self,
        pkts: &'a [XoPacketBuf],
    ) -> XoBoxFuture<'a, Result<usize, XoError>> {
        Box::pin(async move {
            let mut sent = 0usize;
            for pkt in pkts {
                match self.tx.try_send(pkt.clone()) {
                    Ok(()) => {
                        sent = sent.saturating_add(1);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        if self.drop_on_full {
                            self.stats.dropped_tx.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if sent == 0 {
                            // Wait for capacity on the first packet so the runner never spins.
                            self.tx
                                .send(pkt.clone())
                                .await
                                .map_err(|_| XoError::Io("memory tun peer closed".into()))?;
                            sent = 1;
                        } else {
                            // Report partial write to trigger backpressure handling upstream.
                            break;
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err(XoError::Io("memory tun peer closed".into()));
                    }
                }
            }
            self.stats.sent_tx.fetch_add(sent as u64, Ordering::Relaxed);
            Ok(sent)
        })
    }

    fn mtu(&self) -> usize {
        self.mtu
    }
}

/// Pair of connected virtual TUN endpoints (`stack_side`, `app_side`).
#[must_use]
pub fn memory_tun_pair(
    mtu: usize,
    queue_capacity: usize,
    drop_on_full: bool,
) -> (XoMemoryTunEndpoint, XoMemoryTunEndpoint) {
    let cap = queue_capacity.max(1);
    let (a_tx, b_rx) = mpsc::channel(cap);
    let (b_tx, a_rx) = mpsc::channel(cap);
    let stack_side = XoMemoryTunEndpoint {
        mtu,
        rx: a_rx,
        tx: a_tx,
        drop_on_full,
        stats: Arc::new(XoMemoryTunStats::default()),
    };
    let app_side = XoMemoryTunEndpoint {
        mtu,
        rx: b_rx,
        tx: b_tx,
        drop_on_full,
        stats: Arc::new(XoMemoryTunStats::default()),
    };
    (stack_side, app_side)
}
