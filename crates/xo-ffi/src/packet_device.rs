//! Non-blocking bridge implementing `xo_tun::XoPacketDevice` for Swift `NEPacketTunnelFlow`.
//!
//! - Uplink (`push_packets_sync`): strictly non-blocking `try_send` into a bounded
//!   `mpsc` queue so Swift's `readPackets` callback never stalls.
//! - Downlink (`send_batch`): batches up to 32 `XoFfiPacketView` entries using abstract
//!   `proto_family` (`4` / `6`) and invokes `cbs.write_packets`. Partial writes (`< count`)
//!   increment `tx_dropped_enobufs` and back off briefly without unbounded queueing.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc;
use xo_core::XoError;
use xo_proto::XoBoxFuture;
use xo_tun::{XoPacketBuf, XoPacketDevice};

use crate::abi::{XoFfiCallbacks, XoFfiPacketView};

/// Bounded uplink channel capacity tuned for iOS ~50 MiB footprint.
pub const XO_FFI_RX_QUEUE_CAP: usize = 256;
/// Maximum packets packed into a single `write_packets` callback invocation.
pub const XO_FFI_TX_BATCH_MAX: usize = 32;

/// Shared lock-free packet counters read by `xo_ffi_get_mem_stats`.
#[derive(Default)]
pub struct XoFfiPacketCounters {
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_dropped_backpressure: AtomicU64,
    pub tx_dropped_enobufs: AtomicU64,
}

/// Synchronous feeder held inside `XoFfiRuntime` for `xo_ffi_push_packets`.
#[derive(Clone)]
pub struct XoFfiRxFeeder {
    tx: mpsc::Sender<XoPacketBuf>,
    counters: Arc<XoFfiPacketCounters>,
}

impl XoFfiRxFeeder {
    /// Non-blocking enqueue of validated packets copied from Swift's `readPackets`.
    /// Returns the number of packets accepted (`< packets.len()` when queue is full).
    #[must_use]
    pub fn push_batch_nonblocking(&self, packets: Vec<XoPacketBuf>) -> usize {
        let mut accepted = 0usize;
        let total = packets.len();
        for pkt in packets {
            match self.tx.try_send(pkt) {
                Ok(()) => {
                    accepted = accepted.saturating_add(1);
                }
                Err(_) => {
                    let dropped = total.saturating_sub(accepted) as u64;
                    self.counters
                        .rx_dropped_backpressure
                        .fetch_add(dropped, Ordering::Relaxed);
                    break;
                }
            }
        }
        self.counters
            .rx_packets
            .fetch_add(accepted as u64, Ordering::Relaxed);
        accepted
    }

    /// Borrow shared packet counters.
    #[must_use]
    pub fn counters(&self) -> Arc<XoFfiPacketCounters> {
        Arc::clone(&self.counters)
    }
}

/// `xo_tun::XoPacketDevice` implementation owned by `XoTunRunner`.
pub struct XoFfiPacketDevice {
    rx: mpsc::Receiver<XoPacketBuf>,
    mtu: usize,
    cbs: XoFfiCallbacks,
    counters: Arc<XoFfiPacketCounters>,
}

impl XoFfiPacketDevice {
    /// Construct a paired `(feeder, device)` for `XoFfiRuntime` and `XoTunRunner`.
    #[must_use]
    pub fn new_pair(mtu: usize, cbs: XoFfiCallbacks) -> (XoFfiRxFeeder, Self) {
        let (tx, rx) = mpsc::channel(XO_FFI_RX_QUEUE_CAP);
        let counters = Arc::new(XoFfiPacketCounters::default());
        let feeder = XoFfiRxFeeder {
            tx,
            counters: Arc::clone(&counters),
        };
        let device = Self {
            rx,
            mtu,
            cbs,
            counters,
        };
        (feeder, device)
    }
}

impl XoPacketDevice for XoFfiPacketDevice {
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
            Ok(count)
        })
    }

    fn send_batch<'a>(
        &'a mut self,
        pkts: &'a [XoPacketBuf],
    ) -> XoBoxFuture<'a, Result<usize, XoError>> {
        Box::pin(async move {
            let Some(write_cb) = self.cbs.write_packets else {
                return Ok(pkts.len());
            };
            let take = pkts.len().min(XO_FFI_TX_BATCH_MAX);
            let mut views = Vec::with_capacity(take);
            for pkt in pkts.iter().take(take) {
                let proto_family = match pkt.first().map(|b| b >> 4) {
                    Some(6) => 6u8,
                    _ => 4u8,
                };
                views.push(XoFfiPacketView {
                    proto_family,
                    data: pkt.as_ptr(),
                    len: pkt.len(),
                });
            }
            if views.is_empty() {
                return Ok(0);
            }
            let written = write_cb(self.cbs.user_ctx, views.as_ptr(), views.len()).min(views.len());
            self.counters
                .tx_packets
                .fetch_add(written as u64, Ordering::Relaxed);
            if written < views.len() {
                let dropped = views.len().saturating_sub(written) as u64;
                self.counters
                    .tx_dropped_enobufs
                    .fetch_add(dropped, Ordering::Relaxed);
            }
            Ok(written)
        })
    }

    fn mtu(&self) -> usize {
        self.mtu
    }
}
