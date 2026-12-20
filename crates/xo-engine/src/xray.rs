//! Fixed-capacity X-Ray diagnostic event ring buffer (metadata & microsecond timings only;
//! **never** stores HTTP/TLS bodies or credentials).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use xo_core::XRAY_RING_CAPACITY;

/// Terminal reason recorded on every closed connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoEndReason {
    /// Clean EOF on both directions.
    Normal,
    /// Idle or handshake timeout.
    Timeout,
    /// Connection reset or cancelled by reload (`CloseMatching`).
    Reset,
    /// REALITY server silently fell back to real camouflage target.
    RealityFallback,
    /// Explicitly blocked by routing policy (`REJECT*`).
    Rejected,
    /// Failed with a categorized error code.
    ErrorCode,
}

/// Compact per-connection X-Ray metadata record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoXRayEvent {
    /// Monotonic event identifier.
    pub event_id: u64,
    /// Exact `compile_gen` snapshot that handled this connection (zero skew!).
    pub compile_gen: u64,
    /// Matched rule index inside `compile_gen`.
    pub rule_id: Option<u32>,
    /// Inbound protocol (`"socks5-tcp"`, `"socks5-udp"`, `"http"`, `"http-connect"`).
    pub inbound_proto: String,
    /// Target host:port string.
    pub target_display: String,
    /// Outbound label used.
    pub outbound_label: String,
    /// Terminal action (`"PROXY"`, `"DIRECT"`, `"REJECT"`, etc.).
    pub action: String,
    /// Whether destination domain was recovered via sniffing.
    pub sniffed: bool,
    /// Whether lazy DNS was invoked.
    pub dns_triggered: bool,
    /// Whether lazy DNS failed.
    pub dns_failed: bool,
    /// Accept-to-start duration in microseconds.
    pub t_accept_us: u64,
    /// DNS lookup duration in microseconds.
    pub t_dns_us: u64,
    /// `xo_router::evaluate()` duration in microseconds.
    pub t_route_us: u64,
    /// Outbound dial + TLS/protocol handshake duration in microseconds.
    pub t_handshake_us: u64,
    /// Time to first downstream byte in microseconds.
    pub t_ttfb_us: u64,
    /// Total connection lifetime in microseconds.
    pub t_end_us: u64,
    /// Total uploaded payload bytes.
    pub bytes_up: u64,
    /// Total downloaded payload bytes.
    pub bytes_down: u64,
    /// Closing reason.
    pub end_reason: XoEndReason,
}

/// Thread-safe fixed-capacity ring buffer dropping oldest entries when full.
pub struct XoXRayRing {
    inner: Mutex<VecDeque<XoXRayEvent>>,
    capacity: usize,
    next_id: AtomicU64,
    dropped: AtomicU64,
}

impl Default for XoXRayRing {
    fn default() -> Self {
        Self::new(XRAY_RING_CAPACITY)
    }
}

impl XoXRayRing {
    /// Allocate a fixed-capacity ring buffer (`512` standard / `128` `ios-low-mem`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(VecDeque::with_capacity(cap)),
            capacity: cap,
            next_id: AtomicU64::new(1),
            dropped: AtomicU64::new(0),
        }
    }

    /// Assign a unique monotonic event ID.
    #[must_use]
    pub fn next_event_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Record an event, evicting the oldest slot if at capacity.
    pub fn push(&self, event: XoXRayEvent) {
        if let Ok(mut q) = self.inner.lock() {
            if q.len() >= self.capacity {
                let _ = q.pop_front();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            q.push_back(event);
        }
    }

    /// Clone recent events in chronological order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<XoXRayEvent> {
        self.inner
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Total dropped events due to ring wrap-around.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Configured ring slot capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}
