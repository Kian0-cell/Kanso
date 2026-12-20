//! Anonymous in-memory atomic counters (zero IP addresses, zero access logs, zero disk persistence).

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// Process-local anonymous counters for `xo-echod`.
#[derive(Debug, Default)]
pub struct XoEchodMetrics {
    /// Currently open TLS/HTTP connections.
    pub active_conns: AtomicU64,
    /// Total accepted TCP connections.
    pub total_conns: AtomicU64,
    /// Total `/v1/fp` responses served.
    pub fp_requests: AtomicU64,
    /// Total `/v1/ping` responses served.
    pub ping_requests: AtomicU64,
    /// Total `/v1/down` responses served.
    pub down_requests: AtomicU64,
    /// Total `/v1/up` responses served.
    pub up_requests: AtomicU64,
    /// Total rejected requests (auth failure, replay, rate limit, or concurrency cap).
    pub rejected_requests: AtomicU64,
    /// Total malformed TLS/H2/PROXY/STUN packets rejected.
    pub malformed_inputs: AtomicU64,
    /// Total STUN binding requests served.
    pub stun_requests: AtomicU64,
}

/// Serializable anonymous counter snapshot.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct XoEchodMetricsSnapshot {
    pub active_conns: u64,
    pub total_conns: u64,
    pub fp_requests: u64,
    pub ping_requests: u64,
    pub down_requests: u64,
    pub up_requests: u64,
    pub rejected_requests: u64,
    pub malformed_inputs: u64,
    pub stun_requests: u64,
}

impl XoEchodMetrics {
    /// Take a lock-free snapshot of anonymous counters.
    #[must_use]
    pub fn snapshot(&self) -> XoEchodMetricsSnapshot {
        XoEchodMetricsSnapshot {
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            fp_requests: self.fp_requests.load(Ordering::Relaxed),
            ping_requests: self.ping_requests.load(Ordering::Relaxed),
            down_requests: self.down_requests.load(Ordering::Relaxed),
            up_requests: self.up_requests.load(Ordering::Relaxed),
            rejected_requests: self.rejected_requests.load(Ordering::Relaxed),
            malformed_inputs: self.malformed_inputs.load(Ordering::Relaxed),
            stun_requests: self.stun_requests.load(Ordering::Relaxed),
        }
    }
}
