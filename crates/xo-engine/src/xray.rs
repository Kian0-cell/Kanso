//! Fixed-capacity X-Ray diagnostic event ring buffer (metadata & microsecond timings only;
//! **never** stores HTTP/TLS bodies or credentials).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustc_hash::FxHashMap;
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
    /// Local client executable basename when attributed (e.g. `chrome.exe`).
    #[serde(default)]
    pub process_name: Option<String>,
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

/// Real DNS query metadata record captured during routing evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoDnsEvent {
    /// Monotonic DNS event identifier.
    pub event_id: u64,
    /// Unix epoch timestamp in milliseconds.
    pub ts_unix_ms: u64,
    /// Queried domain name.
    pub domain: String,
    /// Record type label (`"A/AAAA"`, `"A"`, `"AAAA"`).
    pub qtype: String,
    /// Whether the lookup hit `XoDnsCache` before hitting upstream.
    pub cache_hit: bool,
    /// Resolution latency in microseconds.
    pub latency_us: u64,
    /// Concise summary of resolved IPs or error reason.
    pub result_summary: String,
    /// Whether the lookup failed or returned no record.
    pub failed: bool,
}

/// Fixed-capacity ring buffer of real DNS query events.
pub struct XoDnsEventRing {
    inner: Mutex<VecDeque<XoDnsEvent>>,
    capacity: usize,
    next_id: AtomicU64,
    total_queries: AtomicU64,
    cache_hits: AtomicU64,
}

impl Default for XoDnsEventRing {
    fn default() -> Self {
        Self::new(XRAY_RING_CAPACITY)
    }
}

impl XoDnsEventRing {
    /// Create a fixed-capacity DNS event ring (`XRAY_RING_CAPACITY`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(VecDeque::with_capacity(cap)),
            capacity: cap,
            next_id: AtomicU64::new(1),
            total_queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        }
    }

    /// Record a DNS lookup event.
    pub fn record(
        &self,
        domain: String,
        qtype: &str,
        cache_hit: bool,
        latency_us: u64,
        result_summary: String,
        failed: bool,
    ) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        if cache_hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        let ts_unix_ms = now_unix_ms();
        let ev = XoDnsEvent {
            event_id: id,
            ts_unix_ms,
            domain,
            qtype: qtype.to_owned(),
            cache_hit,
            latency_us,
            result_summary,
            failed,
        };
        if let Ok(mut q) = self.inner.lock() {
            if q.len() >= self.capacity {
                let _ = q.pop_front();
            }
            q.push_back(ev);
        }
    }

    /// Return recent DNS events in chronological order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<XoDnsEvent> {
        self.inner
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Total recorded DNS queries since engine start.
    #[must_use]
    pub fn total_queries(&self) -> u64 {
        self.total_queries.load(Ordering::Relaxed)
    }

    /// Total recorded DNS cache hits since engine start.
    #[must_use]
    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Relaxed)
    }
}

/// Snapshot of a currently open relayed connection with live byte counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoActiveConnSnapshot {
    /// Connection identifier.
    pub conn_id: u64,
    /// Snapshot `compile_gen` owning this connection.
    pub compile_gen: u64,
    /// Matched rule index (if routed by a rule).
    pub rule_id: Option<u32>,
    /// Inbound protocol (`"http-connect"`, `"http"`, `"socks5-tcp"`).
    pub inbound_proto: String,
    /// Target `host:port`.
    pub target_display: String,
    /// Local client executable basename when attributed (e.g. `chrome.exe`).
    #[serde(default)]
    pub process_name: Option<String>,
    /// Outbound label.
    pub outbound_label: String,
    /// Action label (`"PROXY"`, `"DIRECT"`, etc.).
    pub action: String,
    /// Live uploaded bytes so far.
    pub bytes_up: u64,
    /// Live downloaded bytes so far.
    pub bytes_down: u64,
    /// Handshake duration in microseconds.
    pub t_handshake_us: u64,
    /// Start timestamp in Unix milliseconds.
    pub started_unix_ms: u64,
}

struct ActiveConnEntry {
    compile_gen: u64,
    rule_id: Option<u32>,
    inbound_proto: String,
    target_display: String,
    process_name: Option<String>,
    outbound_label: String,
    action: String,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    t_handshake_us: u64,
    started_unix_ms: u64,
}

/// RAII handle that automatically removes a live connection from `XoActiveConnTable` on drop.
pub struct XoActiveConnGuard {
    table: Arc<XoActiveConnTable>,
    conn_id: u64,
    /// Live upload byte counter updated on every relayed chunk.
    pub bytes_up: Arc<AtomicU64>,
    /// Live download byte counter updated on every relayed chunk.
    pub bytes_down: Arc<AtomicU64>,
}

impl Drop for XoActiveConnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.table.entries.lock() {
            map.remove(&self.conn_id);
        }
    }
}

/// Registry of currently open relayed connections for real-time UI inspection.
#[derive(Default)]
pub struct XoActiveConnTable {
    entries: Mutex<FxHashMap<u64, ActiveConnEntry>>,
}

impl XoActiveConnTable {
    /// Create an empty active-connection table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new active connection and return its RAII guard + live counters.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        self: &Arc<Self>,
        conn_id: u64,
        compile_gen: u64,
        rule_id: Option<u32>,
        inbound_proto: String,
        target_display: String,
        process_name: Option<String>,
        outbound_label: String,
        action: String,
        t_handshake_us: u64,
        initial_up: u64,
    ) -> XoActiveConnGuard {
        let bytes_up = Arc::new(AtomicU64::new(initial_up));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let entry = ActiveConnEntry {
            compile_gen,
            rule_id,
            inbound_proto,
            target_display,
            process_name,
            outbound_label,
            action,
            bytes_up: Arc::clone(&bytes_up),
            bytes_down: Arc::clone(&bytes_down),
            t_handshake_us,
            started_unix_ms: now_unix_ms(),
        };
        if let Ok(mut map) = self.entries.lock() {
            map.insert(conn_id, entry);
        }
        XoActiveConnGuard {
            table: Arc::clone(self),
            conn_id,
            bytes_up,
            bytes_down,
        }
    }

    /// Capture a point-in-time snapshot of all currently open connections (newest first).
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> Vec<XoActiveConnSnapshot> {
        let Ok(map) = self.entries.lock() else {
            return Vec::new();
        };
        let mut out: Vec<XoActiveConnSnapshot> = map
            .iter()
            .map(|(id, e)| XoActiveConnSnapshot {
                conn_id: *id,
                compile_gen: e.compile_gen,
                rule_id: e.rule_id,
                inbound_proto: e.inbound_proto.clone(),
                target_display: e.target_display.clone(),
                process_name: e.process_name.clone(),
                outbound_label: e.outbound_label.clone(),
                action: e.action.clone(),
                bytes_up: e.bytes_up.load(Ordering::Relaxed),
                bytes_down: e.bytes_down.load(Ordering::Relaxed),
                t_handshake_us: e.t_handshake_us,
                started_unix_ms: e.started_unix_ms,
            })
            .collect();
        out.sort_by(|a, b| b.started_unix_ms.cmp(&a.started_unix_ms).then_with(|| b.conn_id.cmp(&a.conn_id)));
        out.truncate(limit);
        out
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
