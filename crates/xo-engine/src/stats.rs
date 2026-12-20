//! Sharded/locked traffic statistics accumulator with atomic `drain_snapshot()`.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

/// Aggregation key grouped by hour bucket, network, domain, node, group, and action.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct XoStatsBucketKey {
    /// Unix epoch hour (`unix_secs / 3600`).
    pub hour_bucket: u64,
    /// Network type (`"tcp"` or `"udp"`).
    pub net_type: String,
    /// Domain/host key.
    pub domain: String,
    /// Outbound node label.
    pub node: String,
    /// Group label.
    pub group: String,
    /// Action label (`"PROXY"`, `"DIRECT"`, `"REJECT"`).
    pub action: String,
}

/// Snapshot counter values for a single stats bucket.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoStatsBucketSnapshot {
    /// Aggregation key.
    pub key: Option<XoStatsBucketKey>,
    /// Total uploaded bytes.
    pub bytes_up: u64,
    /// Total downloaded bytes.
    pub bytes_down: u64,
    /// Total connection count.
    pub conn_count: u64,
    /// Total blocked/rejected connection count.
    pub blocked_count: u64,
}

#[derive(Default)]
struct Counters {
    bytes_up: u64,
    bytes_down: u64,
    conn_count: u64,
    blocked_count: u64,
}

/// In-memory traffic stats accumulator drained periodically by Phase 4/5 batch writers.
#[derive(Default)]
pub struct XoStatsAggregator {
    buckets: Mutex<FxHashMap<XoStatsBucketKey, Counters>>,
}

impl XoStatsAggregator {
    /// Create an empty aggregator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record completed connection counters.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        net_type: &str,
        domain: &str,
        node: &str,
        group: &str,
        action: &str,
        bytes_up: u64,
        bytes_down: u64,
        blocked: bool,
    ) {
        let hour_bucket = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() / 3_600)
            .unwrap_or(0);
        let key = XoStatsBucketKey {
            hour_bucket,
            net_type: net_type.to_owned(),
            domain: domain.to_ascii_lowercase(),
            node: node.to_owned(),
            group: group.to_owned(),
            action: action.to_owned(),
        };
        if let Ok(mut map) = self.buckets.lock() {
            let entry = map.entry(key).or_default();
            entry.bytes_up = entry.bytes_up.saturating_add(bytes_up);
            entry.bytes_down = entry.bytes_down.saturating_add(bytes_down);
            entry.conn_count = entry.conn_count.saturating_add(1);
            if blocked {
                entry.blocked_count = entry.blocked_count.saturating_add(1);
            }
        }
    }

    /// Non-destructively read current buckets.
    #[must_use]
    pub fn snapshot(&self) -> Vec<XoStatsBucketSnapshot> {
        self.buckets
            .lock()
            .map(|map| {
                map.iter()
                    .map(|(k, v)| XoStatsBucketSnapshot {
                        key: Some(k.clone()),
                        bytes_up: v.bytes_up,
                        bytes_down: v.bytes_down,
                        conn_count: v.conn_count,
                        blocked_count: v.blocked_count,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Atomically drain and reset all accumulated buckets.
    #[must_use]
    pub fn drain_snapshot(&self) -> Vec<XoStatsBucketSnapshot> {
        let drained = match self.buckets.lock() {
            Ok(mut map) => std::mem::take(&mut *map),
            Err(_) => return Vec::new(),
        };
        drained
            .into_iter()
            .map(|(k, v)| XoStatsBucketSnapshot {
                key: Some(k),
                bytes_up: v.bytes_up,
                bytes_down: v.bytes_down,
                conn_count: v.conn_count,
                blocked_count: v.blocked_count,
            })
            .collect()
    }
}
