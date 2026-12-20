//! `XoDnsOracle` trait and test/non-live implementations (`Skip`, `Cache`, `Map`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use xo_core::XoError;

/// Synchronous DNS lookup oracle passed into `xo_router::evaluate()`.
///
/// Implementations track `resolve_count()` so callers and tests can assert
/// lazy `no-resolve` guarantees (`0` queries when skipped, at most `1` per request).
pub trait XoDnsOracle {
    /// Resolve `host` to IP addresses.
    fn resolve_ips(&mut self, host: &str) -> Result<Vec<IpAddr>, XoError>;
    /// Total upstream resolution calls performed so far.
    fn resolve_count(&self) -> usize;
}

/// Oracle that refuses to trigger DNS (used for `no-dns` simulations and fast paths).
#[derive(Debug, Default)]
pub struct XoSkipDnsOracle {
    count: usize,
}

impl XoDnsOracle for XoSkipDnsOracle {
    fn resolve_ips(&mut self, host: &str) -> Result<Vec<IpAddr>, XoError> {
        self.count = self.count.saturating_add(1);
        Err(XoError::DnsNoRecord(format!("dns skipped for {host}")))
    }

    fn resolve_count(&self) -> usize {
        self.count
    }
}

/// Deterministic in-memory map oracle for unit tests and offline simulations.
#[derive(Debug, Default)]
pub struct XoMapDnsOracle {
    records: BTreeMap<String, Vec<IpAddr>>,
    count: usize,
}

impl XoMapDnsOracle {
    /// Create an oracle pre-seeded with `host -> ips` records.
    #[must_use]
    pub fn with_records(entries: impl IntoIterator<Item = (String, Vec<IpAddr>)>) -> Self {
        let mut records = BTreeMap::new();
        for (h, ips) in entries {
            records.insert(h.trim_end_matches('.').to_ascii_lowercase(), ips);
        }
        Self { records, count: 0 }
    }
}

impl XoDnsOracle for XoMapDnsOracle {
    fn resolve_ips(&mut self, host: &str) -> Result<Vec<IpAddr>, XoError> {
        self.count = self.count.saturating_add(1);
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        self.records
            .get(&key)
            .cloned()
            .ok_or(XoError::DnsNoRecord(key))
    }

    fn resolve_count(&self) -> usize {
        self.count
    }
}

/// Read-only cached oracle backed by an immutable snapshot map (simulates `--dns cache`).
#[derive(Debug, Default)]
pub struct XoCacheDnsOracle {
    cache: BTreeMap<String, Vec<IpAddr>>,
    count: usize,
}

impl XoCacheDnsOracle {
    /// Construct from pre-populated cache entries.
    #[must_use]
    pub fn new(entries: BTreeMap<String, Vec<IpAddr>>) -> Self {
        Self {
            cache: entries,
            count: 0,
        }
    }
}

impl XoDnsOracle for XoCacheDnsOracle {
    fn resolve_ips(&mut self, host: &str) -> Result<Vec<IpAddr>, XoError> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.cache.get(&key) {
            Ok(ips.clone())
        } else {
            self.count = self.count.saturating_add(1);
            Err(XoError::DnsNoRecord(key))
        }
    }

    fn resolve_count(&self) -> usize {
        self.count
    }
}
