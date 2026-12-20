//! Bounded LRU DNS cache with optimistic `serveStale` and `singleflight` deduplication.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lru::LruCache;
use rustc_hash::FxHashMap;
use tokio::sync::Notify;

/// Cached DNS record entry with expiry timestamps.
#[derive(Debug, Clone)]
pub struct XoDnsCacheEntry {
    /// Resolved IP addresses.
    pub ips: Vec<IpAddr>,
    /// Hard TTL expiration instant.
    pub expires_at: Instant,
    /// End of `serveStale` grace window.
    pub stale_until: Instant,
}

/// Result of consulting `XoDnsCache::get()`.
#[derive(Debug, Clone)]
pub enum XoCacheLookup {
    /// Fresh cache hit within TTL.
    Fresh {
        /// Cached IP addresses.
        ips: Vec<IpAddr>,
    },
    /// Expired TTL, still inside `serveStale` grace window.
    Stale {
        /// Cached stale IP addresses.
        ips: Vec<IpAddr>,
    },
    /// Not found or past `stale_until`.
    Miss,
}

/// Thread-safe bounded LRU DNS cache.
pub struct XoDnsCache {
    inner: Mutex<LruCache<String, XoDnsCacheEntry>>,
    inflight: Mutex<FxHashMap<String, Arc<Notify>>>,
    serve_stale: bool,
    stale_grace: Duration,
}

/// RAII guard for singleflight leader slot; notifies waiters on drop.
pub struct SingleflightGuard<'a> {
    cache: &'a XoDnsCache,
    key: String,
    notify: Arc<Notify>,
}

impl Drop for SingleflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.cache.inflight.lock() {
            map.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

/// Outcome of attempting to acquire a singleflight slot for `key`.
pub enum SingleflightAcquire<'a> {
    /// Caller became the single leader responsible for upstream refresh.
    Leader(SingleflightGuard<'a>),
    /// Another task is already refreshing `key`; await this `Notify`.
    Follower(Arc<Notify>),
}

impl XoDnsCache {
    /// Create a bounded cache with explicit capacity (`4096` standard / `512` `ios-low-mem`).
    #[must_use]
    pub fn new(capacity: usize, serve_stale: bool, stale_grace: Duration) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        Self {
            inner: Mutex::new(LruCache::new(cap)),
            inflight: Mutex::new(FxHashMap::default()),
            serve_stale,
            stale_grace,
        }
    }

    /// Look up `domain` in the cache at `now`.
    #[must_use]
    pub fn get(&self, domain: &str, now: Instant) -> XoCacheLookup {
        let key = normalize_key(domain);
        let Ok(mut guard) = self.inner.lock() else {
            return XoCacheLookup::Miss;
        };
        if let Some(entry) = guard.get(&key) {
            if now < entry.expires_at {
                return XoCacheLookup::Fresh {
                    ips: entry.ips.clone(),
                };
            }
            if self.serve_stale && now < entry.stale_until {
                return XoCacheLookup::Stale {
                    ips: entry.ips.clone(),
                };
            }
            guard.pop(&key);
        }
        XoCacheLookup::Miss
    }

    /// Insert or refresh a DNS cache entry.
    pub fn put(&self, domain: &str, ips: Vec<IpAddr>, ttl: Duration, now: Instant) {
        let key = normalize_key(domain);
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        let stale_until = expires_at
            .checked_add(self.stale_grace)
            .unwrap_or(expires_at);
        if let Ok(mut guard) = self.inner.lock() {
            guard.put(
                key,
                XoDnsCacheEntry {
                    ips,
                    expires_at,
                    stale_until,
                },
            );
        }
    }

    /// Clear all cached records (called on shutdown/network switch self-clean).
    pub fn flush(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clear();
        }
    }

    /// Current cached entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` if cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum configured entry capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.lock().map(|g| g.cap().get()).unwrap_or(0)
    }

    /// Evict least-recently-used entries down to `max_entries` under memory pressure.
    pub fn trim_to(&self, max_entries: usize) {
        if let Ok(mut guard) = self.inner.lock() {
            while guard.len() > max_entries {
                if guard.pop_lru().is_none() {
                    break;
                }
            }
        }
    }

    /// Acquire the singleflight refresh slot for `domain`.
    pub fn try_acquire_singleflight(&self, domain: &str) -> SingleflightAcquire<'_> {
        let key = normalize_key(domain);
        let mut map = match self.inflight.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(existing) = map.get(&key) {
            SingleflightAcquire::Follower(Arc::clone(existing))
        } else {
            let notify = Arc::new(Notify::new());
            map.insert(key.clone(), Arc::clone(&notify));
            SingleflightAcquire::Leader(SingleflightGuard {
                cache: self,
                key,
                notify,
            })
        }
    }
}

fn normalize_key(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn lru_capacity_honors_feature_limit_and_serve_stale() {
        let cache = XoDnsCache::new(
            xo_core::DNS_CACHE_MAX_ENTRIES,
            true,
            Duration::from_secs(30),
        );
        let now = Instant::now();
        for i in 0..(xo_core::DNS_CACHE_MAX_ENTRIES + 5) {
            cache.put(
                &format!("d{i}.example"),
                vec!["1.1.1.1".parse().unwrap()],
                Duration::from_secs(10),
                now,
            );
        }
        assert_eq!(cache.len(), xo_core::DNS_CACHE_MAX_ENTRIES);

        // Stale window check
        let c2 = XoDnsCache::new(8, true, Duration::from_secs(30));
        c2.put(
            "stale.example",
            vec!["8.8.8.8".parse().unwrap()],
            Duration::from_secs(1),
            now,
        );
        assert!(matches!(
            c2.get("stale.example", now + Duration::from_secs(2)),
            XoCacheLookup::Stale { .. }
        ));
        assert!(matches!(
            c2.get("stale.example", now + Duration::from_secs(40)),
            XoCacheLookup::Miss
        ));
    }
}
