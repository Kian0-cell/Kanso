//! O(1) bidirectional Fake-IP allocation pool with LRU eviction and `fake-ip-filter`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::Mutex;

use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use rustc_hash::FxHashMap;
use xo_core::XoError;

struct PoolState {
    domain_to_ip: FxHashMap<String, IpAddr>,
    ip_to_domain: LruCache<IpAddr, String>,
    free_v4: Vec<Ipv4Addr>,
    next_v4: u32,
    end_v4: u32,
    free_v6: Vec<Ipv6Addr>,
    next_v6: u128,
    end_v6: u128,
}

/// Thread-safe bidirectional `domain <-> Fake-IP` mapping pool.
///
/// Default pool: `198.18.0.0/15` (RFC 2544 benchmark space), automatically
/// skipping network address, gateway (`network + 1`), and broadcast address.
pub struct XoFakeIpPool {
    state: Mutex<PoolState>,
    filters: Vec<String>,
    has_v6: bool,
}

impl XoFakeIpPool {
    /// Construct a Fake-IP pool from CIDR strings, explicit capacity, and bypass filters.
    pub fn new(
        cidr_v4: &str,
        cidr_v6: Option<&str>,
        capacity: usize,
        filters: Vec<String>,
    ) -> Result<Self, XoError> {
        let net4: Ipv4Net = cidr_v4
            .trim()
            .parse()
            .map_err(|_| XoError::FakeIpConfig(format!("invalid v4 CIDR: {cidr_v4}")))?;
        let base4 = u32::from(net4.network());
        let bcast4 = u32::from(net4.broadcast());
        // Skip network address (`base4`), gateway (`base4 + 1`), and broadcast (`bcast4`).
        let start4 = base4.saturating_add(2);
        let end4 = bcast4;
        if start4 >= end4 {
            return Err(XoError::FakeIpConfig(format!(
                "v4 pool {cidr_v4} too small (no usable host addresses)"
            )));
        }

        let (next_v6, end_v6, has_v6) = if let Some(raw6) = cidr_v6 {
            let net6: Ipv6Net = raw6
                .trim()
                .parse()
                .map_err(|_| XoError::FakeIpConfig(format!("invalid v6 CIDR: {raw6}")))?;
            let b6 = u128::from(net6.network());
            let e6 = u128::from(net6.broadcast());
            let s6 = b6.saturating_add(2);
            if s6 >= e6 {
                return Err(XoError::FakeIpConfig(format!("v6 pool {raw6} too small")));
            }
            (s6, e6, true)
        } else {
            (0, 0, false)
        };

        let usable4 = end4.saturating_sub(start4) as usize;
        let effective_cap = capacity.min(usable4).max(1);
        let cap_nz = NonZeroUsize::new(effective_cap).unwrap_or(NonZeroUsize::MIN);

        let normalized_filters = filters
            .into_iter()
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            state: Mutex::new(PoolState {
                domain_to_ip: FxHashMap::default(),
                ip_to_domain: LruCache::new(cap_nz),
                free_v4: Vec::new(),
                next_v4: start4,
                end_v4: end4,
                free_v6: Vec::new(),
                next_v6,
                end_v6,
            }),
            filters: normalized_filters,
            has_v6,
        })
    }

    /// Returns `true` if `domain` matches `fake-ip-filter` and must bypass Fake-IP.
    #[must_use]
    pub fn should_bypass(&self, domain: &str) -> bool {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() || norm == "localhost" {
            return true;
        }
        for pat in &self.filters {
            if matches_filter(pat, &norm) {
                return true;
            }
        }
        false
    }

    /// Allocate or return the existing IPv4 Fake-IP for `domain` (O(1)).
    /// Returns `Ok(None)` when `domain` is matched by `fake-ip-filter`.
    pub fn allocate_v4(&self, domain: &str) -> Result<Option<Ipv4Addr>, XoError> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.should_bypass(&norm) {
            return Ok(None);
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| XoError::FakeIpConfig("fake-ip mutex poisoned".into()))?;

        if let Some(&existing) = st.domain_to_ip.get(&norm) {
            // Touch LRU entry
            let _ = st.ip_to_domain.get(&existing);
            if let IpAddr::V4(v4) = existing {
                return Ok(Some(v4));
            }
        }

        let ip = if let Some(reused) = st.free_v4.pop() {
            reused
        } else if st.next_v4 < st.end_v4 {
            let candidate = Ipv4Addr::from(st.next_v4);
            st.next_v4 = st.next_v4.saturating_add(1);
            candidate
        } else if let Some((evicted_ip, evicted_domain)) = st.ip_to_domain.pop_lru() {
            st.domain_to_ip.remove(&evicted_domain);
            match evicted_ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(v6) => {
                    st.free_v6.push(v6);
                    return Err(XoError::FakeIpConfig("pool exhausted".into()));
                }
            }
        } else {
            return Err(XoError::FakeIpConfig("fake-ip v4 pool exhausted".into()));
        };

        let addr = IpAddr::V4(ip);
        if st.ip_to_domain.len() >= st.ip_to_domain.cap().get()
            && let Some((evicted_ip, evicted_domain)) = st.ip_to_domain.pop_lru()
        {
            st.domain_to_ip.remove(&evicted_domain);
            match evicted_ip {
                IpAddr::V4(old4) => st.free_v4.push(old4),
                IpAddr::V6(old6) => st.free_v6.push(old6),
            }
        }
        st.domain_to_ip.insert(norm.clone(), addr);
        st.ip_to_domain.put(addr, norm);
        Ok(Some(ip))
    }

    /// Allocate or return an IPv6 Fake-IP when an IPv6 pool CIDR was configured.
    pub fn allocate_v6(&self, domain: &str) -> Result<Option<Ipv6Addr>, XoError> {
        if !self.has_v6 {
            return Ok(None);
        }
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.should_bypass(&norm) {
            return Ok(None);
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| XoError::FakeIpConfig("fake-ip mutex poisoned".into()))?;
        let ip = if let Some(reused) = st.free_v6.pop() {
            reused
        } else if st.next_v6 < st.end_v6 {
            let candidate = Ipv6Addr::from(st.next_v6);
            st.next_v6 = st.next_v6.saturating_add(1);
            candidate
        } else {
            return Err(XoError::FakeIpConfig("fake-ip v6 pool exhausted".into()));
        };
        let addr = IpAddr::V6(ip);
        st.domain_to_ip.insert(norm.clone(), addr);
        st.ip_to_domain.put(addr, norm);
        Ok(Some(ip))
    }

    /// Reverse lookup `Fake-IP -> original domain` (O(1)).
    #[must_use]
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        let mut st = self.state.lock().ok()?;
        st.ip_to_domain.get(&ip).cloned()
    }

    /// Forward lookup `domain -> Fake-IP` (O(1)).
    #[must_use]
    pub fn lookup_ip(&self, domain: &str) -> Option<IpAddr> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let st = self.state.lock().ok()?;
        st.domain_to_ip.get(&norm).copied()
    }

    /// Current active mapping count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().map(|s| s.ip_to_domain.len()).unwrap_or(0)
    }

    /// Returns `true` if no active Fake-IP mappings exist.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn matches_filter(pattern: &str, domain: &str) -> bool {
    if let Some(suf) = pattern.strip_prefix("+.") {
        return domain == suf || domain.ends_with(&format!(".{suf}"));
    }
    if let Some(suf) = pattern.strip_prefix("*.") {
        return domain.strip_suffix(&format!(".{suf}")).is_some_and(|prefix| !prefix.is_empty() && !prefix.contains('.'));
    }
    if pattern.contains('*') || pattern.contains('?') {
        // Simple wildcard fallback for patterns like `+.stun.*`
        let p = pattern.trim_start_matches("+.");
        if let Some((head, tail)) = p.split_once('*') {
            return domain.contains(head) && (tail.is_empty() || domain.ends_with(tail));
        }
    }
    domain == pattern
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_lru_eviction_and_filter_bypass() {
        let pool = XoFakeIpPool::new(
            "198.18.0.0/24",
            None,
            8,
            vec!["*.local".into(), "+.ntp.org".into()],
        )
        .unwrap();

        assert_eq!(pool.allocate_v4("printer.local").unwrap(), None);
        assert_eq!(pool.allocate_v4("pool.ntp.org").unwrap(), None);
        assert_eq!(pool.allocate_v4("localhost").unwrap(), None);

        let mut allocated = Vec::new();
        for i in 0..8 {
            let ip = pool.allocate_v4(&format!("h{i}.example.com")).unwrap().unwrap();
            assert_eq!(
                pool.lookup_domain(IpAddr::V4(ip)).as_deref(),
                Some(format!("h{i}.example.com").as_str())
            );
            allocated.push(ip);
        }
        assert_eq!(pool.len(), 8);

        // 9th allocation evicts oldest (`h0.example.com`)
        let ip9 = pool.allocate_v4("h8.example.com").unwrap().unwrap();
        assert_eq!(pool.len(), 8);
        assert_eq!(pool.lookup_ip("h0.example.com"), None);
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip9)).as_deref(),
            Some("h8.example.com")
        );
    }
}
