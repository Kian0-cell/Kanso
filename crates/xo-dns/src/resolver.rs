//! Unified async DNS resolver (`serveStale` + `singleflight` + Fake-IP + domain policy)
//! and synchronous `XoLiveDnsOracle` adapter for `xo_router::evaluate()`.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tracing::debug;
use xo_core::XoError;
use xo_router::XoDnsOracle;

use crate::cache::{SingleflightAcquire, XoCacheLookup, XoDnsCache};
use crate::config::{XoDnsConfig, XoUpstreamSpec};
use crate::fake_ip::XoFakeIpPool;
use crate::transport::XoDnsTransport;
use crate::wire::XoQueryType;

/// Structured resolution result exposing `from_stale` and `from_fake_ip` diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoDnsAnswer {
    /// Resolved IP addresses.
    pub ips: Vec<IpAddr>,
    /// `true` when returned immediately from `serveStale` cache while refreshing.
    pub from_stale: bool,
    /// `true` when allocated from the Fake-IP pool.
    pub from_fake_ip: bool,
}

/// Core async DNS resolver owned inside `Arc` and shared safely across tasks.
pub struct XoDnsResolver {
    config: XoDnsConfig,
    cache: XoDnsCache,
    fake_ip: XoFakeIpPool,
    transport: XoDnsTransport,
}

impl XoDnsResolver {
    /// Build a resolver from validated `XoDnsConfig`.
    pub fn new(config: XoDnsConfig) -> Result<Self, XoError> {
        let cache = XoDnsCache::new(
            config.cache_capacity,
            config.serve_stale,
            config.stale_grace,
        );
        let fake_ip = XoFakeIpPool::new(
            &config.fake_ip_range,
            config.fake_ip_range_v6.as_deref(),
            config.fake_ip_capacity,
            config.fake_ip_filter.clone(),
        )?;
        let transport = XoDnsTransport::new(config.bootstrap.clone(), config.timeout);
        Ok(Self {
            config,
            cache,
            fake_ip,
            transport,
        })
    }

    /// Access the Fake-IP pool directly.
    #[must_use]
    pub const fn fake_ip(&self) -> &XoFakeIpPool {
        &self.fake_ip
    }

    /// Access the DNS LRU cache directly.
    #[must_use]
    pub const fn cache(&self) -> &XoDnsCache {
        &self.cache
    }

    /// Flush cached DNS entries (called on exit/network change).
    pub fn flush(&self) {
        self.cache.flush();
    }

    /// Resolve a domain using cache (`serveStale` + `singleflight`) and domain-routed upstreams.
    ///
    /// When a stale entry is hit, it returns immediately with `from_stale: true` and
    /// spawns **at most one** background refresh task coalesced via `singleflight`.
    pub async fn resolve(self: &Arc<Self>, domain: &str, qtype: XoQueryType) -> Result<XoDnsAnswer, XoError> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = norm.parse::<IpAddr>() {
            return Ok(XoDnsAnswer {
                ips: vec![ip],
                from_stale: false,
                from_fake_ip: false,
            });
        }

        let now = Instant::now();
        match self.cache.get(&norm, now) {
            XoCacheLookup::Fresh { ips } => {
                debug!(target: "xo::dns", domain = %norm, "cache fresh hit");
                return Ok(XoDnsAnswer {
                    ips,
                    from_stale: false,
                    from_fake_ip: false,
                });
            }
            XoCacheLookup::Stale { ips } => {
                debug!(target: "xo::dns", domain = %norm, "cache stale hit; triggering singleflight refresh");
                self.spawn_singleflight_refresh(norm, qtype);
                return Ok(XoDnsAnswer {
                    ips,
                    from_stale: true,
                    from_fake_ip: false,
                });
            }
            XoCacheLookup::Miss => {}
        }

        // Cache miss: coalesce concurrent lookups via singleflight.
        match self.cache.try_acquire_singleflight(&norm) {
            SingleflightAcquire::Leader(_guard) => {
                let ips = self.query_upstreams(&norm, qtype).await?;
                Ok(XoDnsAnswer {
                    ips,
                    from_stale: false,
                    from_fake_ip: false,
                })
            }
            SingleflightAcquire::Follower(notify) => {
                let _ = tokio::time::timeout(self.config.timeout, notify.notified()).await;
                match self.cache.get(&norm, Instant::now()) {
                    XoCacheLookup::Fresh { ips } | XoCacheLookup::Stale { ips } => Ok(XoDnsAnswer {
                        ips,
                        from_stale: false,
                        from_fake_ip: false,
                    }),
                    XoCacheLookup::Miss => {
                        let ips = self.query_upstreams(&norm, qtype).await?;
                        Ok(XoDnsAnswer {
                            ips,
                            from_stale: false,
                            from_fake_ip: false,
                        })
                    }
                }
            }
        }
    }

    fn spawn_singleflight_refresh(self: &Arc<Self>, domain: String, qtype: XoQueryType) {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let SingleflightAcquire::Leader(_guard) = me.cache.try_acquire_singleflight(&domain)
            else {
                return;
            };
            let _ = me.query_upstreams(&domain, qtype).await;
        });
    }

    async fn query_upstreams(&self, domain: &str, qtype: XoQueryType) -> Result<Vec<IpAddr>, XoError> {
        let targets = self.select_upstreams(domain);
        let mut last_err = XoError::DnsNoRecord(domain.to_owned());
        for upstream in targets {
            match self.transport.query(upstream, domain, qtype).await {
                Ok(msg) if !msg.answers.is_empty() => {
                    let min_ttl_secs = msg
                        .answers
                        .iter()
                        .map(|r| r.ttl_secs)
                        .min()
                        .unwrap_or(60)
                        .max(1);
                    let ips: Vec<IpAddr> = msg.answers.into_iter().map(|r| r.ip).collect();
                    self.cache
                        .put(domain, ips.clone(), Duration::from_secs(u64::from(min_ttl_secs)), Instant::now());
                    return Ok(ips);
                }
                Ok(_) => last_err = XoError::DnsNoRecord(domain.to_owned()),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn select_upstreams(&self, domain: &str) -> &[XoUpstreamSpec] {
        for (pat, list) in &self.config.domain_policy {
            let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
            if domain == p || domain.ends_with(&format!(".{p}")) {
                return list.as_slice();
            }
        }
        self.config.upstreams.as_slice()
    }
}

/// Synchronous adapter bridging `Arc<XoDnsResolver>` into `xo_router::XoDnsOracle`.
///
/// Tracks `resolve_count` accurately. When called on a multi-thread Tokio worker,
/// uses `tokio::task::block_in_place` to prevent executor starvation/deadlock.
pub struct XoLiveDnsOracle {
    resolver: Arc<XoDnsResolver>,
    handle: Handle,
    count: usize,
}

impl XoLiveDnsOracle {
    /// Wrap an `Arc<XoDnsResolver>` with the active Tokio runtime handle.
    #[must_use]
    pub fn new(resolver: Arc<XoDnsResolver>, handle: Handle) -> Self {
        Self {
            resolver,
            handle,
            count: 0,
        }
    }
}

impl XoDnsOracle for XoLiveDnsOracle {
    fn resolve_ips(&mut self, host: &str) -> Result<Vec<IpAddr>, XoError> {
        self.count = self.count.saturating_add(1);
        let res = Arc::clone(&self.resolver);
        let h = host.to_owned();
        let fut = async move { res.resolve(&h, XoQueryType::A).await.map(|a| a.ips) };
        if Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.handle.block_on(fut))
        } else {
            self.handle.block_on(fut)
        }
    }

    fn resolve_count(&self) -> usize {
        self.count
    }
}
