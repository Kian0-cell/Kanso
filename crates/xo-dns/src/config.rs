//! DNS configuration model, upstream parsing, and strict pure-IP Bootstrap enforcement.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;
use xo_core::{DNS_CACHE_MAX_ENTRIES, FAKE_IP_MAX_ENTRIES, XoError};

/// Guaranteed pure-IP Bootstrap DNS address (rejects domain names at construction time
/// to prevent infinite resolution loops).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct XoBootstrapIp(pub SocketAddr);

impl XoBootstrapIp {
    /// Parse a raw IP literal (`"223.5.5.5"`) or `ip:port` (`"223.5.5.5:53"`).
    /// Returns `Err(XoError::DnsBootstrapDomain)` if a hostname is supplied.
    pub fn parse_strict(raw: &str) -> Result<Self, XoError> {
        let trimmed = raw.trim();
        if let Ok(sock) = trimmed.parse::<SocketAddr>() {
            return Ok(Self(sock));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self(SocketAddr::new(ip, 53)));
        }
        Err(XoError::DnsBootstrapDomain(trimmed.to_owned()))
    }
}

/// Supported DNS upstream transport protocols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum XoUpstreamSpec {
    /// Plain RFC 1035 UDP/53.
    Udp {
        /// Target IP:port socket address.
        addr: SocketAddr,
    },
    /// DNS-over-TLS (RFC 7858) over `rustls` + `aws-lc-rs`.
    Dot {
        /// Server hostname (used for TLS SNI & cert verification) or IP literal.
        host: String,
        /// Server port (typically `853`).
        port: u16,
    },
    /// DNS-over-HTTPS (RFC 8484) `POST application/dns-message` over `rustls` + `aws-lc-rs`.
    Doh {
        /// Full HTTPS URL (e.g. `https://doh.pub/dns-query`).
        url: String,
    },
}

impl XoUpstreamSpec {
    /// Parse a human-friendly upstream string (`udp://1.1.1.1:53`, `1.1.1.1`, `tls://dot.pub:853`, `https://...`).
    pub fn parse(raw: &str) -> Result<Self, XoError> {
        let trimmed = raw.trim();
        if let Ok(sock) = trimmed.parse::<SocketAddr>() {
            return Ok(Self::Udp { addr: sock });
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Udp {
                addr: SocketAddr::new(ip, 53),
            });
        }
        let url = Url::parse(trimmed)
            .map_err(|e| XoError::DnsProtocol(format!("invalid upstream '{trimmed}': {e}")))?;
        match url.scheme().to_ascii_lowercase().as_str() {
            "udp" => {
                let host = url
                    .host_str()
                    .ok_or_else(|| XoError::DnsProtocol("udp upstream missing host".into()))?;
                let ip: IpAddr = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse()
                    .map_err(|_| XoError::DnsBootstrapDomain(host.to_owned()))?;
                let port = url.port().unwrap_or(53);
                Ok(Self::Udp {
                    addr: SocketAddr::new(ip, port),
                })
            }
            "tls" | "dot" => {
                let host = url
                    .host_str()
                    .ok_or_else(|| XoError::DnsProtocol("dot upstream missing host".into()))?
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned();
                let port = url.port().unwrap_or(853);
                Ok(Self::Dot { host, port })
            }
            "https" | "doh" => Ok(Self::Doh {
                url: trimmed.to_owned(),
            }),
            other => Err(XoError::DnsProtocol(format!(
                "unsupported dns upstream scheme '{other}'"
            ))),
        }
    }
}

/// Complete configuration for `XoDnsResolver`.
#[derive(Debug, Clone)]
pub struct XoDnsConfig {
    /// Strict pure-IP bootstrap resolvers.
    pub bootstrap: Vec<XoBootstrapIp>,
    /// Primary upstream resolvers.
    pub upstreams: Vec<XoUpstreamSpec>,
    /// Domain suffix/exact -> dedicated upstream list routing map.
    pub domain_policy: BTreeMap<String, Vec<XoUpstreamSpec>>,
    /// Per-query network timeout.
    pub timeout: Duration,
    /// Maximum cached entries (`4096` standard / `512` `ios-low-mem`).
    pub cache_capacity: usize,
    /// Enable optimistic `serveStale` responses.
    pub serve_stale: bool,
    /// Grace window after TTL expiry during which stale entries are still served.
    pub stale_grace: Duration,
    /// Fake-IP pool IPv4 CIDR (default `198.18.0.0/15`).
    pub fake_ip_range: String,
    /// Optional Fake-IP pool IPv6 CIDR.
    pub fake_ip_range_v6: Option<String>,
    /// Maximum bidirectional Fake-IP mappings (`65536` standard / `4096` `ios-low-mem`).
    pub fake_ip_capacity: usize,
    /// Patterns bypassing Fake-IP allocation.
    pub fake_ip_filter: Vec<String>,
}

impl Default for XoDnsConfig {
    fn default() -> Self {
        Self {
            bootstrap: vec![
                XoBootstrapIp("223.5.5.5:53".parse().unwrap_or_else(|_| unreachable_fallback_addr())),
            ],
            upstreams: vec![XoUpstreamSpec::Udp {
                addr: unreachable_fallback_addr(),
            }],
            domain_policy: BTreeMap::new(),
            timeout: Duration::from_secs(3),
            cache_capacity: DNS_CACHE_MAX_ENTRIES,
            serve_stale: true,
            stale_grace: Duration::from_secs(300),
            fake_ip_range: "198.18.0.0/15".into(),
            fake_ip_range_v6: None,
            fake_ip_capacity: FAKE_IP_MAX_ENTRIES,
            fake_ip_filter: vec![
                "localhost".into(),
                "*.local".into(),
                "*.lan".into(),
                "*.home.arpa".into(),
                "+.ntp.org".into(),
                "+.pool.ntp.org".into(),
                "+.stun.*".into(),
            ],
        }
    }
}

const fn unreachable_fallback_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(223, 5, 5, 5)), 53)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_rejects_domains_and_accepts_ip_literals() {
        assert!(XoBootstrapIp::parse_strict("223.5.5.5").is_ok());
        assert!(XoBootstrapIp::parse_strict("1.1.1.1:5353").is_ok());
        assert!(XoBootstrapIp::parse_strict("[2400:3200::1]:53").is_ok());
        let err = XoBootstrapIp::parse_strict("dns.alidns.com").unwrap_err();
        assert_eq!(err.code(), "XO_DNS_BOOTSTRAP_DOMAIN");
    }
}
