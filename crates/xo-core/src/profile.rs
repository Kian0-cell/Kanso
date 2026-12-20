//! Intermediate representation (`XoProfileIR`) for normalized proxy profiles.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::key::{XoGroupKey, XoNodeKey};
use crate::override_op::XoGroupOverrideStrategy;
use crate::proxy::XoProxySpec;
use crate::rule::{XoRuleIR, XoSubRuleBlockIR};

/// Normalized proxy node record inside `XoProfileIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoProxyNodeIR {
    /// Human-readable display name (may include emojis, multipliers, etc.).
    pub name: String,
    /// Three-tier stable anchor key decoupled from `name`.
    pub key: XoNodeKey,
    /// Remote server hostname or IP literal.
    pub server: String,
    /// Remote server port.
    pub port: u16,
    /// Orthogonal three-layer specification.
    pub spec: XoProxySpec,
    /// Optional dialer-proxy / chain target name.
    pub dialer_proxy: Option<String>,
}

/// Proxy group selection semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoProxyGroupKind {
    /// Manual selection.
    #[default]
    Select,
    /// Lowest latency automatic selection.
    UrlTest,
    /// Ordered failover group.
    Fallback,
    /// Load balancing group.
    LoadBalance,
    /// Chained relay group.
    Relay,
}

/// Normalized proxy group record inside `XoProfileIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoProxyGroupIR {
    /// Stable group key.
    pub key: XoGroupKey,
    /// Selection strategy.
    pub kind: XoProxyGroupKind,
    /// Ordered member names (nodes, nested groups, or built-in actions).
    pub members: Vec<String>,
    /// Optional probe URL.
    pub test_url: Option<String>,
    /// Optional probe interval in seconds.
    pub interval_secs: Option<u64>,
    /// Failure handling strategy (`StickyFailClosed` supported for sensitive groups).
    pub override_strategy: XoGroupOverrideStrategy,
}

/// Format of an external ruleset/rule-provider source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoRuleSetFormat {
    /// Clash/Mihomo YAML `payload:` list.
    Yaml,
    /// Line-delimited Surge/domain-set/ipcidr text file.
    Text,
    /// Inline rule entries already embedded in configuration.
    Inline,
    /// MaxMind GeoIP / ASN database (`.mmdb` / `.metadb`).
    Mmdb,
    /// Mihomo compiled `.mrs` (deferred in Phase 1 -> `XO_FORMAT_DEFERRED`).
    Mrs,
}

/// Hot-swappable ruleset source descriptor.
///
/// Intentionally avoids defaulting to the archived `blackmatrix7/ios_rule_script`
/// repository; defaults point at active upstream sources (`v2fly/domain-list-community`,
/// `MetaCubeX/meta-rules-dat`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoRuleSetSource {
    /// Logical provider name.
    pub name: String,
    /// Format classification.
    pub format: XoRuleSetFormat,
    /// Behavior hint (`domain`, `ipcidr`, `classical`).
    pub behavior: String,
    /// Active upstream URL or local path.
    pub url: String,
    /// Optional local cache path.
    pub path: Option<String>,
    /// Optional update interval in seconds.
    pub interval_secs: Option<u64>,
}

impl XoRuleSetSource {
    /// Default active upstream rule source registry (hot-replaceable).
    #[must_use]
    pub fn default_active_sources() -> Vec<Self> {
        vec![
            Self {
                name: "v2fly-geolocation-cn".into(),
                format: XoRuleSetFormat::Text,
                behavior: "domain".into(),
                url: "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat".into(),
                path: None,
                interval_secs: Some(86_400),
            },
            Self {
                name: "metacubex-geoip-metadb".into(),
                format: XoRuleSetFormat::Mmdb,
                behavior: "ipcidr".into(),
                url: "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.metadb".into(),
                path: None,
                interval_secs: Some(86_400),
            },
            Self {
                name: "metacubex-country-lite".into(),
                format: XoRuleSetFormat::Mmdb,
                behavior: "ipcidr".into(),
                url: "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/country-lite.mmdb".into(),
                path: None,
                interval_secs: Some(86_400),
            },
            Self {
                name: "metacubex-asn".into(),
                format: XoRuleSetFormat::Mmdb,
                behavior: "ipcidr".into(),
                url: "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/GeoLite2-ASN.mmdb".into(),
                path: None,
                interval_secs: Some(86_400),
            },
        ]
    }
}

/// DNS policy slice extracted from a profile configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoDnsPolicyIR {
    /// Whether DNS subsystem is enabled.
    pub enable: bool,
    /// Whether Fake-IP mode is enabled.
    pub fake_ip_enabled: bool,
    /// Fake-IP IPv4 CIDR pool (default `198.18.0.0/15`).
    pub fake_ip_range: String,
    /// Optional Fake-IP IPv6 CIDR pool.
    pub fake_ip_range_v6: Option<String>,
    /// Domains/patterns excluded from Fake-IP allocation.
    pub fake_ip_filter: Vec<String>,
    /// Bootstrap DNS servers (validated as pure IP literals in `xo-dns`).
    pub bootstrap_servers: Vec<String>,
    /// Primary upstream resolvers.
    pub nameservers: Vec<String>,
    /// Fallback upstream resolvers.
    pub fallback_servers: Vec<String>,
    /// Domain-specific nameserver policy map.
    pub nameserver_policy: BTreeMap<String, Vec<String>>,
}

impl Default for XoDnsPolicyIR {
    fn default() -> Self {
        Self {
            enable: true,
            fake_ip_enabled: true,
            fake_ip_range: "198.18.0.0/15".into(),
            fake_ip_range_v6: None,
            fake_ip_filter: vec![
                "localhost".into(),
                "*.local".into(),
                "*.lan".into(),
                "*.home.arpa".into(),
                "+.ntp.org".into(),
                "+.pool.ntp.org".into(),
                "+.stun.*".into(),
            ],
            bootstrap_servers: vec!["223.5.5.5".into(), "119.29.29.29".into()],
            nameservers: vec!["https://doh.pub/dns-query".into()],
            fallback_servers: vec!["https://dns.cloudflare.com/dns-query".into()],
            nameserver_policy: BTreeMap::new(),
        }
    }
}

/// Complete normalized proxy profile intermediate representation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoProfileIR {
    /// Optional profile display name.
    pub name: Option<String>,
    /// Normalized proxy nodes.
    pub proxies: Vec<XoProxyNodeIR>,
    /// Normalized proxy groups.
    pub proxy_groups: Vec<XoProxyGroupIR>,
    /// Ordered top-level routing rules.
    pub rules: Vec<XoRuleIR>,
    /// Named `SUB-RULE` blocks.
    pub sub_rules: BTreeMap<String, XoSubRuleBlockIR>,
    /// External/inline rule providers.
    pub rule_providers: BTreeMap<String, XoRuleSetSource>,
    /// DNS policy configuration.
    pub dns: XoDnsPolicyIR,
}
