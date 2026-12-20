//! Canonical rule IR, matcher AST, modifiers, and `SUB-RULE` block structures.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::key::XoRuleKey;
use crate::mode::XoVisibilityScope;

/// Source dialect / origin recorded alongside each rule for diagnostics and metadata DB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoRuleOrigin {
    /// Mihomo / Clash rule syntax.
    #[default]
    Mihomo,
    /// Surge rule syntax.
    Surge,
    /// Loon rule syntax.
    Loon,
    /// Quantumult X rule syntax.
    QuantumultX,
    /// Synthesized by a built-in rule preset (e.g. `BypassCn` L0-L8 ladder).
    Preset,
    /// Injected by a user override operation.
    Override,
    /// Expanded from a rule provider / ruleset.
    RuleSet,
}

/// Rule evaluation modifier flags preserved across normalization and compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct XoRuleModifiers {
    /// Never trigger DNS resolution when matching IP-based rules.
    pub no_resolve: bool,
    /// Enable extended matching (e.g. Surge `extended-matching` on SNI/Host).
    pub extended_matching: bool,
    /// Evaluate before DNS / connection setup (e.g. ad-block pre-matching).
    pub pre_matching: bool,
    /// Match only when DNS resolution failed.
    pub dns_failed: bool,
}

/// Canonical rule matcher AST normalized from Mihomo / Surge / Loon / QX.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum XoRuleMatcher {
    /// Exact domain match (`DOMAIN`, `HOST`).
    Domain { value: String },
    /// Domain suffix match (`DOMAIN-SUFFIX`, `HOST-SUFFIX`).
    DomainSuffix { value: String },
    /// Domain substring match (`DOMAIN-KEYWORD`, `HOST-KEYWORD`).
    DomainKeyword { value: String },
    /// Full wildcard match (`DOMAIN-WILDCARD`: `*` matches `.`, `?` matches 1 char).
    DomainWildcard { pattern: String },
    /// Domain-set wildcard (`*.example.com` single label excluding `.`, `+.example.com` root + subdomains).
    DomainSetWildcard { pattern: String },
    /// Regular expression matched against domain (`DOMAIN-REGEX`).
    DomainRegex { pattern: String },
    /// IPv4 or IPv6 CIDR prefix (`IP-CIDR`, `IP-CIDR6`, `IP6-CIDR`).
    IpCidr { net: IpNet },
    /// GeoIP ISO country code (`GEOIP`, e.g. `"CN"`).
    GeoIp { country: String },
    /// Autonomous System Number (`IP-ASN`).
    IpAsn { asn: u32 },
    /// Destination port list/ranges normalized and deduplicated (`DST-PORT`, `DEST-PORT`).
    DstPort { ports: Vec<(u16, u16)> },
    /// Source port list/ranges normalized and deduplicated (`SRC-PORT`).
    SrcPort { ports: Vec<(u16, u16)> },
    /// Source IP CIDR (`SRC-IP-CIDR`).
    SrcIpCidr { net: IpNet },
    /// Transport network (`NETWORK`: `"tcp"` or `"udp"`).
    Network { network: String },
    /// Application protocol hint (`PROTOCOL`: `"http"`, `"tls"`, `"quic"`, etc.).
    Protocol { protocol: String },
    /// Process executable name (`PROCESS-NAME`, desktop only).
    ProcessName { name: String },
    /// Process executable full path (`PROCESS-PATH`, desktop only).
    ProcessPath { path: String },
    /// HTTP User-Agent substring/pattern (`USER-AGENT`, MITM/plain HTTP only).
    UserAgent { pattern: String },
    /// HTTP URL regex (`URL-REGEX`, MITM/plain HTTP only).
    UrlRegex { pattern: String },
    /// Logical conjunction (`AND`).
    And { items: Vec<XoRuleMatcher> },
    /// Logical disjunction (`OR`).
    Or { items: Vec<XoRuleMatcher> },
    /// Logical negation (`NOT`).
    Not { item: Box<XoRuleMatcher> },
    /// Call into a named `SUB-RULE` block.
    SubRuleCall { name: String },
    /// Unconditional fallback (`FINAL` / `MATCH`).
    Final,
}

impl XoRuleMatcher {
    /// Returns the execution visibility requirement of this matcher.
    #[must_use]
    pub fn visibility_scope(&self) -> XoVisibilityScope {
        match self {
            Self::ProcessName { .. } | Self::ProcessPath { .. } => XoVisibilityScope::DesktopOnly,
            Self::UserAgent { .. } | Self::UrlRegex { .. } => XoVisibilityScope::MitmOrPlainHttp,
            Self::And { items } | Self::Or { items } => {
                let mut scope = XoVisibilityScope::Always;
                for item in items {
                    match item.visibility_scope() {
                        XoVisibilityScope::MitmOrPlainHttp => {
                            return XoVisibilityScope::MitmOrPlainHttp;
                        }
                        XoVisibilityScope::DesktopOnly => {
                            scope = XoVisibilityScope::DesktopOnly;
                        }
                        XoVisibilityScope::Always => {}
                    }
                }
                scope
            }
            Self::Not { item } => item.visibility_scope(),
            _ => XoVisibilityScope::Always,
        }
    }

    /// Returns `true` if evaluating this matcher may require destination IP resolution.
    #[must_use]
    pub fn requires_ip(&self) -> bool {
        match self {
            Self::IpCidr { .. } | Self::GeoIp { .. } | Self::IpAsn { .. } => true,
            Self::And { items } | Self::Or { items } => items.iter().any(Self::requires_ip),
            Self::Not { item } => item.requires_ip(),
            _ => false,
        }
    }

    /// Returns `true` if this matcher is purely domain-based (eligible for fast domain buckets).
    #[must_use]
    pub const fn is_pure_domain(&self) -> bool {
        matches!(
            self,
            Self::Domain { .. }
                | Self::DomainSuffix { .. }
                | Self::DomainKeyword { .. }
                | Self::DomainWildcard { .. }
                | Self::DomainSetWildcard { .. }
                | Self::DomainRegex { .. }
        )
    }

    /// Returns a canonical uppercase type name for diagnostics and rule hashing.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Domain { .. } => "DOMAIN",
            Self::DomainSuffix { .. } => "DOMAIN-SUFFIX",
            Self::DomainKeyword { .. } => "DOMAIN-KEYWORD",
            Self::DomainWildcard { .. } => "DOMAIN-WILDCARD",
            Self::DomainSetWildcard { .. } => "DOMAIN-SET-WILDCARD",
            Self::DomainRegex { .. } => "DOMAIN-REGEX",
            Self::IpCidr { net } => match net {
                IpNet::V4(_) => "IP-CIDR",
                IpNet::V6(_) => "IP-CIDR6",
            },
            Self::GeoIp { .. } => "GEOIP",
            Self::IpAsn { .. } => "IP-ASN",
            Self::DstPort { .. } => "DST-PORT",
            Self::SrcPort { .. } => "SRC-PORT",
            Self::SrcIpCidr { .. } => "SRC-IP-CIDR",
            Self::Network { .. } => "NETWORK",
            Self::Protocol { .. } => "PROTOCOL",
            Self::ProcessName { .. } => "PROCESS-NAME",
            Self::ProcessPath { .. } => "PROCESS-PATH",
            Self::UserAgent { .. } => "USER-AGENT",
            Self::UrlRegex { .. } => "URL-REGEX",
            Self::And { .. } => "AND",
            Self::Or { .. } => "OR",
            Self::Not { .. } => "NOT",
            Self::SubRuleCall { .. } => "SUB-RULE",
            Self::Final => "FINAL",
        }
    }
}

/// Normalized single routing rule inside `XoProfileIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoRuleIR {
    /// Canonical semantic hash key (excludes target so overrides can match reliably).
    pub key: XoRuleKey,
    /// Normalized matcher AST.
    pub matcher: XoRuleMatcher,
    /// Target action label, group name, node name, or `SUB-RULE` block name.
    pub target: String,
    /// Evaluation modifiers.
    pub modifiers: XoRuleModifiers,
    /// Required observability scope.
    pub visibility_scope: XoVisibilityScope,
    /// Origin dialect or source tag.
    pub origin: XoRuleOrigin,
    /// Optional raw source text stored only in IR / `xo-meta.db` (never in `xo-router`).
    pub raw_text: Option<String>,
    /// Optional human note stored only in IR / `xo-meta.db`.
    pub note: Option<String>,
}

impl XoRuleIR {
    /// Construct a normalized rule computing `key` and `visibility_scope` automatically.
    #[must_use]
    pub fn new(
        matcher: XoRuleMatcher,
        target: impl Into<String>,
        modifiers: XoRuleModifiers,
        origin: XoRuleOrigin,
        raw_text: Option<String>,
    ) -> Self {
        let key = XoRuleKey::from_matcher(&matcher, modifiers.no_resolve);
        let visibility_scope = matcher.visibility_scope();
        Self {
            key,
            matcher,
            target: target.into(),
            modifiers,
            visibility_scope,
            origin,
            raw_text,
            note: None,
        }
    }
}

/// Named `SUB-RULE` evaluation block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoSubRuleBlockIR {
    /// Block name referenced by `XoRuleMatcher::SubRuleCall`.
    pub name: String,
    /// Ordered rules inside this sub-rule block.
    pub rules: Vec<XoRuleIR>,
}
