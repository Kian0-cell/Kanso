//! Request context, resolved targets, skip reasons, and evaluation decisions.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use xo_core::{XoBuiltinAction, XoPlatform};

/// Immutable packet/connection metadata fed into `xo_router::evaluate()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoPacketContext {
    /// Lowercased domain/SNI/Host if available.
    pub host: Option<String>,
    /// Destination IP if already known before evaluation.
    pub dst_ip: Option<IpAddr>,
    /// Destination port.
    pub dst_port: u16,
    /// Optional source IP.
    pub src_ip: Option<IpAddr>,
    /// Optional source port.
    pub src_port: Option<u16>,
    /// Network protocol (`"tcp"` or `"udp"`).
    pub network: String,
    /// Application protocol hint (e.g. `"tls"`, `"http"`, `"quic"`).
    pub protocol: Option<String>,
    /// Target execution platform.
    pub platform: XoPlatform,
    /// Desktop process executable name (never populated on iOS).
    pub process_name: Option<String>,
    /// Desktop process executable full path (never populated on iOS).
    pub process_path: Option<String>,
    /// HTTP User-Agent (populated only when plain HTTP or MITM active).
    pub user_agent: Option<String>,
    /// Full HTTP URL (populated only when plain HTTP or MITM active).
    pub url: Option<String>,
}

impl XoPacketContext {
    /// Convenience constructor for a minimal host/port/TCP context.
    #[must_use]
    pub fn simple(host: impl Into<String>, dst_port: u16) -> Self {
        Self {
            host: Some(host.into().trim_end_matches('.').to_ascii_lowercase()),
            dst_ip: None,
            dst_port,
            src_ip: None,
            src_port: None,
            network: "tcp".into(),
            protocol: None,
            platform: XoPlatform::Windows,
            process_name: None,
            process_path: None,
            user_agent: None,
            url: None,
        }
    }
}

/// Compact runtime-resolved rule target (contains zero raw group strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XoRuleTargetResolved {
    /// Built-in terminal action (`PROXY`, `DIRECT`, `REJECT*`).
    Builtin {
        /// Interned target table index (lookup label in `xo-meta.db`).
        target_id: u32,
        /// Action variant.
        action: XoBuiltinAction,
    },
    /// Named proxy group or node referenced by `target_id` (resolve label in `xo-meta.db`).
    NamedTarget {
        /// Interned target table index.
        target_id: u32,
        /// 8-byte truncated SHA-256 fingerprint of the target label.
        label_hash: [u8; 8],
    },
}

/// Explicit reason a segment/rule was skipped during evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoSkipReason {
    /// Matcher requires desktop process metadata unavailable on this platform.
    UnsupportedPlatform,
    /// Matcher requires plain HTTP or MITM visibility not present on this packet.
    RequiresHttpOrMitm,
    /// GeoIP / ASN database was not attached to `XoCompiledRules`.
    GeoDbNotLoaded,
    /// IP matcher had `no-resolve` set and no IP was known yet.
    NoResolveSkipped,
    /// Lazy DNS lookup failed for this request.
    DnsFailed,
}

/// Final routing decision produced by `evaluate()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoEvalDecision {
    /// Compile generation that produced this decision.
    pub compile_gen: u64,
    /// Matched `rule_id`, or `None` if no rule matched (fallback default).
    pub matched_rule_id: Option<u32>,
    /// Selected resolved target.
    pub target: XoRuleTargetResolved,
    /// Whether DNS resolution was performed lazily during this evaluation.
    pub dns_resolved_ips: Vec<IpAddr>,
    /// Number of times `XoDnsOracle::resolve_ips` was invoked (0 or 1 per request).
    pub dns_queries: usize,
    /// Summary of skipped visibility/platform/geo segments.
    pub skipped_reasons: Vec<XoSkipReason>,
    /// Whether this decision came from a What-If overlay rule.
    pub from_overlay: bool,
}
