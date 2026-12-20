//! Orthogonal policy modes, presets, built-in actions, and platform tags.

use serde::{Deserialize, Serialize};

/// Top-level runtime routing mode (UI: `分流` / `全局` / `直连`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum XoRunMode {
    /// Route traffic through compiled rules (`分流`).
    #[default]
    Rule,
    /// Forward eligible traffic through the global selected group (`全局`).
    Global,
    /// Bypass proxies and connect directly (`直连`).
    Direct,
}

/// Rule compilation preset (UI: `绕过大陆` / `仅限名单` / `订阅原样` / `仅净化`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum XoRulePreset {
    /// Default L0-L8 ladder bypassing private and mainland CN traffic (`绕过大陆`).
    #[default]
    BypassCn,
    /// Only proxy domains/IPs explicitly allowlisted; fallback to direct (`仅限名单`).
    Allowlist,
    /// Preserve upstream rule order with minimal safety guards (`订阅原样`).
    Upstream,
    /// Direct routing plus optional ad/tracker rejection (`仅净化`).
    PurifyOnly,
}

/// Transport tuning preset (UI: `均衡` / `高速` / `隐蔽`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum XoTransportPreset {
    /// Balanced throughput, latency, and anti-censorship profile (`均衡`).
    #[default]
    Balanced,
    /// Higher-throughput profile with optional paced Brutal / streaming XHTTP (`高速`).
    Fast,
    /// Lower-concurrency stealth profile favoring `packet-up` and strict leak control (`隐蔽`).
    Stealth,
}

/// Built-in terminal actions supported by the rule engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum XoBuiltinAction {
    /// Route to default proxy group (`PROXY`).
    Proxy,
    /// Connect directly (`DIRECT`).
    Direct,
    /// Reject connection (`REJECT`).
    Reject,
    /// Silently drop packets/connection (`REJECT-DROP`).
    RejectDrop,
    /// Return synthetic HTTP 200 empty response (`REJECT-200`).
    Reject200,
    /// Return synthetic 1x1 transparent image (`REJECT-IMG`).
    RejectImg,
    /// Return synthetic empty JSON object `{}` (`REJECT-DICT`).
    RejectDict,
    /// Return synthetic empty JSON array `[]` (`REJECT-ARRAY`).
    RejectArray,
}

impl XoBuiltinAction {
    /// Parse a canonical or vendor-alias built-in action string.
    #[must_use]
    pub fn parse_action(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "PROXY" => Some(Self::Proxy),
            "DIRECT" => Some(Self::Direct),
            "REJECT" | "BLOCK" => Some(Self::Reject),
            "REJECT-DROP" => Some(Self::RejectDrop),
            "REJECT-200" | "REJECT-NO-DROP" => Some(Self::Reject200),
            "REJECT-IMG" | "REJECT-TINYGIF" => Some(Self::RejectImg),
            "REJECT-DICT" => Some(Self::RejectDict),
            "REJECT-ARRAY" => Some(Self::RejectArray),
            _ => None,
        }
    }

    /// Returns the canonical uppercase label stored in `xo-meta.db`.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Proxy => "PROXY",
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::RejectDrop => "REJECT-DROP",
            Self::Reject200 => "REJECT-200",
            Self::RejectImg => "REJECT-IMG",
            Self::RejectDict => "REJECT-DICT",
            Self::RejectArray => "REJECT-ARRAY",
        }
    }
}

/// Target execution platform influencing matcher availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum XoPlatform {
    /// Apple iOS (`NEPacketTunnelProvider` extension — no third-party process lookup).
    Ios,
    /// Microsoft Windows desktop (`XoHelperService` can resolve process paths).
    #[default]
    Windows,
    /// Other OS targets (macOS / Linux / Android).
    Other,
}

/// Declares when a rule matcher has observable input context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum XoVisibilityScope {
    /// Evaluable on L3/L4/SNI traffic across platforms.
    #[default]
    Always,
    /// Requires desktop process metadata (`PROCESS-NAME`, `PROCESS-PATH`).
    DesktopOnly,
    /// Requires plaintext HTTP or MITM decryption (`USER-AGENT`, `URL-REGEX`).
    MitmOrPlainHttp,
}
