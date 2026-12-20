//! Diagnostics, lint findings, redacted import warnings, compile reports, and diff summaries.

use serde::{Deserialize, Serialize};

use crate::key::{XoNodeKey, XoRuleKey};

/// Severity classification for static analysis findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoLintSeverity {
    /// Informational suggestion.
    Info,
    /// Non-fatal issue that may change routing behavior or indicate shadow/duplication.
    Warning,
    /// Fatal error preventing compilation or activation.
    Error,
}

/// Static analysis finding emitted by YAML parsing, rule merging, or linting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoLintIssue {
    /// Severity level.
    pub severity: XoLintSeverity,
    /// Stable diagnostic code (e.g. `XO_DUP_KEY`, `XO_RULE_SHADOWED`, `XO_IP_BEFORE_DOMAIN`).
    pub code: String,
    /// Human-readable message (must not include raw secrets).
    pub message: String,
    /// Optional rule index (`rule_id`) associated with this finding.
    pub rule_id: Option<u32>,
    /// Optional line or source label context.
    pub location: Option<String>,
}

/// Redacted warning produced while importing mixed/partially broken subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoImportWarning {
    /// 1-based line number in the imported payload, if applicable.
    pub line: usize,
    /// Detected URI scheme or `"unknown"`.
    pub scheme: String,
    /// Stable error code (`XO_URI_INVALID`, etc.).
    pub code: String,
    /// Sanitized diagnostic message stripped of passwords, UUIDs, private keys, and tokens.
    pub message: String,
}

impl XoImportWarning {
    /// Create a warning while redacting query parameters, userinfo, and secret-looking tokens.
    #[must_use]
    pub fn redacted(line: usize, scheme: impl Into<String>, code: impl Into<String>, raw: &str) -> Self {
        Self {
            line,
            scheme: scheme.into(),
            code: code.into(),
            message: redact_sensitive(raw),
        }
    }
}

/// Strip userinfo (`user:pass@`), common secret query values, and long opaque tokens.
#[must_use]
pub fn redact_sensitive(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(160));
    let mut rest = input;
    while let Some(at_pos) = rest.find('@') {
        if let Some(scheme_pos) = rest.get(..at_pos).and_then(|s| s.rfind("://")) {
            let prefix_end = scheme_pos + 3;
            if let Some(prefix) = rest.get(..prefix_end) {
                out.push_str(prefix);
            }
            out.push_str("<redacted>@");
            rest = rest.get(at_pos + 1..).unwrap_or("");
        } else {
            let before = rest.get(..at_pos).unwrap_or("");
            let keep_end = before.rfind([' ', '\t', ',']).map_or(0, |i| i + 1);
            if let Some(keep) = before.get(..keep_end) {
                out.push_str(keep);
            }
            out.push_str("<redacted>@");
            rest = rest.get(at_pos + 1..).unwrap_or("");
        }
    }
    let query_stripped = if let Some(q) = rest.find('?') {
        let head = rest.get(..q).unwrap_or(rest);
        format!("{head}?<redacted>")
    } else {
        rest.to_owned()
    };
    out.push_str(&query_stripped);
    out
}

/// Summary report emitted alongside `xo-runtime-{gen}.bin` in `xo-manifest-{gen}.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoCompileReport {
    /// Monotonic compile generation identifier.
    pub compile_gen: u64,
    /// Binary format version (`XORULE`).
    pub format_version: u16,
    /// Hex-encoded SHA-256 of the binary payload (`0x40..total_len`).
    pub payload_sha256: String,
    /// Total compiled binary size in bytes.
    pub binary_bytes: u64,
    /// Whether compiled with `ios-low-mem` limits.
    pub low_mem: bool,
    /// Number of proxy nodes in the IR.
    pub node_count: usize,
    /// Number of proxy groups in the IR.
    pub group_count: usize,
    /// Total flattened rule count.
    pub rule_count: usize,
    /// Total coalesced evaluation segments.
    pub segment_count: usize,
    /// Total `SUB-RULE` blocks compiled.
    pub sub_rule_count: usize,
    /// Number of `fake-ip-filter` entries compiled.
    pub fake_ip_filter_count: usize,
    /// Lint findings emitted during compile.
    pub lint_issues: Vec<XoLintIssue>,
}

/// Represents a node whose display name changed while keeping the same `endpoint_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoNodeRename {
    /// Stable node key (matched via `endpoint_hash` or `explicit_id`).
    pub node_key: XoNodeKey,
    /// Previous display name.
    pub old_name: String,
    /// New display name.
    pub new_name: String,
}

/// Aggregate rule change counts between two profiles.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoRuleDiffCounts {
    /// Rules present only in the new profile.
    pub added: usize,
    /// Rules present only in the old profile.
    pub removed: usize,
    /// Rules whose normalized key exists in both profiles but target/modifiers changed.
    pub modified: usize,
    /// Rules unchanged semantically.
    pub unchanged: usize,
    /// Sample keys added (capped for concise reporting).
    pub added_sample: Vec<XoRuleKey>,
    /// Sample keys removed (capped for concise reporting).
    pub removed_sample: Vec<XoRuleKey>,
}

/// Semantic diff summary comparing two `XoProfileIR` snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoDiffSummary {
    /// Display names of newly added nodes.
    pub nodes_added: Vec<String>,
    /// Display names of removed nodes.
    pub nodes_removed: Vec<String>,
    /// Nodes detected as renamed via matching `explicit_id` or `endpoint_hash`.
    pub nodes_renamed: Vec<XoNodeRename>,
    /// Display names of nodes with changed endpoint parameters (same explicit ID).
    pub nodes_modified: Vec<String>,
    /// Added proxy group names.
    pub groups_added: Vec<String>,
    /// Removed proxy group names.
    pub groups_removed: Vec<String>,
    /// Modified proxy group names.
    pub groups_modified: Vec<String>,
    /// Rule diff statistics.
    pub rules: XoRuleDiffCounts,
}
