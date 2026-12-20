//! Subcommand implementations for `xo-cli`.

pub mod check;
pub mod compile;
pub mod diff;
pub mod dns_test;
pub mod echo_diag;
pub mod ja4_check;
pub mod run;
pub mod sim;

use std::fs;
use std::path::Path;

use xo_core::{XoError, XoImportWarning, XoLintIssue, XoProfileIR, XoYamlLimits};
use xo_sub::{parse_clash_yaml, parse_uri_subscription};

/// Auto-detect and load a YAML, URI list, or Base64 subscription file into `XoProfileIR`.
pub fn load_profile_auto(
    path: &Path,
    limits: &XoYamlLimits,
) -> Result<(XoProfileIR, String, Vec<XoLintIssue>, Vec<XoImportWarning>), XoError> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();

    let looks_like_yaml = trimmed.contains("proxies:")
        || trimmed.contains("proxy-groups:")
        || trimmed.contains("rules:")
        || trimmed.contains("sub-rules:")
        || trimmed.contains("rule-providers:");

    if looks_like_yaml {
        let parsed = parse_clash_yaml(&raw, limits)?;
        return Ok((parsed.profile, "yaml".into(), parsed.warnings, Vec::new()));
    }

    let uri_res = parse_uri_subscription(&raw);
    if !uri_res.nodes.is_empty() || !uri_res.warnings.is_empty() {
        let profile = XoProfileIR {
            proxies: uri_res.nodes,
            ..XoProfileIR::default()
        };
        return Ok((profile, "uri".into(), Vec::new(), uri_res.warnings));
    }

    // Fallback to YAML so syntax errors report accurately.
    let parsed = parse_clash_yaml(&raw, limits)?;
    Ok((parsed.profile, "yaml".into(), parsed.warnings, Vec::new()))
}
