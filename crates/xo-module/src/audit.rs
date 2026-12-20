//! Structured security audit report surfaced in Kanso's module import review sheet.

use serde::{Deserialize, Serialize};

use crate::ir::{XoDegradedItem, XoModuleIR, XoScriptExecHost};

/// External URL referenced by a module script or remote resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoAuditExternalUrl {
    pub kind: String,
    pub url: String,
    pub owner: String,
}

/// Complete structured safety audit produced before activating any third-party module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoModuleAuditReport {
    pub module_name: String,
    pub affected_hostnames: Vec<String>,
    pub excluded_hostnames: Vec<String>,
    /// `true` when module attempts wildcard-all decryption (`*`, `*.*`, or `^https?://.*`).
    pub has_wildcard_all: bool,
    pub external_urls: Vec<XoAuditExternalUrl>,
    /// Non-traffic scripts stripped out of the extension runtime (`HostAppOnly`).
    pub host_app_only_scripts: Vec<String>,
    /// Dangerous directives blocked outright (e.g. `ca-p12`, `ca-passphrase`).
    pub rejected_directives: Vec<String>,
    pub degraded_items: Vec<XoDegradedItem>,
    pub permission_summary: Vec<String>,
}

/// Build an audit report from a parsed `XoModuleIR`.
#[must_use]
pub fn build_audit_report(module: &XoModuleIR) -> XoModuleAuditReport {
    let mut has_wildcard_all = false;
    for h in &module.mitm.hostnames {
        let norm = h.trim().to_ascii_lowercase();
        if norm == "*" || norm == "*.*" || norm == ".*" || norm == "*:*" {
            has_wildcard_all = true;
        }
    }
    for r in &module.url_rewrites {
        if is_wildcard_all_url_pattern(&r.pattern) {
            has_wildcard_all = true;
        }
    }

    let mut external_urls = Vec::new();
    let mut host_app_only_scripts = Vec::new();
    for s in &module.scripts {
        if s.exec_host == XoScriptExecHost::HostAppOnly {
            host_app_only_scripts.push(s.name.clone());
        }
        if let Some(ref p) = s.script_path
            && is_http_url(p)
        {
            external_urls.push(XoAuditExternalUrl {
                kind: "script".into(),
                url: p.clone(),
                owner: s.name.clone(),
            });
        }
    }
    for m in &module.map_locals {
        if let Some(ref u) = m.remote_url {
            external_urls.push(XoAuditExternalUrl {
                kind: "map-local".into(),
                url: u.clone(),
                owner: m.url_pattern.clone(),
            });
        }
    }

    let mut permission_summary = Vec::new();
    if !module.mitm.hostnames.is_empty() {
        permission_summary.push(format!(
            "请求解密 {} 个域名规则",
            module.mitm.hostnames.len()
        ));
    }
    if !module.body_regex_rewrites.is_empty() || !module.jq_filters.is_empty() {
        permission_summary.push(format!(
            "修改 HTTP 响应/请求体（正则 {} 条，jq {} 条）",
            module.body_regex_rewrites.len(),
            module.jq_filters.len()
        ));
    }
    if !module.scripts.is_empty() {
        let dp = module
            .scripts
            .iter()
            .filter(|s| s.exec_host == XoScriptExecHost::DataPlane)
            .count();
        permission_summary.push(format!(
            "包含 JS 脚本（数据面 {dp} 个，主 App 隔离 {} 个）",
            host_app_only_scripts.len()
        ));
    }
    if has_wildcard_all {
        permission_summary.push("高危：包含通配全量匹配 (*)，须用户二次确认".into());
    }

    XoModuleAuditReport {
        module_name: module.name.clone(),
        affected_hostnames: module.mitm.hostnames.clone(),
        excluded_hostnames: module.mitm.excludes.clone(),
        has_wildcard_all,
        external_urls,
        host_app_only_scripts,
        rejected_directives: module.rejected_directives.clone(),
        degraded_items: module.degraded_items.clone(),
        permission_summary,
    }
}

fn is_http_url(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn is_wildcard_all_url_pattern(pat: &str) -> bool {
    let p = pat.trim();
    p == "*" || p == ".*" || p == "^https?://.*" || p == "^https?://.+$" || p == "^.*"
}
