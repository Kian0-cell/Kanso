//! `xo-cli check <config-path>`

use std::path::Path;

use serde::Serialize;
use xo_core::{XoError, XoImportWarning, XoLintIssue, XoYamlLimits};
use xo_sub::{lint_profile, merge_overrides};

use super::load_profile_auto;

#[derive(Debug, Serialize)]
struct CheckOutput {
    ok: bool,
    format: String,
    node_count: usize,
    group_count: usize,
    rule_count: usize,
    sub_rule_count: usize,
    yaml_warnings: Vec<XoLintIssue>,
    import_warnings: Vec<XoImportWarning>,
    lint_issues: Vec<XoLintIssue>,
}

pub fn run(path: &Path, json_out: bool) -> Result<(), XoError> {
    let (profile, format, yaml_warnings, import_warnings) =
        load_profile_auto(path, &XoYamlLimits::default())?;
    let merged = merge_overrides(&profile, &[]);
    let lint_issues = lint_profile(&merged)?;

    let out = CheckOutput {
        ok: true,
        format,
        node_count: profile.proxies.len(),
        group_count: profile.proxy_groups.len(),
        rule_count: profile.rules.len(),
        sub_rule_count: profile.sub_rules.len(),
        yaml_warnings,
        import_warnings,
        lint_issues,
    };

    if json_out {
        let s = serde_json::to_string_pretty(&out)
            .map_err(|e| XoError::Io(format!("json encode: {e}")))?;
        println!("{s}");
    } else {
        println!(
            "OK [{}] nodes={} groups={} rules={} sub_rules={} warnings={} lint={}",
            out.format,
            out.node_count,
            out.group_count,
            out.rule_count,
            out.sub_rule_count,
            out.yaml_warnings.len() + out.import_warnings.len(),
            out.lint_issues.len()
        );
        for w in &out.import_warnings {
            println!("  [WARN line={} {}] {}", w.line, w.scheme, w.message);
        }
        for i in &out.lint_issues {
            println!("  [{:?} {}] {}", i.severity, i.code, i.message);
        }
    }
    Ok(())
}
