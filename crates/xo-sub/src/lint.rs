//! Static linter checking `SUB-RULE` cycles/depth, rule shadowing, and
//! IP-before-Domain rules lacking `no-resolve`.

use std::collections::{BTreeMap, HashSet};

use xo_core::{SUB_RULE_MAX_DEPTH, XoError, XoLintIssue, XoLintSeverity, XoRuleMatcher};

use crate::merge::XoMergeResult;

/// Run static safety and hygiene checks on a merged profile.
///
/// Returns `Err(XoError::RuleCycle)` if a `SUB-RULE` cycle or excessive nesting
/// depth is detected; otherwise returns non-fatal warnings/infos.
pub fn lint_profile(merged: &XoMergeResult) -> Result<Vec<XoLintIssue>, XoError> {
    check_sub_rule_cycles(&merged.profile.sub_rules, SUB_RULE_MAX_DEPTH)?;

    let mut issues = Vec::new();
    let mut seen_exact: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let mut seen_suffix: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let mut seen_ip_trigger = false;

    for mr in &merged.merged_rules {
        let r = &mr.rule;
        // 1. Track IP-before-Domain trigger (IP matcher without `no-resolve`)
        if r.matcher.requires_ip() && !r.modifiers.no_resolve {
            seen_ip_trigger = true;
            issues.push(XoLintIssue {
                severity: XoLintSeverity::Info,
                code: "XO_IP_TRIGGERS_DNS".into(),
                message: format!(
                    "rule_id={} ({}) may trigger DNS resolution (missing no-resolve)",
                    mr.rule_id,
                    r.matcher.type_name()
                ),
                rule_id: Some(mr.rule_id),
                location: None,
            });
        } else if seen_ip_trigger && r.matcher.is_pure_domain() {
            issues.push(XoLintIssue {
                severity: XoLintSeverity::Warning,
                code: "XO_IP_BEFORE_DOMAIN".into(),
                message: format!(
                    "rule_id={} ({}) follows an IP rule without no-resolve",
                    mr.rule_id,
                    r.matcher.type_name()
                ),
                rule_id: Some(mr.rule_id),
                location: None,
            });
        }

        // 2. Static shadowing detection for exact/suffix domains
        match &r.matcher {
            XoRuleMatcher::Domain { value } => {
                if let Some((by_id, by_target)) = seen_exact.get(value) {
                    issues.push(XoLintIssue {
                        severity: XoLintSeverity::Warning,
                        code: "XO_RULE_SHADOWED".into(),
                        message: format!(
                            "DOMAIN,{value} shadowed by earlier rule_id={by_id} ({by_target})"
                        ),
                        rule_id: Some(mr.rule_id),
                        location: None,
                    });
                } else if let Some((by_id, by_target)) = find_shadowing_suffix(value, &seen_suffix) {
                    issues.push(XoLintIssue {
                        severity: XoLintSeverity::Warning,
                        code: "XO_RULE_SHADOWED".into(),
                        message: format!(
                            "DOMAIN,{value} shadowed by earlier DOMAIN-SUFFIX at rule_id={by_id} ({by_target})"
                        ),
                        rule_id: Some(mr.rule_id),
                        location: None,
                    });
                }
                seen_exact
                    .entry(value.clone())
                    .or_insert((mr.rule_id, r.target.clone()));
            }
            XoRuleMatcher::DomainSuffix { value } => {
                if let Some((by_id, by_target)) = find_shadowing_suffix(value, &seen_suffix) {
                    issues.push(XoLintIssue {
                        severity: XoLintSeverity::Warning,
                        code: "XO_RULE_SHADOWED".into(),
                        message: format!(
                            "DOMAIN-SUFFIX,{value} shadowed by earlier DOMAIN-SUFFIX at rule_id={by_id} ({by_target})"
                        ),
                        rule_id: Some(mr.rule_id),
                        location: None,
                    });
                }
                seen_suffix
                    .entry(value.clone())
                    .or_insert((mr.rule_id, r.target.clone()));
            }
            _ => {}
        }

        // 3. Warn on missing SUB-RULE references
        if let XoRuleMatcher::SubRuleCall { name } = &r.matcher
            && !merged.profile.sub_rules.contains_key(name)
        {
            issues.push(XoLintIssue {
                severity: XoLintSeverity::Warning,
                code: "XO_SUB_RULE_MISSING".into(),
                message: format!("SUB-RULE '{name}' referenced at rule_id={} does not exist", mr.rule_id),
                rule_id: Some(mr.rule_id),
                location: None,
            });
        }
    }

    Ok(issues)
}

fn find_shadowing_suffix<'a>(
    domain: &str,
    seen_suffix: &'a BTreeMap<String, (u32, String)>,
) -> Option<&'a (u32, String)> {
    let mut current = domain;
    loop {
        if let Some(hit) = seen_suffix.get(current) {
            return Some(hit);
        }
        if let Some((_, rest)) = current.split_once('.') {
            current = rest;
        } else {
            return None;
        }
    }
}

/// Three-color DFS (`0` = unvisited, `1` = visiting, `2` = done) checking cycles & max depth.
fn check_sub_rule_cycles(
    sub_rules: &BTreeMap<String, xo_core::XoSubRuleBlockIR>,
    max_depth: usize,
) -> Result<(), XoError> {
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    for name in sub_rules.keys() {
        let k = name.as_str();
        if color.get(k).copied().unwrap_or(0) == 0 {
            dfs_sub_rule(k, sub_rules, &mut color, &mut stack, 0, max_depth)?;
        }
    }
    Ok(())
}

fn dfs_sub_rule<'a>(
    node: &'a str,
    sub_rules: &'a BTreeMap<String, xo_core::XoSubRuleBlockIR>,
    color: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    depth: usize,
    max_depth: usize,
) -> Result<(), XoError> {
    if depth > max_depth {
        return Err(XoError::RuleCycle(format!(
            "SUB-RULE depth limit ({max_depth}) exceeded at '{node}'"
        )));
    }
    color.insert(node, 1);
    stack.push(node);

    let mut targets = HashSet::new();
    if let Some(block) = sub_rules.get(node) {
        for rule in &block.rules {
            collect_sub_rule_calls(&rule.matcher, &mut targets);
        }
    }

    for target in targets {
        if let Some((target_key, _)) = sub_rules.get_key_value(target.as_str()) {
            let tk = target_key.as_str();
            match color.get(tk).copied().unwrap_or(0) {
                1 => {
                    return Err(XoError::RuleCycle(format!(
                        "cycle detected: {} -> {tk}",
                        stack.join(" -> ")
                    )));
                }
                0 => dfs_sub_rule(tk, sub_rules, color, stack, depth + 1, max_depth)?,
                _ => {}
            }
        }
    }

    stack.pop();
    color.insert(node, 2);
    Ok(())
}

fn collect_sub_rule_calls(matcher: &XoRuleMatcher, out: &mut HashSet<String>) {
    match matcher {
        XoRuleMatcher::SubRuleCall { name } => {
            out.insert(name.clone());
        }
        XoRuleMatcher::And { items } | XoRuleMatcher::Or { items } => {
            for item in items {
                collect_sub_rule_calls(item, out);
            }
        }
        XoRuleMatcher::Not { item } => collect_sub_rule_calls(item, out),
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::merge::merge_overrides;
    use crate::rule_parse::parse_rule_line;
    use xo_core::{XoProfileIR, XoSubRuleBlockIR};

    #[test]
    fn detects_sub_rule_cycle_and_static_shadowing() {
        let mut profile = XoProfileIR::default();
        profile.sub_rules.insert(
            "A".into(),
            XoSubRuleBlockIR {
                name: "A".into(),
                rules: vec![parse_rule_line("SUB-RULE,B,B").unwrap()],
            },
        );
        profile.sub_rules.insert(
            "B".into(),
            XoSubRuleBlockIR {
                name: "B".into(),
                rules: vec![parse_rule_line("SUB-RULE,A,A").unwrap()],
            },
        );
        let merged = merge_overrides(&profile, &[]);
        let err = lint_profile(&merged).unwrap_err();
        assert_eq!(err.code(), "XO_RULE_CYCLE");

        // Static shadowing
        let mut p2 = XoProfileIR::default();
        p2.rules.push(parse_rule_line("DOMAIN-SUFFIX,google.com,PROXY").unwrap());
        p2.rules.push(parse_rule_line("DOMAIN,mail.google.com,DIRECT").unwrap());
        p2.rules.push(parse_rule_line("IP-CIDR,1.1.1.0/24,PROXY").unwrap());
        p2.rules.push(parse_rule_line("DOMAIN,example.com,DIRECT").unwrap());
        let m2 = merge_overrides(&p2, &[]);
        let issues = lint_profile(&m2).unwrap();
        assert!(issues.iter().any(|i| i.code == "XO_RULE_SHADOWED"));
        assert!(issues.iter().any(|i| i.code == "XO_IP_BEFORE_DOMAIN"));
    }
}
