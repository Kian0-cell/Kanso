//! Four-layer lossless override merger with three-tier `XoNodeKey` resolution,
//! 6 named rule lanes, and `Applied` / `Shadowed` / `Orphaned` / `Ambiguous` status tracking.

use std::collections::BTreeMap;

use regex_lite::Regex;
use xo_core::{
    XoApplyStatus, XoNodeKey, XoOverrideAction, XoOverrideOp, XoProfileIR, XoProxyGroupIR,
    XoProxyNodeIR, XoRuleIR, XoRuleLane, XoRuleMatcher, XoSecuritySpec,
};

/// A flattened routing rule assigned a monotonic `rule_id` (`0` = highest priority).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoMergedRule {
    /// Zero-based priority index inside the compiled table.
    pub rule_id: u32,
    /// Lane this rule originated from.
    pub lane: XoRuleLane,
    /// Normalized rule IR.
    pub rule: XoRuleIR,
}

/// An override operation paired with its computed application status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoTrackedOverrideOp {
    /// Original operation metadata and payload.
    pub op: XoOverrideOp,
    /// Observed application outcome.
    pub status: XoApplyStatus,
}

/// Output of applying ordered `XoOverrideOp` layers to a base `XoProfileIR`.
#[derive(Debug, Clone)]
pub struct XoMergeResult {
    /// Merged profile IR (with updated nodes, groups, `fake-ip-filter`, and flattened rules).
    pub profile: XoProfileIR,
    /// Flattened rules ordered by priority (`rule_id = 0, 1, ...`).
    pub merged_rules: Vec<XoMergedRule>,
    /// Tracking table for every supplied override operation.
    pub tracked_ops: Vec<XoTrackedOverrideOp>,
}

/// Merge layered overrides onto a base profile deterministically.
///
/// Operations are executed in ascending `(layer, original_index)` order so
/// `DeviceLocalPolicy` overrides `ProfileOverride` which overrides `GlobalOverride`.
#[must_use]
pub fn merge_overrides(base: &XoProfileIR, ops: &[XoOverrideOp]) -> XoMergeResult {
    let mut profile = base.clone();

    // Initialize 6 named rule lanes.
    let mut lanes: [Vec<XoRuleIR>; 6] = [
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ];

    for r in &profile.rules {
        let lane_idx = if matches!(r.matcher, XoRuleMatcher::Final) {
            XoRuleLane::FinalFallback as usize
        } else {
            XoRuleLane::UpstreamBase as usize
        };
        if let Some(bucket) = lanes.get_mut(lane_idx) {
            bucket.push(r.clone());
        }
    }

    let mut ordered_indices: Vec<usize> = (0..ops.len()).collect();
    ordered_indices.sort_by_key(|&i| (ops.get(i).map(|o| o.layer), i));

    let mut tracked_ops = Vec::with_capacity(ops.len());
    for idx in ordered_indices {
        let Some(op) = ops.get(idx) else {
            continue;
        };
        if !op.enabled {
            tracked_ops.push(XoTrackedOverrideOp {
                op: op.clone(),
                status: XoApplyStatus::Orphaned {
                    reason: "operation disabled".into(),
                },
            });
            continue;
        }

        let status = match &op.action {
            XoOverrideAction::AddRule { lane, rule } => {
                if let Some(bucket) = lanes.get_mut(*lane as usize) {
                    bucket.push(rule.clone());
                }
                XoApplyStatus::Applied
            }
            XoOverrideAction::InsertRelative {
                anchor,
                before,
                rule,
            } => {
                let mut inserted = false;
                for bucket in &mut lanes {
                    if let Some(pos) = bucket.iter().position(|r| &r.key == anchor) {
                        let insert_at = if *before { pos } else { pos + 1 };
                        bucket.insert(insert_at, rule.clone());
                        inserted = true;
                        break;
                    }
                }
                if inserted {
                    XoApplyStatus::Applied
                } else {
                    XoApplyStatus::Orphaned {
                        reason: format!("anchor rule key {anchor} not found"),
                    }
                }
            }
            XoOverrideAction::DisableRule { rule_key } => {
                let mut removed = 0usize;
                for bucket in &mut lanes {
                    let before_len = bucket.len();
                    bucket.retain(|r| &r.key != rule_key);
                    removed += before_len.saturating_sub(bucket.len());
                }
                if removed > 0 {
                    XoApplyStatus::Applied
                } else {
                    XoApplyStatus::Orphaned {
                        reason: format!("rule key {rule_key} not found to disable"),
                    }
                }
            }
            XoOverrideAction::RedirectRule {
                rule_key,
                new_target,
            } => {
                let mut hit = false;
                for bucket in &mut lanes {
                    for r in bucket.iter_mut() {
                        if &r.key == rule_key {
                            r.target = new_target.clone();
                            hit = true;
                        }
                    }
                }
                if hit {
                    XoApplyStatus::Applied
                } else {
                    XoApplyStatus::Orphaned {
                        reason: format!("rule key {rule_key} not found to redirect"),
                    }
                }
            }
            XoOverrideAction::UpsertGroup {
                group,
                kind,
                members,
                test_url,
                interval_secs,
                override_strategy,
            } => {
                let new_group = XoProxyGroupIR {
                    key: group.clone(),
                    kind: *kind,
                    members: members.clone(),
                    test_url: test_url.clone(),
                    interval_secs: *interval_secs,
                    override_strategy: *override_strategy,
                };
                if let Some(existing) = profile.proxy_groups.iter_mut().find(|g| &g.key == group) {
                    *existing = new_group;
                } else {
                    profile.proxy_groups.push(new_group);
                }
                XoApplyStatus::Applied
            }
            XoOverrideAction::PatchGroupMembers {
                group,
                include_regex,
                exclude_regex,
                pin_first,
                override_strategy,
            } => {
                if let Some(existing) = profile.proxy_groups.iter_mut().find(|g| &g.key == group) {
                    let inc = include_regex.as_deref().and_then(|p| Regex::new(p).ok());
                    let exc = exclude_regex.as_deref().and_then(|p| Regex::new(p).ok());
                    let mut members: Vec<String> = existing
                        .members
                        .iter()
                        .filter(|m| {
                            let ok_inc = inc.as_ref().is_none_or(|re| re.is_match(m));
                            let ok_exc = exc.as_ref().is_none_or(|re| !re.is_match(m));
                            ok_inc && ok_exc
                        })
                        .cloned()
                        .collect();
                    let mut pinned = Vec::new();
                    for p in pin_first {
                        members.retain(|m| m != p);
                        pinned.push(p.clone());
                    }
                    pinned.extend(members);
                    existing.members = pinned;
                    if let Some(strat) = override_strategy {
                        existing.override_strategy = *strat;
                    }
                    XoApplyStatus::Applied
                } else {
                    XoApplyStatus::Orphaned {
                        reason: format!("group '{group}' not found"),
                    }
                }
            }
            XoOverrideAction::PatchNodeParam { node_key, params } => {
                match resolve_node_index(&profile.proxies, node_key) {
                    NodeMatch::Unique(i) => {
                        if let Some(node) = profile.proxies.get_mut(i) {
                            apply_node_params(node, params);
                        }
                        XoApplyStatus::Applied
                    }
                    NodeMatch::Missing => XoApplyStatus::Orphaned {
                        reason: format!(
                            "node anchor '{}' ({}) not found",
                            node_key.normalized_name,
                            node_key.endpoint_hash_hex()
                        ),
                    },
                    NodeMatch::Ambiguous(candidates) => XoApplyStatus::Ambiguous {
                        candidate_node_keys: candidates,
                    },
                }
            }
            XoOverrideAction::AddFakeIpFilter { patterns } => {
                for p in patterns {
                    if !profile.dns.fake_ip_filter.contains(p) {
                        profile.dns.fake_ip_filter.push(p.clone());
                    }
                }
                XoApplyStatus::Applied
            }
        };

        tracked_ops.push(XoTrackedOverrideOp {
            op: op.clone(),
            status,
        });
    }

    // Flatten the 6 lanes in strict order `0..=5` and assign sequential `rule_id`.
    let all_lanes = [
        XoRuleLane::EmergencyTop,
        XoRuleLane::GlobalPrepend,
        XoRuleLane::ProfilePrepend,
        XoRuleLane::UpstreamBase,
        XoRuleLane::PreMatchAppend,
        XoRuleLane::FinalFallback,
    ];

    let mut merged_rules = Vec::new();
    let mut flat_ir = Vec::new();
    let mut next_id: u32 = 0;

    for lane in all_lanes {
        if let Some(bucket) = lanes.get(lane as usize) {
            for r in bucket {
                merged_rules.push(XoMergedRule {
                    rule_id: next_id,
                    lane,
                    rule: r.clone(),
                });
                flat_ir.push(r.clone());
                next_id = next_id.saturating_add(1);
            }
        }
    }

    profile.rules = flat_ir;
    XoMergeResult {
        profile,
        merged_rules,
        tracked_ops,
    }
}

enum NodeMatch {
    Unique(usize),
    Missing,
    Ambiguous(Vec<XoNodeKey>),
}

/// Three-tier stable anchor resolution: `explicit_id` -> `endpoint_hash` -> `normalized_name`.
fn resolve_node_index(nodes: &[XoProxyNodeIR], target: &XoNodeKey) -> NodeMatch {
    // Tier 1: explicit permanent ID
    if let Some(id) = target.explicit_id.as_deref() {
        let hits: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.key.explicit_id.as_deref() == Some(id))
            .map(|(i, _)| i)
            .collect();
        if let [only] = hits.as_slice() {
            return NodeMatch::Unique(*only);
        }
        if hits.len() > 1 {
            return NodeMatch::Ambiguous(
                hits.iter()
                    .filter_map(|&i| nodes.get(i).map(|n| n.key.clone()))
                    .collect(),
            );
        }
    }

    // Tier 2: endpoint hash (survives display name renames!)
    if target.endpoint_hash != [0u8; 32] {
        let hits: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.key.endpoint_hash == target.endpoint_hash)
            .map(|(i, _)| i)
            .collect();
        if let [only] = hits.as_slice() {
            return NodeMatch::Unique(*only);
        }
        if hits.len() > 1 {
            return NodeMatch::Ambiguous(
                hits.iter()
                    .filter_map(|&i| nodes.get(i).map(|n| n.key.clone()))
                    .collect(),
            );
        }
    }

    // Tier 3: weak normalized display name match
    if !target.normalized_name.is_empty() {
        let hits: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.key.normalized_name == target.normalized_name)
            .map(|(i, _)| i)
            .collect();
        if let [only] = hits.as_slice() {
            return NodeMatch::Unique(*only);
        }
        if hits.len() > 1 {
            return NodeMatch::Ambiguous(
                hits.iter()
                    .filter_map(|&i| nodes.get(i).map(|n| n.key.clone()))
                    .collect(),
            );
        }
    }

    NodeMatch::Missing
}

fn apply_node_params(node: &mut XoProxyNodeIR, params: &BTreeMap<String, String>) {
    for (k, v) in params {
        match k.to_ascii_lowercase().as_str() {
            "sni" | "servername" => match &mut node.spec.security {
                XoSecuritySpec::Tls { sni, .. } => *sni = Some(v.clone()),
                XoSecuritySpec::Reality { sni, .. } => *sni = v.clone(),
                _ => {}
            },
            "fingerprint" | "fp" | "client-fingerprint" => match &mut node.spec.security {
                XoSecuritySpec::Tls { fingerprint, .. }
                | XoSecuritySpec::Reality { fingerprint, .. } => *fingerprint = Some(v.clone()),
                _ => {}
            },
            "skip-cert-verify" => {
                if let XoSecuritySpec::Tls {
                    skip_cert_verify, ..
                } = &mut node.spec.security
                {
                    *skip_cert_verify = v == "1" || v.eq_ignore_ascii_case("true");
                }
            }
            "dialer-proxy" => {
                node.dialer_proxy = if v.is_empty() { None } else { Some(v.clone()) };
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use xo_core::{XoOverrideLayer, XoProtocolSpec, XoProxySpec, XoRuleKey, XoTransportSpec};

    fn sample_node(name: &str, host: &str, port: u16) -> XoProxyNodeIR {
        let spec = XoProxySpec {
            protocol: XoProtocolSpec::Trojan {
                password: "pw".into(),
                udp: true,
            },
            security: XoSecuritySpec::Tls {
                sni: Some("old.example.com".into()),
                alpn: vec![],
                fingerprint: None,
                skip_cert_verify: false,
                ech_config: None,
                pin_sha256: None,
            },
            transport: XoTransportSpec::Tcp,
        };
        let key = XoNodeKey::compute(None, host, port, &spec, name);
        XoProxyNodeIR {
            name: name.into(),
            key,
            server: host.into(),
            port,
            spec,
            dialer_proxy: None,
        }
    }

    #[test]
    fn renamed_node_still_matches_patch_via_endpoint_hash_and_missing_anchor_is_orphaned() {
        let old_node = sample_node("🇺🇸 US-01 [1.5x]", "edge.example.com", 443);
        let renamed_node = sample_node("US-New-Display 2x", "edge.example.com", 443);
        let profile = XoProfileIR {
            proxies: vec![renamed_node],
            ..XoProfileIR::default()
        };

        let mut params = BTreeMap::new();
        params.insert("sni".into(), "new.example.com".into());

        let ops = vec![
            XoOverrideOp {
                id: "patch-1".into(),
                layer: XoOverrideLayer::ProfileOverride,
                enabled: true,
                note: None,
                action: XoOverrideAction::PatchNodeParam {
                    node_key: old_node.key,
                    params,
                },
            },
            XoOverrideOp {
                id: "orphan-1".into(),
                layer: XoOverrideLayer::GlobalOverride,
                enabled: true,
                note: None,
                action: XoOverrideAction::DisableRule {
                    rule_key: XoRuleKey([9u8; 32]),
                },
            },
        ];

        let res = merge_overrides(&profile, &ops);
        assert!(res
            .tracked_ops
            .iter()
            .any(|t| t.op.id == "patch-1" && t.status == XoApplyStatus::Applied));
        assert!(res.tracked_ops.iter().any(|t| t.op.id == "orphan-1"
            && matches!(t.status, XoApplyStatus::Orphaned { .. })));

        match &res.profile.proxies[0].spec.security {
            XoSecuritySpec::Tls { sni, .. } => assert_eq!(sni.as_deref(), Some("new.example.com")),
            other => panic!("unexpected security {other:?}"),
        }
    }
}
