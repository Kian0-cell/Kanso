//! Semantic diff comparing two `XoProfileIR` instances.
//!
//! Recognizes renamed nodes via matching `explicit_id` or `endpoint_hash`
//! rather than naively treating them as remove+add pairs.

use std::collections::BTreeMap;

use xo_core::{XoDiffSummary, XoNodeRename, XoProfileIR, XoRuleDiffCounts};

const DIFF_SAMPLE_CAP: usize = 16;

/// Compute a semantic diff between `old` and `new` profiles.
#[must_use]
pub fn diff_profiles(old: &XoProfileIR, new: &XoProfileIR) -> XoDiffSummary {
    let mut summary = XoDiffSummary::default();

    // Node diff via `endpoint_hash` (and `explicit_id` when present)
    let mut old_by_hash: BTreeMap<[u8; 32], &xo_core::XoProxyNodeIR> = BTreeMap::new();
    let mut old_by_id: BTreeMap<&str, &xo_core::XoProxyNodeIR> = BTreeMap::new();
    for n in &old.proxies {
        old_by_hash.insert(n.key.endpoint_hash, n);
        if let Some(id) = n.key.explicit_id.as_deref() {
            old_by_id.insert(id, n);
        }
    }

    let mut matched_old_hashes: std::collections::BTreeSet<[u8; 32]> =
        std::collections::BTreeSet::new();

    for nn in &new.proxies {
        if let Some(on) = old_by_hash.get(&nn.key.endpoint_hash) {
            matched_old_hashes.insert(on.key.endpoint_hash);
            if on.name != nn.name {
                summary.nodes_renamed.push(XoNodeRename {
                    node_key: nn.key.clone(),
                    old_name: on.name.clone(),
                    new_name: nn.name.clone(),
                });
            }
        } else if let Some(id) = nn.key.explicit_id.as_deref() {
            if let Some(on) = old_by_id.get(id) {
                matched_old_hashes.insert(on.key.endpoint_hash);
                summary.nodes_modified.push(nn.name.clone());
            } else {
                summary.nodes_added.push(nn.name.clone());
            }
        } else {
            summary.nodes_added.push(nn.name.clone());
        }
    }

    for on in &old.proxies {
        if !matched_old_hashes.contains(&on.key.endpoint_hash) {
            summary.nodes_removed.push(on.name.clone());
        }
    }

    // Group diff
    let old_groups: BTreeMap<&str, &xo_core::XoProxyGroupIR> = old
        .proxy_groups
        .iter()
        .map(|g| (g.key.0.as_str(), g))
        .collect();
    let new_groups: BTreeMap<&str, &xo_core::XoProxyGroupIR> = new
        .proxy_groups
        .iter()
        .map(|g| (g.key.0.as_str(), g))
        .collect();

    for (name, ng) in &new_groups {
        match old_groups.get(name) {
            None => summary.groups_added.push((*name).to_owned()),
            Some(og) if *og != *ng => summary.groups_modified.push((*name).to_owned()),
            Some(_) => {}
        }
    }
    for name in old_groups.keys() {
        if !new_groups.contains_key(name) {
            summary.groups_removed.push((*name).to_owned());
        }
    }

    // Rule diff by canonical `XoRuleKey`
    let old_rules: BTreeMap<xo_core::XoRuleKey, &str> =
        old.rules.iter().map(|r| (r.key, r.target.as_str())).collect();
    let new_rules: BTreeMap<xo_core::XoRuleKey, &str> =
        new.rules.iter().map(|r| (r.key, r.target.as_str())).collect();

    let mut counts = XoRuleDiffCounts::default();
    for (k, nt) in &new_rules {
        match old_rules.get(k) {
            None => {
                counts.added += 1;
                if counts.added_sample.len() < DIFF_SAMPLE_CAP {
                    counts.added_sample.push(*k);
                }
            }
            Some(ot) if ot != nt => counts.modified += 1,
            Some(_) => counts.unchanged += 1,
        }
    }
    for k in old_rules.keys() {
        if !new_rules.contains_key(k) {
            counts.removed += 1;
            if counts.removed_sample.len() < DIFF_SAMPLE_CAP {
                counts.removed_sample.push(*k);
            }
        }
    }
    summary.rules = counts;

    summary
}
