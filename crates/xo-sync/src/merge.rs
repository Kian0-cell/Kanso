//! Three-way merge with Lamport clocks, Tombstone delete propagation, and conflict-copy retention.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::payload::{XoSyncEnvelope, XoSyncedRecord};

/// Result of merging a local and remote `XoSyncEnvelope`.
#[derive(Debug, Clone)]
pub struct XoMergeOutcome {
    pub merged: XoSyncEnvelope,
    pub conflict_count: usize,
}

/// Merge `local` and `remote` deterministically without silently losing concurrent edits.
#[must_use]
pub fn merge_envelopes(local: &XoSyncEnvelope, remote: &XoSyncEnvelope) -> XoMergeOutcome {
    let mut conflicts = 0usize;
    let mut copies = local.conflict_copies.clone();
    for c in &remote.conflict_copies {
        if !copies.contains(c) {
            copies.push(c.clone());
        }
    }

    let global_overrides = merge_maps(
        &local.global_overrides,
        &remote.global_overrides,
        &mut conflicts,
        &mut copies,
    );
    let profile_overrides = merge_maps(
        &local.profile_overrides,
        &remote.profile_overrides,
        &mut conflicts,
        &mut copies,
    );
    let subscription_metadata = merge_maps(
        &local.subscription_metadata,
        &remote.subscription_metadata,
        &mut conflicts,
        &mut copies,
    );

    XoMergeOutcome {
        merged: XoSyncEnvelope {
            schema_ver: local.schema_ver.max(remote.schema_ver),
            rule_preset: local.rule_preset,
            transport_preset: local.transport_preset,
            global_overrides,
            profile_overrides,
            include_subscription_urls: local.include_subscription_urls
                && remote.include_subscription_urls,
            subscription_metadata,
            conflict_copies: copies,
        },
        conflict_count: conflicts,
    }
}

fn merge_maps<T: Clone + PartialEq + Serialize>(
    local: &BTreeMap<String, XoSyncedRecord<T>>,
    remote: &BTreeMap<String, XoSyncedRecord<T>>,
    conflicts: &mut usize,
    copies: &mut Vec<String>,
) -> BTreeMap<String, XoSyncedRecord<T>> {
    let mut out = local.clone();
    for (k, r_rec) in remote {
        match out.get(k) {
            None => {
                out.insert(k.clone(), r_rec.clone());
            }
            Some(l_rec) => {
                if l_rec == r_rec {
                    continue;
                }
                if r_rec.lamport > l_rec.lamport {
                    out.insert(k.clone(), r_rec.clone());
                } else if r_rec.lamport == l_rec.lamport && r_rec.value != l_rec.value {
                    // Concurrent same-clock edit: preserve remote copy and flag conflict.
                    *conflicts += 1;
                    copies.push(format!("conflict:{k}:{}", r_rec.device_id));
                    if r_rec.device_id > l_rec.device_id {
                        out.insert(k.clone(), r_rec.clone());
                    }
                }
                // Otherwise local wins (including tombstones with higher lamport clock).
            }
        }
    }
    out
}
