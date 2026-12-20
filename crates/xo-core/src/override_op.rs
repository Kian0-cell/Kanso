//! Four-layer lossless override model, six named rule lanes, and apply status tracking.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::key::{XoGroupKey, XoNodeKey, XoRuleKey};
use crate::profile::XoProxyGroupKind;
use crate::rule::XoRuleIR;

/// Four override layers ordered from lowest to highest precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoOverrideLayer {
    /// Read-only upstream subscription profile.
    BaseProfile = 0,
    /// User-global override synced via E2EE.
    GlobalOverride = 1,
    /// Per-profile override synced via E2EE.
    ProfileOverride = 2,
    /// Device-local policy (never synced across devices).
    DeviceLocalPolicy = 3,
}

impl XoOverrideLayer {
    /// Returns `false` unconditionally for `DeviceLocalPolicy`.
    #[must_use]
    pub const fn is_syncable(self) -> bool {
        !matches!(self, Self::DeviceLocalPolicy)
    }
}

/// Six named evaluation lanes ordered strictly `0..=5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoRuleLane {
    /// Emergency top-of-table overrides (highest priority).
    EmergencyTop = 0,
    /// Global prepended rules.
    GlobalPrepend = 1,
    /// Profile-specific prepended rules.
    ProfilePrepend = 2,
    /// Base upstream rules.
    UpstreamBase = 3,
    /// Rules appended immediately before `FINAL`/`MATCH`.
    PreMatchAppend = 4,
    /// Terminal fallback (`FINAL`/`MATCH`).
    FinalFallback = 5,
}

/// Group override failure handling strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoGroupOverrideStrategy {
    /// Default fallback behavior when preferred member disappears.
    #[default]
    Standard,
    /// Stick to pinned member(s); fail closed (reject) instead of silently leaking.
    StickyFailClosed,
}

/// Override operation outcome tracked per `XoOverrideOp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum XoApplyStatus {
    /// Operation took effect cleanly.
    Applied,
    /// Operation applied, but an earlier rule shadows it statically.
    Shadowed {
        /// Human label of the shadowing rule.
        by_label: String,
        /// `rule_id` of the shadowing rule.
        by_rule_id: u32,
    },
    /// Target anchor was missing; operation was preserved instead of silently dropped.
    Orphaned {
        /// Reason the anchor could not be resolved.
        reason: String,
    },
    /// Tier-3 normalized name matched multiple nodes.
    Ambiguous {
        /// Candidate node keys that matched the weak anchor.
        candidate_node_keys: Vec<XoNodeKey>,
    },
}

/// Typed mutation action executed during override merging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum XoOverrideAction {
    /// Append a rule into the specified named lane.
    AddRule {
        /// Target lane.
        lane: XoRuleLane,
        /// Normalized rule to add.
        rule: XoRuleIR,
    },
    /// Insert a rule before or after an anchored rule key.
    InsertRelative {
        /// Anchor rule key.
        anchor: XoRuleKey,
        /// `true` to insert before the anchor, `false` to insert after.
        before: bool,
        /// Rule to insert.
        rule: XoRuleIR,
    },
    /// Disable a rule matching `rule_key`.
    DisableRule {
        /// Canonical rule key to disable.
        rule_key: XoRuleKey,
    },
    /// Redirect a rule's target action/group.
    RedirectRule {
        /// Canonical rule key to redirect.
        rule_key: XoRuleKey,
        /// New target label.
        new_target: String,
    },
    /// Create or replace a proxy group definition.
    UpsertGroup {
        /// Group key.
        group: XoGroupKey,
        /// Group kind.
        kind: XoProxyGroupKind,
        /// Explicit member list.
        members: Vec<String>,
        /// Optional health-check URL.
        test_url: Option<String>,
        /// Optional interval in seconds.
        interval_secs: Option<u64>,
        /// Optional override strategy (e.g. `StickyFailClosed`).
        override_strategy: XoGroupOverrideStrategy,
    },
    /// Patch membership rules of an existing proxy group.
    PatchGroupMembers {
        /// Group key to patch.
        group: XoGroupKey,
        /// Optional inclusion regex filter.
        include_regex: Option<String>,
        /// Optional exclusion regex filter.
        exclude_regex: Option<String>,
        /// Members pinned to the front in order.
        pin_first: Vec<String>,
        /// Optional override strategy update.
        override_strategy: Option<XoGroupOverrideStrategy>,
    },
    /// Patch selected parameters on a node identified by its three-tier `XoNodeKey`.
    PatchNodeParam {
        /// Target stable anchor.
        node_key: XoNodeKey,
        /// Parameter key/value overrides (e.g. `sni`, `fingerprint`, `skip-cert-verify`, `udp`).
        params: BTreeMap<String, String>,
    },
    /// Append entries to `fake-ip-filter`.
    AddFakeIpFilter {
        /// Domain/wildcard/CIDR entries to bypass Fake-IP.
        patterns: Vec<String>,
    },
}

/// Complete tracked override operation with layer, identifier, and action payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoOverrideOp {
    /// Stable operation ID.
    pub id: String,
    /// Precedence layer.
    pub layer: XoOverrideLayer,
    /// Whether this operation is active.
    pub enabled: bool,
    /// Optional user note stored only in IR / `xo-meta.db`.
    pub note: Option<String>,
    /// Mutation action.
    pub action: XoOverrideAction,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_local_policy_is_never_syncable() {
        assert!(XoOverrideLayer::BaseProfile.is_syncable());
        assert!(XoOverrideLayer::GlobalOverride.is_syncable());
        assert!(XoOverrideLayer::ProfileOverride.is_syncable());
        assert!(!XoOverrideLayer::DeviceLocalPolicy.is_syncable());
    }

    #[test]
    fn rule_lanes_are_strictly_ordered() {
        assert!(XoRuleLane::EmergencyTop < XoRuleLane::GlobalPrepend);
        assert!(XoRuleLane::GlobalPrepend < XoRuleLane::ProfilePrepend);
        assert!(XoRuleLane::ProfilePrepend < XoRuleLane::UpstreamBase);
        assert!(XoRuleLane::UpstreamBase < XoRuleLane::PreMatchAppend);
        assert!(XoRuleLane::PreMatchAppend < XoRuleLane::FinalFallback);
    }
}
