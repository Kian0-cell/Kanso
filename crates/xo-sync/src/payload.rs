//! Strictly isolated sync payload schema.
//!
//! **Compile-time guarantee**: `DeviceLocalPolicy` (Windows game bypass, local ports,
//! iOS memory thresholds, `Xo Root CA` private keys) CANNOT exist inside `XoSyncEnvelope`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use xo_core::{XoOverrideOp, XoRulePreset, XoTransportPreset};

/// Synced override entry carrying Lamport logical clock and deletion tombstone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoSyncedRecord<T> {
    pub id: String,
    pub updated_at_unix: u64,
    pub lamport: u64,
    pub device_id: String,
    pub deleted: bool,
    pub value: Option<T>,
}

/// Top-level E2EE sync payload (strictly excludes `DeviceLocalPolicy` and CA private keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoSyncEnvelope {
    pub schema_ver: u16,
    pub rule_preset: XoRulePreset,
    pub transport_preset: XoTransportPreset,
    pub global_overrides: BTreeMap<String, XoSyncedRecord<XoOverrideOp>>,
    pub profile_overrides: BTreeMap<String, XoSyncedRecord<XoOverrideOp>>,
    /// Only synced when user explicitly opts in.
    pub include_subscription_urls: bool,
    pub subscription_metadata: BTreeMap<String, XoSyncedRecord<String>>,
    /// Preserved conflict copies so concurrent same-field edits never silently vanish.
    pub conflict_copies: Vec<String>,
}

impl Default for XoSyncEnvelope {
    fn default() -> Self {
        Self {
            schema_ver: 1,
            rule_preset: XoRulePreset::BypassCn,
            transport_preset: XoTransportPreset::Balanced,
            global_overrides: BTreeMap::new(),
            profile_overrides: BTreeMap::new(),
            include_subscription_urls: false,
            subscription_metadata: BTreeMap::new(),
            conflict_copies: Vec::new(),
        }
    }
}
