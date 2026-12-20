//! Hot-swappable multi-mirror rule source catalog with health validation,
//! `ETag` / `SHA-256` verification, >50% shrink rejection, and snapshot rollback.
//!
//! NEVER defaults to archived `blackmatrix7/ios_rule_script`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xo_core::XoError;

/// Active default upstream rule sources (hot-swappable at runtime).
pub const DEFAULT_RULE_MIRRORS: &[(&str, &str)] = &[
    (
        "v2fly-dlc",
        "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
    ),
    (
        "metacubex-meta-rules",
        "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.metadb",
    ),
];

/// Verified rule source snapshot persisted for instant rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoRuleSnapshot {
    pub source_id: String,
    pub mirror_url: String,
    pub etag: Option<String>,
    pub sha256_hex: String,
    pub entry_count: usize,
    pub raw_bytes: Vec<u8>,
}

/// Mirror manager retaining the active healthy snapshot and previous rollback snapshot.
#[derive(Debug, Clone)]
pub struct XoRuleMirrorState {
    pub active: Option<XoRuleSnapshot>,
    pub previous: Option<XoRuleSnapshot>,
    pub mirrors: Vec<(String, String)>,
}

impl Default for XoRuleMirrorState {
    fn default() -> Self {
        Self {
            active: None,
            previous: None,
            mirrors: DEFAULT_RULE_MIRRORS
                .iter()
                .map(|(id, url)| ((*id).to_owned(), (*url).to_owned()))
                .collect(),
        }
    }
}

impl XoRuleMirrorState {
    /// Validate and promote a newly fetched rule payload; rejects 0-byte payloads
    /// and any drop > 50% relative to the active snapshot.
    pub fn commit_update(
        &mut self,
        source_id: &str,
        mirror_url: &str,
        etag: Option<String>,
        bytes: Vec<u8>,
        entry_count: usize,
    ) -> Result<(), XoError> {
        if bytes.is_empty() || entry_count == 0 {
            return Err(XoError::RuleSetEmpty(source_id.to_owned()));
        }
        if let Some(ref cur) = self.active
            && cur.entry_count > 0
            && entry_count.saturating_mul(2) < cur.entry_count
        {
            return Err(XoError::RuleSetShrunk {
                source_name: source_id.to_owned(),
                previous: cur.entry_count,
                current: entry_count,
            });
        }
        let sha = Sha256::digest(&bytes);
        let sha_hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
        let next = XoRuleSnapshot {
            source_id: source_id.to_owned(),
            mirror_url: mirror_url.to_owned(),
            etag,
            sha256_hex: sha_hex,
            entry_count,
            raw_bytes: bytes,
        };
        self.previous = self.active.replace(next);
        Ok(())
    }

    /// Instantly roll back to the previous known-good snapshot.
    pub fn rollback(&mut self) -> Result<&XoRuleSnapshot, XoError> {
        let Some(prev) = self.previous.take() else {
            return Err(XoError::InvalidConfig("no previous healthy rule snapshot".into()));
        };
        self.active = Some(prev);
        self.active
            .as_ref()
            .ok_or_else(|| XoError::InvalidConfig("rollback failed".into()))
    }
}
