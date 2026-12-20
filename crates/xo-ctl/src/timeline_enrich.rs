//! Generation-pinned timeline reverse lookup (`(compile_gen, rule_id) -> XoRuleMetaRow`).
//!
//! Guarantees stale events from superseded generations are **never** mis-translated
//! against the latest active generation's `rule_id` table.

use serde::{Deserialize, Serialize};
use xo_core::XoError;
use xo_ipc::XoIpcTimelineEvent;
use xo_sub::XoMetaDb;

/// Human-readable rule provenance attached to an IPC timeline event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum XoRuleProvenance {
    /// Exact `(compile_gen, rule_id)` row located inside `xo-meta.db`.
    Resolved {
        compile_gen: u64,
        rule_id: u32,
        lane: String,
        matcher_type: String,
        target_label: String,
        raw_text: String,
        note: Option<String>,
    },
    /// Event had no matched rule (e.g. `DIRECT`/`GLOBAL` mode bypass).
    NoRuleMatched,
    /// Original generation metadata has been pruned; refuses to guess from newer gen!
    ArchivedGen { compile_gen: u64 },
}

/// Enriched timeline event ready for UI rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoEnrichedTimelineEvent {
    pub event: XoIpcTimelineEvent,
    pub provenance: XoRuleProvenance,
}

/// Enrich an event strictly matching `(event.compile_gen, event.rule_id)`.
pub fn enrich_timeline_event(
    meta_db: &XoMetaDb,
    event: XoIpcTimelineEvent,
) -> Result<XoEnrichedTimelineEvent, XoError> {
    let provenance = match event.rule_id {
        None => XoRuleProvenance::NoRuleMatched,
        Some(rule_id) => match meta_db.lookup_rule(event.compile_gen, rule_id)? {
            Some(row) => XoRuleProvenance::Resolved {
                compile_gen: row.compile_gen,
                rule_id: row.rule_id,
                lane: row.lane,
                matcher_type: row.matcher_type,
                target_label: row.target_label,
                raw_text: row.raw_text,
                note: row.note,
            },
            None => XoRuleProvenance::ArchivedGen {
                compile_gen: event.compile_gen,
            },
        },
    };
    Ok(XoEnrichedTimelineEvent { event, provenance })
}
