//! Trace sink trait for zero-overhead runtime evaluation and collapsible explanation trees.

use serde::{Deserialize, Serialize};

use crate::context::XoSkipReason;

/// Single diagnostic event emitted during rule evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum XoTraceEvent {
    /// Entered a segment in evaluation order.
    SegmentEntered {
        /// Segment index inside `SegmentsTable`.
        seg_idx: u32,
        /// Segment kind tag.
        seg_kind: u8,
        /// Nesting depth (`0` = top level, `>0` = inside `SUB-RULE`).
        depth: u8,
    },
    /// Segment or rule skipped with explicit reason.
    Skipped {
        /// Segment index.
        seg_idx: u32,
        /// Why it was skipped.
        reason: XoSkipReason,
        /// Nesting depth.
        depth: u8,
    },
    /// Rule matched and terminated evaluation.
    Matched {
        /// Winning `rule_id`.
        rule_id: u32,
        /// Target table index.
        target_id: u32,
        /// Nesting depth.
        depth: u8,
    },
    /// Entered a `SUB-RULE` call block.
    SubRuleEnter {
        /// Sub-rule block index.
        sub_rule_id: u32,
        /// New recursion depth.
        depth: u8,
    },
    /// Stopped descending because `SUB_RULE_MAX_DEPTH` was reached.
    SubRuleDepthLimit {
        /// Sub-rule block index.
        sub_rule_id: u32,
        /// Limit reached.
        depth: u8,
    },
    /// Triggered a lazy DNS lookup for the current packet.
    DnsLookup {
        /// Query count increment.
        resolved_count: usize,
        /// Nesting depth.
        depth: u8,
    },
}

/// Sink receiving evaluation trace events.
pub trait XoTraceSink {
    /// Record an evaluation event.
    fn record(&mut self, event: XoTraceEvent);
}

/// Zero-cost sink used on the hot forwarding path.
#[derive(Debug, Default, Clone, Copy)]
pub struct XoNoopTraceSink;

impl XoTraceSink for XoNoopTraceSink {
    #[inline]
    fn record(&mut self, _event: XoTraceEvent) {}
}

/// Recording sink used by `xo-cli sim` and the Kanso explanation tree UI.
#[derive(Debug, Default, Clone)]
pub struct XoRecordingTraceSink {
    /// Recorded chronological events.
    pub events: Vec<XoTraceEvent>,
    /// Collapsed count of consecutive skipped segments (prevents noisy UI traces).
    pub skipped_total: usize,
}

impl XoTraceSink for XoRecordingTraceSink {
    fn record(&mut self, event: XoTraceEvent) {
        if matches!(event, XoTraceEvent::Skipped { .. }) {
            self.skipped_total = self.skipped_total.saturating_add(1);
        }
        self.events.push(event);
    }
}
