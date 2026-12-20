//! `xo-router` loads validated, immutable `XORULE` binaries over read-only `mmap`
//! and executes the single canonical pure evaluation function `evaluate()`.
//!
//! Strictly isolated from `serde-saphyr`, `rusqlite`, YAML comments, override notes,
//! and raw rule source text to stay well inside the iOS `50 MiB` extension budget.

pub mod buckets;
pub mod context;
pub mod evaluator;
pub mod format;
pub mod mmap_store;
pub mod oracle;
pub mod overlay;
pub mod trace;

pub use context::{XoEvalDecision, XoPacketContext, XoRuleTargetResolved, XoSkipReason};
pub use evaluator::evaluate;
pub use format::{XoHeader, parse_and_validate_header, validate_sections};
pub use mmap_store::XoCompiledRules;
pub use oracle::{XoCacheDnsOracle, XoDnsOracle, XoMapDnsOracle, XoSkipDnsOracle};
pub use overlay::{XoOverlayRule, XoWhatIfResult, evaluate_with_overlay};
pub use trace::{XoNoopTraceSink, XoRecordingTraceSink, XoTraceEvent, XoTraceSink};
