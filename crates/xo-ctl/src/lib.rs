//! `xo-ctl` is the host control plane for **Kanso × Xo**: strictly isolated private
//! SQLite databases (`xo-meta.db` + `xo-stats.db`), idempotent batch ingestion,
//! 6-step atomic hot-reload coordination, `(compile_gen, rule_id)` timeline enrichment,
//! direct `xo-router` rule simulation, user-space `HKCU` system proxy handling,
//! and optional `flutter_rust_bridge 2.13.0` facade (`feature = "frb"`).

#[cfg(feature = "frb")]
#[allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod frb_generated;

pub mod batch_ingester;
pub mod controller;
#[cfg(feature = "frb")]
pub mod frb_api;
pub mod live_proxy;
pub mod local_dpapi;
pub mod paths;
pub mod platform;
pub mod reload_coord;
pub mod simulator;
pub mod stats_db;
pub mod sys_proxy_hkcu;
pub mod timeline_enrich;

pub use batch_ingester::{XoIngestSummary, ingest_pending_batches};
pub use controller::{XoConnectionPhase, XoController};
pub use paths::XoDataPaths;
pub use platform::XoPlatformController;
pub use reload_coord::{XoReloadOutcome, coordinate_hot_reload};
pub use simulator::simulate_with_overlay;
pub use stats_db::{XoStatsDb, XoStatsDimension, XoStatsRankEntry, XoStatsReport, XoTimeWindow};
pub use sys_proxy_hkcu::{XoSysProxyBackup, enable_hkcu_system_proxy, restore_hkcu_system_proxy};
pub use timeline_enrich::{XoEnrichedTimelineEvent, XoRuleProvenance, enrich_timeline_event};
