//! `xo-engine` orchestrates the live **Xo** proxy runtime: lock-free
//! `ArcSwap<XoRuntimeSnapshot>` reloads, lightweight HTTP/TLS sniffing,
//! fixed-capacity X-Ray ring buffering, atomic traffic stats aggregation,
//! bounded bidirectional relaying, and SOCKS5/HTTP inbound listeners.

pub mod engine;
pub mod group;
pub mod health_probe;
pub mod pool;
pub mod proc_lookup;
pub mod relay;
pub mod reload;
pub mod scene;
pub mod sniff;
pub mod snapshot;
pub mod stats;
pub mod xray;

pub use engine::{XoEngine, XoEngineConfig};
pub use group::{XoGroupSelector, XoGroupState};
pub use health_probe::{XoHealthMetrics, XoHealthScore, score_node_health};
pub use pool::XoWarmConnPool;
pub use relay::{XoRelayResult, relay_bidirectional, relay_bidirectional_tracked};
pub use reload::{XoReloadClosePolicy, reload_snapshot};
pub use scene::{XoNetworkKind, XoSceneRule, format_terminal_proxy_env, match_scene};
pub use sniff::{XoSniffResult, sniff_prefix};
pub use snapshot::XoRuntimeSnapshot;
pub use stats::{XoStatsAggregator, XoStatsBucketKey, XoStatsBucketSnapshot};
pub use xray::{
    XoActiveConnGuard, XoActiveConnSnapshot, XoActiveConnTable, XoDnsEvent, XoDnsEventRing,
    XoEndReason, XoXRayEvent, XoXRayRing,
};
