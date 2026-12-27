//! Standard and `ios-low-mem` quota constants shared across all `Xo` crates.

use serde::{Deserialize, Serialize};

/// Whether the binary was compiled with the `ios-low-mem` feature enabled.
pub const IS_IOS_LOW_MEM: bool = cfg!(feature = "ios-low-mem");

/// Maximum cached DNS responses in `XoDnsCache`.
#[cfg(not(feature = "ios-low-mem"))]
pub const DNS_CACHE_MAX_ENTRIES: usize = 65_536;
/// Maximum cached DNS responses in `XoDnsCache` under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const DNS_CACHE_MAX_ENTRIES: usize = 512;

/// Maximum active Fake-IP bidirectional mappings.
#[cfg(not(feature = "ios-low-mem"))]
pub const FAKE_IP_MAX_ENTRIES: usize = 65_536;
/// Maximum active Fake-IP bidirectional mappings under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const FAKE_IP_MAX_ENTRIES: usize = 4_096;

/// Maximum YAML documents permitted in a single subscription payload.
pub const YAML_MAX_DOCUMENTS: usize = 4;

/// Maximum YAML nodes permitted during deserialization.
#[cfg(not(feature = "ios-low-mem"))]
pub const YAML_MAX_NODES: usize = 200_000;
/// Maximum YAML nodes permitted during deserialization under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const YAML_MAX_NODES: usize = 50_000;

/// Maximum YAML events permitted during deserialization.
#[cfg(not(feature = "ios-low-mem"))]
pub const YAML_MAX_EVENTS: usize = 500_000;
/// Maximum YAML events permitted during deserialization under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const YAML_MAX_EVENTS: usize = 120_000;

/// Maximum YAML aliases expanded (billion-laughs defense).
#[cfg(not(feature = "ios-low-mem"))]
pub const YAML_MAX_ALIASES: usize = 10_000;
/// Maximum YAML aliases expanded under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const YAML_MAX_ALIASES: usize = 2_000;

/// Maximum YAML anchors recorded.
#[cfg(not(feature = "ios-low-mem"))]
pub const YAML_MAX_ANCHORS: usize = 10_000;
/// Maximum YAML anchors recorded under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const YAML_MAX_ANCHORS: usize = 2_000;

/// Maximum YAML merge keys (`<<`).
#[cfg(not(feature = "ios-low-mem"))]
pub const YAML_MAX_MERGE_KEYS: usize = 10_000;
/// Maximum YAML merge keys (`<<`) under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const YAML_MAX_MERGE_KEYS: usize = 2_000;

/// Maximum YAML nesting depth.
#[cfg(not(feature = "ios-low-mem"))]
pub const YAML_MAX_DEPTH: usize = 64;
/// Maximum YAML nesting depth under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const YAML_MAX_DEPTH: usize = 32;

/// Maximum `SUB-RULE` recursion depth at compile time and runtime.
#[cfg(not(feature = "ios-low-mem"))]
pub const SUB_RULE_MAX_DEPTH: usize = 16;
/// Maximum `SUB-RULE` recursion depth under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const SUB_RULE_MAX_DEPTH: usize = 8;

/// Maximum allowed entry count drop ratio (0.50 = reject drops greater than 50%).
pub const RULESET_MAX_SHRINK_RATIO: f64 = 0.50;

/// Maximum concurrent active proxy connections inside `XoEngine`.
#[cfg(not(feature = "ios-low-mem"))]
pub const ENGINE_MAX_ACTIVE_CONNS: usize = 16_384;
/// Maximum concurrent active proxy connections inside `XoEngine` under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const ENGINE_MAX_ACTIVE_CONNS: usize = 128;

/// Maximum idle pooled outbound connections (disabled under `ios-low-mem`).
#[cfg(not(feature = "ios-low-mem"))]
pub const ENGINE_CONN_POOL_SIZE: usize = 256;
/// Maximum idle pooled outbound connections under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const ENGINE_CONN_POOL_SIZE: usize = 0;

/// Per-direction relay copy buffer size in bytes.
/// Desktop uses adaptive promotion (`128 KiB` -> `1 MiB`) so tiny requests stay
/// lean while bulk downloads saturate high-BDP trans-continental links.
#[cfg(not(feature = "ios-low-mem"))]
pub const ENGINE_RELAY_BUF_BYTES: usize = 1024 * 1024;
/// Per-direction relay copy buffer size in bytes under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const ENGINE_RELAY_BUF_BYTES: usize = 8 * 1024;

/// Fixed X-Ray ring buffer slot capacity.
#[cfg(not(feature = "ios-low-mem"))]
pub const XRAY_RING_CAPACITY: usize = 2_048;
/// Fixed X-Ray ring buffer slot capacity under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const XRAY_RING_CAPACITY: usize = 128;

/// Maximum out-of-order buffered XHTTP `packet-up` packets.
#[cfg(not(feature = "ios-low-mem"))]
pub const XHTTP_MAX_OOO_PACKETS: usize = 128;
/// Maximum out-of-order buffered XHTTP `packet-up` packets under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const XHTTP_MAX_OOO_PACKETS: usize = 12;

/// Default Tokio worker thread count for `xo-cli run` / `XoEngine`.
#[cfg(not(feature = "ios-low-mem"))]
pub const TOKIO_WORKER_THREADS: usize = 8;
/// Default Tokio worker thread count under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const TOKIO_WORKER_THREADS: usize = 2;

/// Maximum pre-allocated packet buffers retained in `XoPacketPool`.
#[cfg(not(feature = "ios-low-mem"))]
pub const TUN_POOL_MAX_BUFFERS: usize = 1_024;
/// Maximum pre-allocated packet buffers retained in `XoPacketPool` under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const TUN_POOL_MAX_BUFFERS: usize = 128;

/// Maximum concurrent TCP sessions inside `XoSmoltcpStack`.
#[cfg(not(feature = "ios-low-mem"))]
pub const TUN_MAX_TCP_CONNS: usize = 2_048;
/// Maximum concurrent TCP sessions inside `XoSmoltcpStack` under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const TUN_MAX_TCP_CONNS: usize = 256;

/// Per-connection TCP RX ring buffer size inside `smoltcp`.
/// Desktop uses 2 MiB so 200ms+ high-RTT links saturate multi-hundred-Mbps single streams.
#[cfg(not(feature = "ios-low-mem"))]
pub const TUN_TCP_RX_BUF_BYTES: usize = 2 * 1024 * 1024;
/// Per-connection TCP RX ring buffer size under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const TUN_TCP_RX_BUF_BYTES: usize = 32 * 1024;

/// Per-connection TCP TX ring buffer size inside `smoltcp`.
/// Desktop uses 2 MiB so 200ms+ high-RTT links saturate multi-hundred-Mbps single streams.
#[cfg(not(feature = "ios-low-mem"))]
pub const TUN_TCP_TX_BUF_BYTES: usize = 2 * 1024 * 1024;
/// Per-connection TCP TX ring buffer size under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const TUN_TCP_TX_BUF_BYTES: usize = 32 * 1024;

/// Maximum concurrent UDP sessions in `XoUdpNatTable`.
#[cfg(not(feature = "ios-low-mem"))]
pub const TUN_MAX_UDP_SESSIONS: usize = 4_096;
/// Maximum concurrent UDP sessions in `XoUdpNatTable` under `ios-low-mem`.
#[cfg(feature = "ios-low-mem")]
pub const TUN_MAX_UDP_SESSIONS: usize = 512;

/// Maximum IPv6 extension headers skipped before rejecting a packet.
pub const TUN_MAX_IPV6_EXT_HEADERS: usize = 8;

/// Explicit YAML parser budget passed into `serde-saphyr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoYamlLimits {
    /// Maximum number of YAML documents.
    pub max_documents: usize,
    /// Maximum number of YAML nodes.
    pub max_nodes: usize,
    /// Maximum number of YAML parser events.
    pub max_events: usize,
    /// Maximum number of alias references expanded.
    pub max_aliases: usize,
    /// Maximum number of anchors defined.
    pub max_anchors: usize,
    /// Maximum number of merge (`<<`) keys.
    pub max_merge_keys: usize,
    /// Maximum flow/block nesting depth.
    pub max_depth: usize,
}

impl Default for XoYamlLimits {
    fn default() -> Self {
        Self::for_current_profile()
    }
}

impl XoYamlLimits {
    /// Returns limits matching the active Cargo feature profile (`ios-low-mem` or standard).
    #[must_use]
    pub const fn for_current_profile() -> Self {
        Self {
            max_documents: YAML_MAX_DOCUMENTS,
            max_nodes: YAML_MAX_NODES,
            max_events: YAML_MAX_EVENTS,
            max_aliases: YAML_MAX_ALIASES,
            max_anchors: YAML_MAX_ANCHORS,
            max_merge_keys: YAML_MAX_MERGE_KEYS,
            max_depth: YAML_MAX_DEPTH,
        }
    }

    /// Returns tightened limits appropriate for iOS `NEPacketTunnelProvider` or `--low-mem`.
    #[must_use]
    pub const fn low_mem() -> Self {
        Self {
            max_documents: 4,
            max_nodes: 50_000,
            max_events: 120_000,
            max_aliases: 2_000,
            max_anchors: 2_000,
            max_merge_keys: 2_000,
            max_depth: 32,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_profile_matches_feature_flag() {
        if cfg!(feature = "ios-low-mem") {
            assert_eq!(DNS_CACHE_MAX_ENTRIES, 512);
            assert_eq!(FAKE_IP_MAX_ENTRIES, 4_096);
            assert_eq!(SUB_RULE_MAX_DEPTH, 8);
            assert_eq!(XoYamlLimits::default(), XoYamlLimits::low_mem());
        } else {
            assert_eq!(DNS_CACHE_MAX_ENTRIES, 65_536);
            assert_eq!(FAKE_IP_MAX_ENTRIES, 65_536);
            assert_eq!(SUB_RULE_MAX_DEPTH, 16);
        }
    }
}
