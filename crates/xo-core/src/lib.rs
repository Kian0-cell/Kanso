//! `xo-core` defines the shared strongly typed domain model, IR structures,
//! stable anchor keys, override semantics, binary format constants, and quota
//! limits for the **Xo** proxy kernel (used by **Kanso**).

pub mod bin_format;
pub mod error;
pub mod key;
pub mod limits;
pub mod lint;
pub mod mode;
pub mod override_op;
pub mod profile;
pub mod proxy;
pub mod rule;

pub use bin_format::{
    XO_RUNTIME_FORMAT_VERSION, XO_RUNTIME_HEADER_LEN, XO_RUNTIME_MAGIC, XO_RUNTIME_SECTION_ALIGN,
    XO_RUNTIME_SECTION_ENTRY_LEN, XoRuntimeFlags, XoSectionEntry, XoSectionKind,
};
pub use error::XoError;
pub use key::{XoGroupKey, XoNodeKey, XoRuleKey, normalize_node_name};
pub use limits::{
    DNS_CACHE_MAX_ENTRIES, ENGINE_CONN_POOL_SIZE, ENGINE_MAX_ACTIVE_CONNS, ENGINE_RELAY_BUF_BYTES,
    FAKE_IP_MAX_ENTRIES, RULESET_MAX_SHRINK_RATIO, SUB_RULE_MAX_DEPTH, TOKIO_WORKER_THREADS,
    TUN_MAX_IPV6_EXT_HEADERS, TUN_MAX_TCP_CONNS, TUN_MAX_UDP_SESSIONS, TUN_POOL_MAX_BUFFERS,
    TUN_TCP_RX_BUF_BYTES, TUN_TCP_TX_BUF_BYTES, XHTTP_MAX_OOO_PACKETS, XRAY_RING_CAPACITY,
    YAML_MAX_ALIASES, YAML_MAX_ANCHORS, YAML_MAX_DEPTH, YAML_MAX_DOCUMENTS, YAML_MAX_EVENTS,
    YAML_MAX_MERGE_KEYS, YAML_MAX_NODES, XoYamlLimits,
};
pub use lint::{
    XoCompileReport, XoDiffSummary, XoImportWarning, XoLintIssue, XoLintSeverity, XoNodeRename,
    XoRuleDiffCounts,
};
pub use mode::{
    XoBuiltinAction, XoPlatform, XoRulePreset, XoRunMode, XoTransportPreset, XoVisibilityScope,
};
pub use override_op::{
    XoApplyStatus, XoGroupOverrideStrategy, XoOverrideAction, XoOverrideLayer, XoOverrideOp,
    XoRuleLane,
};
pub use profile::{
    XoDnsPolicyIR, XoProfileIR, XoProxyGroupIR, XoProxyGroupKind, XoProxyNodeIR, XoRuleSetFormat,
    XoRuleSetSource,
};
pub use proxy::{
    XoHy2Obfs, XoProtocolSpec, XoProxySpec, XoSecuritySpec, XoSsPlugin, XoTransportSpec,
    XoXHttpExtra, XoXHttpMode, XoXHttpXMux,
};
pub use rule::{XoRuleIR, XoRuleMatcher, XoRuleModifiers, XoRuleOrigin, XoSubRuleBlockIR};
