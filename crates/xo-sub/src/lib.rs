//! `xo-sub` handles subscription ingestion, rule normalization, preset ladders,
//! four-layer override merging, static linting, semantic diffing, atomic dual-artifact
//! compilation (`XORULE` + `xo-manifest-{gen}.json`), and `xo-meta.db` persistence.

pub mod compiler;
pub mod diff;
pub mod domain_set;
pub mod lint;
pub mod merge;
pub mod meta_db;
pub mod mirror;
pub mod preset;
pub mod rule_parse;
pub mod ruleset;
pub mod uri;
pub mod yaml;

pub use compiler::{
    XO_AST_AND, XO_AST_DOMAIN_REGEX, XO_AST_DOMAIN_SET_WILDCARD, XO_AST_DOMAIN_WILDCARD,
    XO_AST_DST_PORT, XO_AST_FINAL, XO_AST_GEOIP, XO_AST_IP_ASN, XO_AST_NETWORK, XO_AST_NOT,
    XO_AST_OR, XO_AST_PROCESS_NAME, XO_AST_PROCESS_PATH, XO_AST_PROTOCOL, XO_AST_SRC_IP_CIDR,
    XO_AST_SRC_PORT, XO_AST_SUB_RULE_CALL, XO_AST_URL_REGEX, XO_AST_USER_AGENT,
    XoCompileOptions, XoCompiledArtifacts, XoWrittenArtifacts, compile_runtime_artifacts,
    encode_reversed_domain_key, write_artifacts_atomic,
};
pub use diff::diff_profiles;
pub use domain_set::{
    XoDomainSetEntry, compile_domain_set_wildcard_to_regex, compile_wildcard_to_regex,
    parse_domain_set_entry,
};
pub use lint::lint_profile;
pub use merge::{XoMergeResult, XoMergedRule, XoTrackedOverrideOp, merge_overrides};
pub use meta_db::{XoMetaDb, XoRuleMetaRow};
pub use mirror::{DEFAULT_RULE_MIRRORS, XoRuleMirrorState, XoRuleSnapshot};
pub use preset::apply_preset;
pub use rule_parse::parse_rule_line;
pub use ruleset::{XoRuleSetPayload, expand_ruleset, validate_mmdb_header, validate_ruleset_payload};
pub use uri::{XoUriImportResult, parse_uri_subscription};
pub use yaml::{XoYamlParseResult, parse_clash_yaml};
