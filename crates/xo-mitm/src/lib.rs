//! `xo-mitm` — Selective HTTPS MITM runtime, `rcgen` `Xo Root CA`, decompression-bomb
//! defense, `jaq` & `regex-lite` body rewriting, and isolated `QuickJS-NG` sandbox.
//!
//! Zero dependency on offline `xo-module`, `rusqlite`, `serde-saphyr`, or `ring`.

pub mod ca;
pub mod capture;
pub mod config;
pub mod decompress;
pub mod hook_impl;
pub mod js_sandbox;
pub mod leaf_cache;
pub mod pinning;
pub mod proxy_loop;
pub mod rewrite_body_regex;
pub mod rewrite_header;
pub mod rewrite_jq;
pub mod rewrite_url;
pub mod store;
pub mod trust_win;

pub use ca::XoRootCa;
pub use capture::{XoCaptureController, XoCaptureDiffEntry};
pub use config::XoMitmConfig;
pub use decompress::decompress_bounded;
pub use hook_impl::XoMitmHttpHook;
pub use js_sandbox::{
    XO_INTERNAL_BYPASS_HEADER, XoJsLimits, XoJsScriptInput, XoJsScriptOutput, XoJsVm, XoJsVmPool,
    XoMemoryScriptStore, XoScriptStore, is_forbidden_ip, validate_subrequest_url,
};
pub use leaf_cache::{XoLeafCertCache, XoLeafIdentity};
pub use pinning::{DEFAULT_PINNING_BYPASS_SUFFIXES, is_pinned_bypass_host, matches_mitm_host};
pub use proxy_loop::{
    XoRewriteResult, XoRewriteSkipReason, buffer_or_passthrough, evaluate_url_phase,
    rewrite_http_response,
};
pub use rewrite_body_regex::apply_body_regex_rewrites;
pub use rewrite_header::{apply_header_rewrites, validate_header_kv};
pub use rewrite_jq::{apply_jq_rewrites, check_json_nesting};
pub use rewrite_url::{TRANSPARENT_1X1_GIF, XoUrlRewriteOutcome, apply_url_rewrites};
pub use store::{
    XO_MOD_FORMAT_VERSION, XO_MOD_MAGIC, XO_QUICKJS_ENGINE_FINGERPRINT, XoMitmHostMatchers,
    XoModuleStore, XoStoredDialect, XoStoredHeaderOp, XoStoredHeaderRule, XoStoredJqRule,
    XoStoredPhase, XoStoredScriptEntry, XoStoredScriptKind, XoStoredUrlAction, XoStoredUrlRule,
};
