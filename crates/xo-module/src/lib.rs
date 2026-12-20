//! `xo-module` — Offline third-party MITM module parser, safety auditor, and
//! `XOMOD1` (`xo-modules-{gen}.bin`) QuickJS bytecode compiler.
//!
//! Strictly excluded from the iOS `KansoTunnel` extension hot path (`xo-ffi`).

pub mod args;
pub mod audit;
pub mod bytecode;
pub mod compiler;
pub mod format;
pub mod ir;
pub mod mitm_merge;
pub mod parser;

pub use args::{parse_arguments_header, substitute_arguments};
pub use audit::{XoAuditExternalUrl, XoModuleAuditReport, build_audit_report};
pub use bytecode::{compile_js_to_bytecode, engine_fingerprint};
pub use compiler::{
    XoCompiledModules, XoCompiledScriptEntry, compile_modules, write_modules_atomic,
};
pub use format::{
    XO_MOD_FLAG_LOW_MEM, XO_MOD_FORMAT_VERSION, XO_MOD_HEADER_LEN, XO_MOD_MAGIC,
    XO_MOD_SECTION_ENTRY_LEN, XO_QUICKJS_ENGINE_FINGERPRINT, XoModSectionKind, align_up_8,
};
pub use ir::{
    XoBodyRegexRule, XoDegradedItem, XoHeaderOp, XoHeaderRewriteRule, XoHttpPhase, XoJqFilterRule,
    XoMapLocalRule, XoMitmHostnameMode, XoMitmSectionIR, XoModuleDialect, XoModuleIR,
    XoScriptExecHost, XoScriptKind, XoScriptSpec, XoUrlRewriteAction, XoUrlRewriteRule,
};
pub use mitm_merge::{XoMergedMitmHosts, merge_mitm_hosts, parse_mitm_hostname_value};
pub use parser::{detect_dialect, parse_module};
