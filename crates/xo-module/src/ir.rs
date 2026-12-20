//! Unified intermediate representation (`XoModuleIR`) for third-party MITM modules
//! normalized from Surge (`.sgmodule`), Loon (`.lpx` / `.plugin`), and Quantumult X
//! (`.snippet` / `.conf`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Source module dialect determining which JS Shim binds at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoModuleDialect {
    /// Surge `.sgmodule` format (`$httpClient` / `$persistentStore` / `$notification`).
    Surge,
    /// Loon `.lpx` / `.plugin` format (shares Surge-compatible Shim with metadata tag).
    Loon,
    /// Quantumult X `.snippet` / `.conf` format (`$task.fetch` / `$prefs` / `$notify`).
    QuantumultX,
}

/// Execution host segregation enforcing Gate #3 (non-traffic scripts stay out of iOS extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoScriptExecHost {
    /// Data-plane HTTP/HTTPS traffic script compiled into `XOMOD1`.
    DataPlane,
    /// `cron`, network-event, or panel script executed ONLY inside the host app (never in extension).
    HostAppOnly,
}

/// Script hook phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoScriptKind {
    HttpRequest,
    HttpResponse,
    EchoResponse,
    Cron,
    Event,
    Generic,
}

/// URL rewrite action mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum XoUrlRewriteAction {
    Redirect302 { target: String },
    Redirect307 { target: String },
    Header { target: String },
    Reject,
    RejectDrop,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
}

/// Normalized `[URL Rewrite]` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoUrlRewriteRule {
    pub pattern: String,
    pub action: XoUrlRewriteAction,
    pub source_line: usize,
}

/// Header rewrite target phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoHttpPhase {
    Request,
    Response,
}

/// Header mutation operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum XoHeaderOp {
    Add { name: String, value: String },
    Del { name: String },
    Replace { name: String, value: String },
    ReplaceRegex {
        name: String,
        pattern: String,
        replacement: String,
    },
}

/// Normalized `[Header Rewrite]` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoHeaderRewriteRule {
    pub phase: XoHttpPhase,
    pub url_pattern: String,
    pub op: XoHeaderOp,
    pub source_line: usize,
}

/// Normalized `[Body Rewrite]` regex rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoBodyRegexRule {
    pub phase: XoHttpPhase,
    pub url_pattern: String,
    pub pattern: String,
    pub replacement: String,
    pub source_line: usize,
}

/// Normalized `http-request-jq` / `http-response-jq` rule (syntax-verified at parse time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoJqFilterRule {
    pub phase: XoHttpPhase,
    pub url_pattern: String,
    pub expr: String,
    pub source_line: usize,
}

/// Normalized `[Map Local]` inline response rule (never allows arbitrary host filesystem reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoMapLocalRule {
    pub url_pattern: String,
    pub data_type: String,
    pub payload: String,
    pub status_code: u16,
    pub remote_url: Option<String>,
    pub source_line: usize,
}

/// Normalized script specification retaining dialect and execution host segregation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoScriptSpec {
    pub name: String,
    pub dialect: XoModuleDialect,
    pub kind: XoScriptKind,
    pub exec_host: XoScriptExecHost,
    pub pattern: String,
    pub requires_body: bool,
    pub binary_body_mode: bool,
    pub max_size_bytes: Option<usize>,
    pub timeout_ms: u64,
    pub script_path: Option<String>,
    pub inline_source: Option<String>,
    pub argument: Option<String>,
    pub source_line: usize,
}

/// Merge mode for `[MITM] hostname` directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoMitmHostnameMode {
    #[default]
    Append,
    Insert,
    Replace,
}

/// Normalized `[MITM]` directive summary.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoMitmSectionIR {
    pub mode: XoMitmHostnameMode,
    pub hostnames: Vec<String>,
    pub excludes: Vec<String>,
}

/// Transparent record of an unsupported/degraded/skipped directive (never silently dropped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoDegradedItem {
    pub line: usize,
    pub section: String,
    pub raw_key: String,
    pub reason: String,
}

/// Unified parsed module IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoModuleIR {
    pub name: String,
    pub description: Option<String>,
    pub dialect: XoModuleDialect,
    pub arguments: BTreeMap<String, String>,
    pub mitm: XoMitmSectionIR,
    pub url_rewrites: Vec<XoUrlRewriteRule>,
    pub header_rewrites: Vec<XoHeaderRewriteRule>,
    pub body_regex_rewrites: Vec<XoBodyRegexRule>,
    pub jq_filters: Vec<XoJqFilterRule>,
    pub map_locals: Vec<XoMapLocalRule>,
    pub scripts: Vec<XoScriptSpec>,
    pub rules: Vec<String>,
    pub rejected_directives: Vec<String>,
    pub degraded_items: Vec<XoDegradedItem>,
}

impl XoModuleIR {
    /// Construct an empty module IR tagged with `dialect`.
    #[must_use]
    pub fn empty(name: impl Into<String>, dialect: XoModuleDialect) -> Self {
        Self {
            name: name.into(),
            description: None,
            dialect,
            arguments: BTreeMap::new(),
            mitm: XoMitmSectionIR::default(),
            url_rewrites: Vec::new(),
            header_rewrites: Vec::new(),
            body_regex_rewrites: Vec::new(),
            jq_filters: Vec::new(),
            map_locals: Vec::new(),
            scripts: Vec::new(),
            rules: Vec::new(),
            rejected_directives: Vec::new(),
            degraded_items: Vec::new(),
        }
    }
}
