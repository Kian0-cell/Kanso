//! Dialect auto-detection and dispatcher for Surge, Loon, and Quantumult X modules.

pub mod loon;
pub mod qx;
pub mod surge;

use xo_core::XoError;

use crate::ir::{XoModuleDialect, XoModuleIR};

/// Auto-detect dialect from filename extension or section headers.
#[must_use]
pub fn detect_dialect(filename_hint: Option<&str>, content: &str) -> XoModuleDialect {
    if let Some(name) = filename_hint {
        let lower = name.trim().to_ascii_lowercase();
        if lower.ends_with(".sgmodule") {
            return XoModuleDialect::Surge;
        }
        if lower.ends_with(".lpx") || lower.ends_with(".plugin") {
            return XoModuleDialect::Loon;
        }
        if lower.ends_with(".snippet") || lower.ends_with(".conf") {
            return XoModuleDialect::QuantumultX;
        }
    }

    let lower = content.to_ascii_lowercase();
    if lower.contains("[rewrite_local]")
        || lower.contains("[rewrite_remote]")
        || lower.contains("[task_local]")
    {
        return XoModuleDialect::QuantumultX;
    }
    if lower.contains("[mitm]") && (lower.contains("#!openurl") || lower.contains("#!icon")) {
        return XoModuleDialect::Loon;
    }
    XoModuleDialect::Surge
}

/// Parse a module text using explicit or auto-detected dialect.
pub fn parse_module(
    content: &str,
    dialect: Option<XoModuleDialect>,
    filename_hint: Option<&str>,
) -> Result<XoModuleIR, XoError> {
    let chosen = dialect.unwrap_or_else(|| detect_dialect(filename_hint, content));
    match chosen {
        XoModuleDialect::Surge => surge::parse_surge(content),
        XoModuleDialect::Loon => loon::parse_loon(content),
        XoModuleDialect::QuantumultX => qx::parse_qx(content),
    }
}

/// Check whether a `[MITM]` directive attempts to tamper with root CA credentials.
pub(crate) fn is_forbidden_mitm_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "ca-p12" | "ca-passphrase" | "ca-key" | "ca-cert" | "ca_p12" | "ca_passphrase"
    )
}

/// Validate `jaq` filter syntax at parse time (never panics on invalid expressions).
pub(crate) fn validate_jq_syntax(expr: &str) -> Result<(), String> {
    use jaq_core::load::{Arena, File, Loader};
    if expr.len() > 4096 {
        return Err("jq expression exceeds 4096 bytes".into());
    }
    let arena = Arena::default();
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs());
    let loader = Loader::new(defs);
    let modules = loader
        .load(
            &arena,
            File {
                code: expr,
                path: (),
            },
        )
        .map_err(|errs| format!("jq parse error ({} issue(s))", errs.len()))?;
    let compiler: jaq_core::Compiler<_, jaq_core::data::JustLut<jaq_json::Val>> =
        jaq_core::Compiler::default().with_funs(funs);
    compiler.compile(modules).map(|_| ()).map_err(|errs| {
        format!("jq compile error ({} issue(s))", errs.len())
    })
}
