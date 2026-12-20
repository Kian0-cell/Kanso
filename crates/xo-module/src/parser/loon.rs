//! Loon `.lpx` / `.plugin` parser reusing Surge-compatible normalization while
//! preserving `XoModuleDialect::Loon`.

use xo_core::XoError;

use crate::args::substitute_arguments;
use crate::ir::{XoDegradedItem, XoHttpPhase, XoJqFilterRule, XoModuleDialect, XoModuleIR};
use crate::parser::surge::{
    parse_metadata_line, parse_mitm_line, parse_script_line, parse_url_rewrite_line,
};
use crate::parser::validate_jq_syntax;

/// Parse a Loon `.lpx` / `.plugin` file into unified `XoModuleIR`.
pub fn parse_loon(content: &str) -> Result<XoModuleIR, XoError> {
    let mut module = XoModuleIR::empty("unnamed-loon", XoModuleDialect::Loon);
    let mut section = String::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(meta) = trimmed.strip_prefix("#!") {
            parse_metadata_line(meta, &mut module);
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed
                .get(1..trimmed.len() - 1)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            continue;
        }

        let line = substitute_arguments(trimmed, &module.arguments)?;
        match section.as_str() {
            "mitm" => parse_mitm_line(&line, line_no, &mut module),
            "rewrite" => parse_loon_rewrite(&line, line_no, &mut module),
            "script" => parse_script_line(&line, line_no, XoModuleDialect::Loon, &mut module),
            "rule" => module.rules.push(line),
            other => module.degraded_items.push(XoDegradedItem {
                line: line_no,
                section: other.to_owned(),
                raw_key: line.chars().take(48).collect(),
                reason: format!("unsupported loon section '[{other}]'"),
            }),
        }
    }

    Ok(module)
}

fn parse_loon_rewrite(line: &str, line_no: usize, module: &mut XoModuleIR) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if let [url_pat, kind, expr @ ..] = parts.as_slice()
        && kind.eq_ignore_ascii_case("response-body-json-jq")
    {
        let raw_joined = expr.join(" ");
        let t = raw_joined.trim();
        let joined = if t.len() >= 2
            && ((t.starts_with('"') && t.ends_with('"'))
                || (t.starts_with('\'') && t.ends_with('\'')))
        {
            t.get(1..t.len() - 1).unwrap_or(t).to_owned()
        } else {
            t.to_owned()
        };
        if let Err(err) = validate_jq_syntax(&joined) {
            module.degraded_items.push(XoDegradedItem {
                line: line_no,
                section: "rewrite".into(),
                raw_key: (*kind).to_owned(),
                reason: format!("invalid jq skipped: {err}"),
            });
            return;
        }
        module.jq_filters.push(XoJqFilterRule {
            phase: XoHttpPhase::Response,
            url_pattern: (*url_pat).to_owned(),
            expr: joined,
            source_line: line_no,
        });
        return;
    }
    parse_url_rewrite_line(line, line_no, module);
}
