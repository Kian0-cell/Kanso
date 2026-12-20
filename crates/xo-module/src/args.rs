//! Safe `#!arguments` parsing and single-pass `{{{param}}}` template substitution.
//!
//! Strictly forbids newline/CR injection (preventing a parameter value from splitting
//! into an injected directive line) and never performs recursive template expansion.

use std::collections::BTreeMap;

use xo_core::XoError;

/// Parse a `#!arguments=k1:default1, k2:"default,2"` declaration into a deterministic map.
#[must_use]
pub fn parse_arguments_header(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut buf = String::new();
    let mut in_quotes = false;
    let mut parts: Vec<String> = Vec::new();

    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            ',' if !in_quotes => {
                let s = buf.trim();
                if !s.is_empty() {
                    parts.push(s.to_owned());
                }
                buf.clear();
            }
            _ => buf.push(ch),
        }
    }
    let tail = buf.trim();
    if !tail.is_empty() {
        parts.push(tail.to_owned());
    }

    for part in parts {
        if let Some((k, v)) = part.split_once(':') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), v.trim().to_owned());
            }
        } else {
            let key = part.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), String::new());
            }
        }
    }
    map
}

/// Perform single-pass `{{{key}}}` substitution with strict anti-injection validation.
pub fn substitute_arguments(
    input: &str,
    args: &BTreeMap<String, String>,
) -> Result<String, XoError> {
    for (k, v) in args {
        if v.contains('\n') || v.contains('\r') || v.contains('\0') {
            return Err(XoError::ModuleSecurityRejected(format!(
                "argument '{k}' contains forbidden newline or NUL control character"
            )));
        }
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find("{{{") {
        if let Some(prefix) = rest.get(..open) {
            out.push_str(prefix);
        }
        let after_open = rest.get(open + 3..).unwrap_or("");
        if let Some(close) = after_open.find("}}}") {
            let key = after_open.get(..close).unwrap_or("").trim();
            if let Some(val) = args.get(key) {
                out.push_str(val);
            } else {
                // Leave unknown placeholder untouched so audit/lint stays transparent.
                out.push_str("{{{");
                out.push_str(key);
                out.push_str("}}}");
            }
            rest = after_open.get(close + 3..).unwrap_or("");
        } else {
            out.push_str("{{{");
            rest = after_open;
        }
    }
    out.push_str(rest);
    Ok(out)
}
