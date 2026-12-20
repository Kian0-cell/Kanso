//! HTTP header rewriter with strict CRLF/NUL injection protection.

use regex_lite::Regex;
use xo_core::XoError;

use crate::store::{XoStoredHeaderOp, XoStoredHeaderRule, XoStoredPhase};

/// Validate header name and value contain no CR, LF, or NUL bytes (anti-CRLF splitting).
pub fn validate_header_kv(name: &str, value: &str) -> Result<(), XoError> {
    if name.trim().is_empty()
        || name.contains('\r')
        || name.contains('\n')
        || name.contains('\0')
        || name.contains(':')
    {
        return Err(XoError::MitmHeaderInvalid(format!(
            "invalid header name '{name}'"
        )));
    }
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(XoError::MitmHeaderInvalid(format!(
            "header '{name}' value contains forbidden CR/LF/NUL"
        )));
    }
    Ok(())
}

/// Apply all matching header rewrite rules for `(url, phase)` to mutable header pairs.
pub fn apply_header_rewrites(
    url: &str,
    phase: XoStoredPhase,
    headers: &mut Vec<(String, String)>,
    rules: &[XoStoredHeaderRule],
) -> Result<bool, XoError> {
    let mut changed = false;
    for rule in rules {
        if rule.phase != phase {
            continue;
        }
        let Ok(url_re) = Regex::new(&rule.url_pattern) else {
            continue;
        };
        if !url_re.is_match(url) {
            continue;
        }
        match &rule.op {
            XoStoredHeaderOp::Add { name, value } => {
                validate_header_kv(name, value)?;
                headers.push((name.clone(), value.clone()));
                changed = true;
            }
            XoStoredHeaderOp::Del { name } => {
                let before = headers.len();
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
                if headers.len() != before {
                    changed = true;
                }
            }
            XoStoredHeaderOp::Replace { name, value } => {
                validate_header_kv(name, value)?;
                for (k, v) in headers.iter_mut() {
                    if k.eq_ignore_ascii_case(name) {
                        *v = value.clone();
                        changed = true;
                    }
                }
            }
            XoStoredHeaderOp::ReplaceRegex {
                name,
                pattern,
                replacement,
            } => {
                let Ok(val_re) = Regex::new(pattern) else {
                    continue;
                };
                for (k, v) in headers.iter_mut() {
                    if k.eq_ignore_ascii_case(name) {
                        let next = val_re.replace_all(v, replacement.as_str()).into_owned();
                        validate_header_kv(name, &next)?;
                        if next != *v {
                            *v = next;
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    Ok(changed)
}
