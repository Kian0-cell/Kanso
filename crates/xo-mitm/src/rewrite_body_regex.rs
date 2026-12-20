//! Linear-time UTF-8 body regex rewriter powered by `regex-lite` (ReDoS-resistant).

use regex_lite::Regex;

use crate::store::{XoStoredBodyRegexRule, XoStoredPhase};

/// Apply matching body regex replacements to a UTF-8 body.
/// Non-UTF-8 payloads are left untouched and return `changed = false`.
#[must_use]
pub fn apply_body_regex_rewrites(
    url: &str,
    phase: XoStoredPhase,
    body: &[u8],
    rules: &[XoStoredBodyRegexRule],
) -> (Vec<u8>, bool) {
    let Ok(text) = std::str::from_utf8(body) else {
        return (body.to_vec(), false);
    };
    let mut current = text.to_owned();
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
        let Ok(body_re) = Regex::new(&rule.pattern) else {
            continue;
        };
        let replaced = body_re.replace_all(&current, rule.replacement.as_str());
        if replaced != current {
            current = replaced.into_owned();
            changed = true;
        }
    }

    if changed {
        (current.into_bytes(), true)
    } else {
        (body.to_vec(), false)
    }
}
