//! Strict separation between domain-set wildcards (`*.` single label, `+.` root + subdomains)
//! and `DOMAIN-WILDCARD` (`*` matches `.`, `?` matches any single character).

use xo_core::XoError;
use xo_core::key::normalize_domain;

/// Parsed entry from a Clash/Mihomo `domain-set` or text ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XoDomainSetEntry {
    /// Exact domain match (`example.com`).
    Exact(String),
    /// Root + any multi-level subdomain (`+.example.com` or `.example.com`).
    Suffix(String),
    /// Single-label wildcard (`*.example.com` matches `a.example.com`, NOT `a.b.example.com`, NOT `example.com`).
    SingleLabelWildcard(String),
}

/// Parse a domain-set line into its exact semantic kind.
///
/// - `+.example.com` → `Suffix("example.com")` (matches `example.com` and `a.b.example.com`)
/// - `.example.com`  → `Suffix("example.com")` (Mihomo alias for `+.`)
/// - `*.example.com` → `SingleLabelWildcard("*.example.com")` (matches `a.example.com`, excludes `.`)
/// - `example.com`   → `Exact("example.com")`
pub fn parse_domain_set_entry(raw: &str) -> Result<XoDomainSetEntry, XoError> {
    let norm = normalize_domain(raw);
    if norm.is_empty() {
        return Err(XoError::RuleParse("empty domain-set entry".into()));
    }
    if let Some(rest) = norm.strip_prefix("+.") {
        if rest.is_empty() {
            return Err(XoError::RuleParse(format!("invalid domain-set entry: {raw}")));
        }
        return Ok(XoDomainSetEntry::Suffix(rest.to_owned()));
    }
    if let Some(rest) = norm.strip_prefix('.') {
        if rest.is_empty() {
            return Err(XoError::RuleParse(format!("invalid domain-set entry: {raw}")));
        }
        return Ok(XoDomainSetEntry::Suffix(rest.to_owned()));
    }
    if norm.contains('*') || norm.contains('?') {
        return Ok(XoDomainSetEntry::SingleLabelWildcard(norm));
    }
    Ok(XoDomainSetEntry::Exact(norm))
}

/// Compile a `DOMAIN-WILDCARD` pattern into an anchored regular expression.
///
/// Semantics: `*` matches zero or more of ANY character (including `.`),
/// `?` matches exactly one character (including `.`).
#[must_use]
pub fn compile_wildcard_to_regex(pattern: &str) -> String {
    let norm = normalize_domain(pattern);
    let mut out = String::with_capacity(norm.len() * 2 + 4);
    out.push('^');
    for ch in norm.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            other => push_regex_escaped(&mut out, other),
        }
    }
    out.push('$');
    out
}

/// Compile a `domain-set` wildcard pattern into an anchored regular expression.
///
/// Semantics: `*` matches zero or more non-dot characters (`[^.]*`) so
/// `*.example.com` matches `foo.example.com` but NOT `a.b.example.com` and NOT `example.com`.
/// Leading `+.` matches the root domain or any number of subdomain labels (`(?:.+\.)?`).
#[must_use]
pub fn compile_domain_set_wildcard_to_regex(pattern: &str) -> String {
    let norm = normalize_domain(pattern);
    let mut out = String::with_capacity(norm.len() * 2 + 12);
    out.push('^');
    let body = if let Some(rest) = norm.strip_prefix("+.") {
        out.push_str("(?:.+\\.)?");
        rest
    } else {
        norm.as_str()
    };
    for ch in body.chars() {
        match ch {
            '*' => out.push_str("[^.]+"),
            '?' => out.push_str("[^.]"),
            other => push_regex_escaped(&mut out, other),
        }
    }
    out.push('$');
    out
}

fn push_regex_escaped(out: &mut String, ch: char) {
    if matches!(
        ch,
        '.' | '+' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use regex_lite::Regex;

    #[test]
    fn three_way_wildcard_semantics_are_distinct() {
        let re_wc = Regex::new(&compile_wildcard_to_regex("*.example.com")).unwrap();
        assert!(re_wc.is_match("a.example.com"));
        assert!(re_wc.is_match("a.b.example.com"));
        assert!(!re_wc.is_match("example.com"));

        let re_ds_star = Regex::new(&compile_domain_set_wildcard_to_regex("*.example.com")).unwrap();
        assert!(re_ds_star.is_match("a.example.com"));
        assert!(!re_ds_star.is_match("a.b.example.com"));
        assert!(!re_ds_star.is_match("example.com"));

        let re_ds_plus = Regex::new(&compile_domain_set_wildcard_to_regex("+.example.com")).unwrap();
        assert!(re_ds_plus.is_match("example.com"));
        assert!(re_ds_plus.is_match("a.example.com"));
        assert!(re_ds_plus.is_match("a.b.example.com"));
        assert!(!re_ds_plus.is_match("notexample.com"));
    }

    #[test]
    fn parse_entry_distinguishes_prefix_forms() {
        assert_eq!(
            parse_domain_set_entry("Example.COM.").unwrap(),
            XoDomainSetEntry::Exact("example.com".into())
        );
        assert_eq!(
            parse_domain_set_entry("+.Example.COM").unwrap(),
            XoDomainSetEntry::Suffix("example.com".into())
        );
        assert_eq!(
            parse_domain_set_entry("*.example.com").unwrap(),
            XoDomainSetEntry::SingleLabelWildcard("*.example.com".into())
        );
    }
}
