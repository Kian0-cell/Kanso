//! Built-in Certificate Pinning bypass list and `[MITM] hostname` wildcard/exclude matcher.

/// Default high-sensitivity pinned domain suffixes bypassed even when user lists `*`.
pub const DEFAULT_PINNING_BYPASS_SUFFIXES: &[&str] = &[
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "push.apple.com",
    "itunes.apple.com",
    "appstore.com",
    "alipay.com",
    "tenpay.com",
    "unionpay.com",
    "paypal.com",
    "stripe.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "signal.org",
    "whatsapp.net",
];

/// Returns `true` if `host` matches the built-in Certificate Pinning bypass list.
#[must_use]
pub fn is_pinned_bypass_host(host: &str) -> bool {
    let h = normalize_host(host);
    DEFAULT_PINNING_BYPASS_SUFFIXES
        .iter()
        .any(|suf| h == *suf || h.ends_with(&format!(".{suf}")))
}

/// Evaluate whether `host` matches `includes` while not matching `excludes` or pinning bypass.
#[must_use]
pub fn matches_mitm_host(
    host: &str,
    includes: &[String],
    excludes: &[String],
    pinning_bypass_enabled: bool,
) -> bool {
    let h = normalize_host(host);
    if h.is_empty() {
        return false;
    }
    if pinning_bypass_enabled && is_pinned_bypass_host(&h) {
        return false;
    }
    if excludes.iter().any(|p| match_host_pattern(&h, p)) {
        return false;
    }
    includes.iter().any(|p| match_host_pattern(&h, p))
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.');
    trimmed
        .split_once(':')
        .map_or(trimmed, |(h, _)| h)
        .to_ascii_lowercase()
}

/// Match lowercase host against exact host, `*`, or `*.suffix` wildcard pattern.
#[must_use]
pub fn match_host_pattern(host: &str, pattern: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p == "*" || p == "*.*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    if p.contains('*') {
        let mut rest = host;
        for (idx, part) in p.split('*').enumerate() {
            if part.is_empty() {
                continue;
            }
            if idx == 0 {
                if let Some(after) = rest.strip_prefix(part) {
                    rest = after;
                } else {
                    return false;
                }
            } else if let Some(pos) = rest.find(part) {
                rest = rest.get(pos + part.len()..).unwrap_or("");
            } else {
                return false;
            }
        }
        return true;
    }
    host == p
}
