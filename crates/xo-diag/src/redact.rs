//! Strict multi-pass diagnostic redactor stripping passwords, UUIDs, tokens,
//! Cookies, `Authorization` headers, private keys, and subscription query secrets.

use regex_lite::Regex;

/// Scrub secrets from free-form diagnostic text before bundling into `.zip`.
#[must_use]
pub fn redact_diagnostic_text(input: &str) -> String {
    let mut out = input.to_owned();
    // 1) Strip PEM private key blocks completely.
    while let Some(start) = out.find("-----BEGIN ") {
        if let Some(rel_end) = out.get(start..).and_then(|s| s.find("-----END ")) {
            let end_line = out
                .get(start + rel_end..)
                .and_then(|s| s.find('\n'))
                .map_or(out.len(), |i| start + rel_end + i + 1);
            if let Some(tail) = out.get(end_line..).map(str::to_owned) {
                out.truncate(start);
                out.push_str("<redacted-private-key>\n");
                out.push_str(&tail);
                continue;
            }
        }
        break;
    }

    // 2) Redact UUIDs, sensitive headers, key=value secrets, and URL query strings.
    let patterns: &[(&str, &str)] = &[
        (
            r"(?i)(authorization|proxy-authorization|cookie|set-cookie|x-xo-token)\s*[:=]\s*[^\r\n]+",
            "$1: <redacted>",
        ),
        (
            r#"(?i)(password|passwd|secret|psk|short_id|token|api_key|apikey)\s*[:=]\s*[^\s,;"']+"#,
            "$1=<redacted>",
        ),
        (
            r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            "<redacted-uuid>",
        ),
        (r#"\?[^\s"']+"#, "?<redacted>"),
    ];
    for (pat, rep) in patterns {
        if let Ok(re) = Regex::new(pat) {
            out = re.replace_all(&out, *rep).into_owned();
        }
    }
    out
}

/// Mask the host portion of an IPv4 address (`a.b.c.d` → `a.b.x.x`).
#[must_use]
pub fn mask_ip_str(raw: &str) -> String {
    if let Ok(ip) = raw.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = ip.octets();
        return format!("{a}.{b}.x.x");
    }
    if let Ok(ip) = raw.parse::<std::net::Ipv6Addr>() {
        let segs = ip.segments();
        return format!("{:x}:{:x}:{:x}::/48", segs[0], segs[1], segs[2]);
    }
    raw.to_owned()
}
