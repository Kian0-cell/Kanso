//! Anti-SSRF & anti-recursion validator for script `$httpClient` / `$task.fetch` calls.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::Ipv4Net;
use xo_core::XoError;

/// Internal header injected on sandbox outbound requests to prevent MITM re-entry loops.
pub const XO_INTERNAL_BYPASS_HEADER: &str = "X-Xo-Internal-Bypass";

/// Validate a script subrequest URL against scheme, loopback, Fake-IP (`198.18.0.0/15`),
/// link-local, unspecified, and RFC1918 private network rules.
pub fn validate_subrequest_url(raw_url: &str, allow_private: bool) -> Result<(String, u16), XoError> {
    let trimmed = raw_url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| XoError::MitmSsrfBlocked("missing URL scheme".into()))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        other => {
            return Err(XoError::MitmSsrfBlocked(format!(
                "scheme '{other}' is forbidden in script sandbox"
            )));
        }
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Strip optional userinfo safely.
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp);

    let (host, port) = if host_port.starts_with('[') {
        let Some(end) = host_port.find(']') else {
            return Err(XoError::MitmSsrfBlocked("malformed ipv6 authority".into()));
        };
        let h = host_port.get(1..end).unwrap_or("");
        let tail = host_port.get(end + 1..).unwrap_or("");
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h, p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str.parse::<u16>().unwrap_or(default_port);
        (h, p)
    } else {
        (host_port, default_port)
    };

    if host.is_empty() {
        return Err(XoError::MitmSsrfBlocked("empty host".into()));
    }
    let host_lower = host.to_ascii_lowercase();
    if !allow_private && (host_lower == "localhost" || host_lower.ends_with(".localhost")) {
        return Err(XoError::MitmSsrfBlocked(format!(
            "loopback host '{host_lower}' blocked"
        )));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>()
        && !allow_private
        && is_forbidden_ip(ip)
    {
        return Err(XoError::MitmSsrfBlocked(format!(
            "ip '{ip}' blocked by SSRF policy"
        )));
    }
    Ok((host_lower, port))
}

/// Returns `true` if `ip` is loopback, Fake-IP (`198.18.0.0/15`), link-local,
/// RFC1918 private, or unspecified.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let fake_ip = Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 0), 15);
    let in_fake_ip = fake_ip.is_ok_and(|n| n.contains(&ip));
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || in_fake_ip
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let seg0 = ip.segments()[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || is_unique_local || is_link_local
}
