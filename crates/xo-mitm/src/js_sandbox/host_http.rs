//! Anti-SSRF & anti-recursion validator for script `$httpClient` / `$task.fetch` calls.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::Ipv4Net;
use tokio::net::{TcpStream, lookup_host};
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

/// Resolve `(host, port)` and verify **every** returned `SocketAddr` against
/// `is_forbidden_ip` to defeat DNS rebinding (TOCTOU) attacks.
pub async fn resolve_and_validate_socket_addrs(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, XoError> {
    let resolved: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|e| XoError::MitmSsrfBlocked(format!("DNS resolve '{host}:{port}' failed: {e}")))?
        .collect();
    if resolved.is_empty() {
        return Err(XoError::MitmSsrfBlocked(format!(
            "DNS resolve '{host}:{port}' returned zero addresses"
        )));
    }
    if !allow_private {
        for addr in &resolved {
            if is_forbidden_ip(addr.ip()) {
                return Err(XoError::MitmSsrfBlocked(format!(
                    "resolved IP '{}' for host '{host}' blocked by SSRF policy (DNS rebinding guard)",
                    addr.ip()
                )));
            }
        }
    }
    Ok(resolved)
}

/// Validate a script subrequest URL, resolve DNS, reject if any returned IP is forbidden,
/// and dial **directly to the validated pinned `SocketAddr`** so a second DNS lookup
/// cannot rebind to a private/loopback/Fake-IP address.
pub async fn safe_connect_tcp(
    raw_url: &str,
    allow_private: bool,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr, String, u16), XoError> {
    let (host, port) = validate_subrequest_url(raw_url, allow_private)?;
    let addrs = resolve_and_validate_socket_addrs(&host, port, allow_private).await?;
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, addr, host, port)),
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(_) => last_err = Some(format!("connect {addr} timed out")),
        }
    }
    Err(XoError::MitmSsrfBlocked(format!(
        "safe_connect_tcp failed for '{host}:{port}': {}",
        last_err.unwrap_or_else(|| "no reachable address".into())
    )))
}

/// Validate an HTTP redirect `Location` target against the same SSRF policy so
/// 301/302/303/307/308 responses cannot bounce into loopback, RFC1918, or Fake-IP.
pub fn validate_redirect_location(
    location: &str,
    current_url: &str,
    allow_private: bool,
) -> Result<(String, u16), XoError> {
    let trimmed = location.trim();
    if trimmed.contains("://") {
        validate_subrequest_url(trimmed, allow_private)
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        let scheme = current_url
            .split_once("://")
            .map_or("https", |(s, _)| s);
        validate_subrequest_url(&format!("{scheme}://{rest}"), allow_private)
    } else {
        // Relative redirect stays on the already-validated origin.
        validate_subrequest_url(current_url, allow_private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dns_rebinding_guard_blocks_loopback_and_redirects() {
        assert!(resolve_and_validate_socket_addrs("127.0.0.1", 80, false).await.is_err());
        assert!(resolve_and_validate_socket_addrs("198.18.0.1", 80, false).await.is_err());
        assert!(validate_redirect_location("http://127.0.0.1:8080/admin", "https://example.com", false).is_err());
        assert!(validate_redirect_location("http://198.18.0.5/secret", "https://example.com", false).is_err());
        assert!(validate_redirect_location("https://example.com/v2", "https://example.com/v1", false).is_ok());
        assert!(validate_redirect_location("/v2", "https://example.com/v1", false).is_ok());
    }
}
