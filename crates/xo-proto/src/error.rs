//! Protocol error helpers and plaintext outbound safety checks.

use std::net::IpAddr;

use xo_core::XoError;

/// Map an `std::io::Error` into `XoError`.
#[must_use]
pub fn map_io_err(context: &str, err: std::io::Error) -> XoError {
    XoError::Io(format!("{context}: {err}"))
}

/// Returns `true` if `host` is a loopback, private, link-local, or `.local`/`.localhost` target.
#[must_use]
pub fn is_private_or_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean == "localhost" || clean.ends_with(".local") || clean.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
        };
    }
    false
}
