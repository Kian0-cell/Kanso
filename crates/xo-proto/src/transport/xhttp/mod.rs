//! XHTTP (SplitHTTP) transport aligned with Xray-core specification.
//!
//! - `auto` mode selection: TLS+H2 -> `stream-up`; REALITY -> `stream-one` (or `stream-up`
//!   if `download_settings` is present); otherwise `packet-up`.
//! - `packet-up`: `POST /{path}/{UUID}/{seq}` uplink + `GET /{path}/{UUID}` downlink
//!   (out-of-order `seq` reassembly capped by `XHTTP_MAX_OOO_PACKETS`).
//! - `stream-up`: `POST /{path}/{UUID}` + `GET /{path}/{UUID}`.
//! - `stream-one`: `POST /{path}/` (trailing slash normalized).

pub mod client;
pub mod packet_up;
pub mod padding;
pub mod stream;
pub mod xmux;

pub use client::{XoH2MuxPool, XoXHttpConfig, dial_xhttp_over_io, dial_xhttp_pooled, dial_xhttp_stream};

use xo_core::XoXHttpMode;

/// Resolve `XoXHttpMode::Auto`:
/// - TLS+H2 without `download_settings` -> `stream-up` (zero leaked half-closed conns & higher BDP speed)
/// - REALITY without `download_settings` -> `stream-one`
/// - REALITY with `download_settings` -> `stream-up`
/// - Non-H2 / fallback -> `packet-up` (works behind HTTP/1.1 or buffering proxies)
#[must_use]
pub const fn resolve_xhttp_mode(
    configured: XoXHttpMode,
    is_reality: bool,
    is_tls_h2: bool,
    has_download_settings: bool,
) -> XoXHttpMode {
    match configured {
        XoXHttpMode::Auto => {
            if is_reality {
                if has_download_settings {
                    XoXHttpMode::StreamUp
                } else {
                    XoXHttpMode::StreamOne
                }
            } else if is_tls_h2 {
                XoXHttpMode::StreamUp
            } else {
                XoXHttpMode::PacketUp
            }
        }
        other => other,
    }
}

/// Generate a random RFC 4122 v4 UUID string for correlating XHTTP up/down streams.
pub fn generate_session_uuid() -> Result<String, xo_core::XoError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|e| xo_core::XoError::TransportError(format!("xhttp uuid csprng: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant RFC 4122
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn auto_mode_follows_xray_rules() {
        assert_eq!(resolve_xhttp_mode(XoXHttpMode::Auto, true, false, false), XoXHttpMode::StreamOne);
        assert_eq!(resolve_xhttp_mode(XoXHttpMode::Auto, true, false, true), XoXHttpMode::StreamUp);
        assert_eq!(resolve_xhttp_mode(XoXHttpMode::Auto, false, true, false), XoXHttpMode::StreamUp);
        assert_eq!(resolve_xhttp_mode(XoXHttpMode::Auto, false, false, false), XoXHttpMode::PacketUp);
    }
}
