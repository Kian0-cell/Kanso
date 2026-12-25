//! XHTTP padding helpers (`Referer ?x_padding=` generation, `X-Padding` header validation,
//! `noGRPCHeader` and `noSSEHeader` controls).

use xo_core::XoError;

/// Default XHTTP padding length bounds (`100..=1000`).
pub const DEFAULT_X_PADDING_MIN: usize = 100;
/// Default XHTTP padding length upper bound.
pub const DEFAULT_X_PADDING_MAX: usize = 1000;

/// Parse an `xPaddingBytes` range string like `"100-1000"` or `"256"`.
#[must_use]
pub fn parse_padding_range(spec: Option<&str>) -> (usize, usize) {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return (DEFAULT_X_PADDING_MIN, DEFAULT_X_PADDING_MAX);
    };
    if let Some((a, b)) = raw.split_once('-')
        && let (Ok(min_v), Ok(max_v)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>())
    {
        return (min_v.min(max_v), max_v.max(min_v));
    }
    if let Ok(exact) = raw.parse::<usize>() {
        return (exact, exact);
    }
    (DEFAULT_X_PADDING_MIN, DEFAULT_X_PADDING_MAX)
}

/// Generate a CSPRNG high-entropy URL-safe alphanumeric `x_padding` token within
/// `[min_len, max_len]` so DPI cannot fingerprint repeating-byte padding patterns.
pub fn generate_x_padding(min_len: usize, max_len: usize) -> Result<String, XoError> {
    const ALPHABET: &[u8; 62] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let span = max_len.saturating_sub(min_len);
    let len = if span == 0 {
        min_len
    } else {
        let mut r = [0u8; 4];
        getrandom::fill(&mut r)
            .map_err(|e| XoError::TransportError(format!("x_padding csprng: {e}")))?;
        let offset = (u32::from_le_bytes(r) as usize) % (span.saturating_add(1));
        min_len.saturating_add(offset)
    }
    .min(8192);

    let mut raw = vec![0u8; len];
    getrandom::fill(&mut raw)
        .map_err(|e| XoError::TransportError(format!("x_padding entropy: {e}")))?;
    let mut out = String::with_capacity(len);
    for b in raw {
        let ch = ALPHABET
            .get((b as usize) % ALPHABET.len())
            .copied()
            .unwrap_or(b'x');
        out.push(ch as char);
    }
    Ok(out)
}

/// Build the `Referer` header URL containing `?x_padding=...`.
#[must_use]
pub fn build_padding_referer(host: &str, path: &str, padding: &str) -> String {
    let norm_path = if path.starts_with('/') {
        path
    } else {
        "/"
    };
    format!("https://{host}{norm_path}?x_padding={padding}")
}

/// Validate a server response `X-Padding` header falls within configured bounds.
pub fn validate_response_x_padding(header_val: Option<&str>, min_len: usize, max_len: usize) -> Result<(), XoError> {
    let Some(val) = header_val else {
        return Ok(());
    };
    let len = val.len();
    if len < min_len || len > max_len.max(4096) {
        return Err(XoError::TransportError(format!(
            "invalid X-Padding length {len} (expected {min_len}..={max_len})"
        )));
    }
    Ok(())
}

/// Header options controlling gRPC/SSE masquerade headers on XHTTP requests/responses.
#[derive(Debug, Clone, Copy, Default)]
pub struct XoXHttpHeaderOpts {
    /// Suppress default `Content-Type: application/grpc` on uplink requests.
    pub no_grpc_header: bool,
    /// Suppress default `text/event-stream` expectation on downlink responses.
    pub no_sse_header: bool,
}
