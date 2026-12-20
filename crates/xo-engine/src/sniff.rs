//! Lightweight on-demand HTTP `Host` and TLS `ClientHello` SNI sniffer.

use xo_tls::{XoTlsRecordReassembler, parse_client_hello};

/// Sniffed application protocol metadata extracted from initial stream bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoSniffResult {
    /// Detected protocol tag (`"tls"` or `"http"`).
    pub protocol: &'static str,
    /// Extracted hostname (ASCII lowercased, trailing `.` stripped).
    pub domain: String,
}

/// Inspect initial peeked bytes for a TLS SNI or HTTP/1.1 `Host` header.
///
/// Honors `skip_domains` (exact or suffix match) so sensitive pinned domains
/// are never overridden.
#[must_use]
pub fn sniff_prefix(bytes: &[u8], skip_domains: &[String]) -> Option<XoSniffResult> {
    if bytes.is_empty() {
        return None;
    }

    // 1. TLS ClientHello (record content type 0x16)
    let detected = if bytes.first().copied() == Some(0x16) {
        let mut re = XoTlsRecordReassembler::new();
        let rec = re.push(bytes).ok().flatten()?;
        let parsed = parse_client_hello(&rec).ok()?;
        let sni = parsed.sni?;
        let norm = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        Some(XoSniffResult {
            protocol: "tls",
            domain: norm,
        })
    } else {
        // 2. Plain HTTP/1.x Host header
        sniff_http_host(bytes).map(|domain| XoSniffResult {
            protocol: "http",
            domain,
        })
    }?;

    if detected.domain.is_empty() {
        return None;
    }
    if skip_domains.iter().any(|skip| {
        let s = skip.trim().trim_end_matches('.').to_ascii_lowercase();
        !s.is_empty() && (detected.domain == s || detected.domain.ends_with(&format!(".{s}")))
    }) {
        return None;
    }
    Some(detected)
}

fn sniff_http_host(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let first = text.lines().next()?;
    let is_http = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "]
        .iter()
        .any(|m| first.starts_with(m));
    if !is_http {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let host = v
                .trim()
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !host.is_empty() {
                return Some(host);
            }
        }
    }
    None
}
