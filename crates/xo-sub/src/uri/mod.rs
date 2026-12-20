//! Multi-protocol proxy URI importer with Base64 subscription auto-detection
//! and redacted error isolation.

pub mod hysteria2;
pub mod ss;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use xo_core::{XoError, XoImportWarning, XoProxyNodeIR};

/// Result of importing a multi-line or Base64-encoded URI subscription.
#[derive(Debug, Clone, Default)]
pub struct XoUriImportResult {
    /// Successfully parsed proxy nodes.
    pub nodes: Vec<XoProxyNodeIR>,
    /// Redacted warnings for any malformed lines (guaranteed free of raw secrets).
    pub warnings: Vec<XoImportWarning>,
}

/// Decode a standard or URL-safe Base64 string, tolerating missing padding and whitespace.
pub(crate) fn decode_base64_lenient(input: &str) -> Result<Vec<u8>, XoError> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(XoError::UriInvalid("empty base64 payload".into()));
    }
    STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|_| XoError::UriInvalid("invalid base64 encoding".into()))
}

/// Percent-decode a UTF-8 field cleanly.
pub(crate) fn pct_decode(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

/// Parse URL query pairs into a deterministic `BTreeMap`.
pub(crate) fn parse_query_map(url: &url::Url) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in url.query_pairs() {
        map.insert(k.to_ascii_lowercase(), v.into_owned());
    }
    map
}

/// Parse a URI subscription string (single URI, newline-delimited URIs, or whole-body Base64).
#[must_use]
pub fn parse_uri_subscription(input: &str) -> XoUriImportResult {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return XoUriImportResult::default();
    }

    // Auto-detect whole-payload Base64 if no known scheme appears directly.
    let expanded = if !contains_known_scheme(trimmed) {
        if let Ok(decoded) = decode_base64_lenient(trimmed) {
            if let Ok(text) = String::from_utf8(decoded) {
                if contains_known_scheme(&text) {
                    text
                } else {
                    trimmed.to_owned()
                }
            } else {
                trimmed.to_owned()
            }
        } else {
            trimmed.to_owned()
        }
    } else {
        trimmed.to_owned()
    };

    let mut result = XoUriImportResult::default();
    for (idx, raw_line) in expanded.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let line_no = idx + 1;
        let scheme = extract_scheme(line);
        match dispatch_single_uri(line, &scheme) {
            Ok(node) => result.nodes.push(node),
            Err(err) => {
                // Redact any secrets/userinfo/query params before surfacing.
                result
                    .warnings
                    .push(XoImportWarning::redacted(line_no, scheme, err.code(), &err.to_string()));
            }
        }
    }
    result
}

fn contains_known_scheme(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "vless://",
        "vmess://",
        "ss://",
        "trojan://",
        "hysteria2://",
        "hy2://",
        "tuic://",
    ]
    .iter()
    .any(|s| lower.contains(s))
}

fn extract_scheme(line: &str) -> String {
    line.split_once("://")
        .map(|(s, _)| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "unknown".into())
}

fn dispatch_single_uri(line: &str, scheme: &str) -> Result<XoProxyNodeIR, XoError> {
    match scheme {
        "vless" => vless::parse_vless(line),
        "vmess" => vmess::parse_vmess(line),
        "ss" => ss::parse_ss(line),
        "trojan" => trojan::parse_trojan(line),
        "hysteria2" | "hy2" => hysteria2::parse_hysteria2(line),
        "tuic" => tuic::parse_tuic(line),
        other => Err(XoError::UriInvalid(format!("unsupported scheme '{other}'"))),
    }
}

/// Normalize host string from `url::Url` (stripping IPv6 square brackets).
pub(crate) fn clean_url_host(url: &url::Url) -> Result<String, XoError> {
    let host = url
        .host_str()
        .ok_or_else(|| XoError::UriInvalid("URI missing host".into()))?;
    Ok(host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn imports_all_six_schemes_and_isolates_malformed_lines_redacted() {
        let lines = [
            "vless://11111111-1111-4111-8111-111111111111@[2001:db8::1]:443?encryption=none&security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=01234567&support-x25519mlkem768=true&type=xhttp&mode=packet-up&path=%2Fxhttp&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%7D#VLESS-v6",
            "vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3MtQSIsImFkZCI6ImV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMTExMS00MTExLTgxMTEtMTExMTExMTExMTExIiwiYWlkIjoiMCIsInNjeSI6ImFlcy0xMjgtZ2NtIiwibmV0Ijoid3MiLCJwYXRoIjoiL3dzIiwidGxzIjoidGxzIiwic25pIjoiZXhhbXBsZS5jb20ifQ",
            "ss://2022-blake3-aes-128-gcm:SUPER_SECRET_KEY_123@ss.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-2022",
            "trojan://MY_TROJAN_PASS@tr.example.com:443?peer=sni.example.com&fp=safari#Trojan-A",
            "hy2://HY2_AUTH@hy.example.com:443?sni=hy.example.com&mport=20000-40000&obfs=salamander&obfs-password=OBFS_PW&pinSHA256=AB%3ACD&up=50&down=200#Hy2-A",
            "tuic://11111111-1111-4111-8111-111111111111:TUIC_PW@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&sni=tuic.example.com#TUIC-A",
            "vless://SUPER_SECRET_UUID@badhost:notaport?pbk=SECRET_PBK#Broken1",
            "ss://SECRET_CREDS_HERE@@broken#Broken2",
        ]
        .join("\n");

        let res = parse_uri_subscription(&lines);
        assert_eq!(res.nodes.len(), 6);
        assert_eq!(res.warnings.len(), 2);
        for w in &res.warnings {
            assert!(!w.message.contains("SUPER_SECRET_UUID"));
            assert!(!w.message.contains("SECRET_PBK"));
            assert!(!w.message.contains("SECRET_CREDS_HERE"));
        }

        // Verify Base64-wrapped subscription works too
        let b64 = STANDARD_NO_PAD.encode(lines.as_bytes());
        let res_b64 = parse_uri_subscription(&b64);
        assert_eq!(res_b64.nodes.len(), 6);
        assert_eq!(res_b64.warnings.len(), 2);
    }
}
