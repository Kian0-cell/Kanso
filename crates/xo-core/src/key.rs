//! Dual-ID space stable anchors: `XoNodeKey`, `XoRuleKey`, and `XoGroupKey`.

use std::fmt;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::proxy::{XoProtocolSpec, XoProxySpec, XoSecuritySpec, XoTransportSpec};
use crate::rule::XoRuleMatcher;

/// Persistent three-tier stable anchor identifying a proxy node across renames.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct XoNodeKey {
    /// Tier 1: explicit permanent UUID/ID if supplied by user/provider.
    pub explicit_id: Option<String>,
    /// Tier 2: SHA-256 digest of normalized endpoint + credentials + transport + security.
    /// Never includes `display_name`.
    pub endpoint_hash: [u8; 32],
    /// Tier 3: weak anchor name stripped of emoji, decorations, multipliers, and quota labels.
    pub normalized_name: String,
}

impl XoNodeKey {
    /// Build a `XoNodeKey` from canonical endpoint attributes and display name.
    #[must_use]
    pub fn compute(
        explicit_id: Option<String>,
        server: &str,
        port: u16,
        spec: &XoProxySpec,
        display_name: &str,
    ) -> Self {
        let endpoint_hash = compute_endpoint_hash(server, port, spec);
        let normalized_name = normalize_node_name(display_name);
        Self {
            explicit_id,
            endpoint_hash,
            normalized_name,
        }
    }

    /// Returns the hex-encoded `endpoint_hash`.
    #[must_use]
    pub fn endpoint_hash_hex(&self) -> String {
        to_hex(&self.endpoint_hash)
    }
}

/// Canonical SHA-256 hash identifying a rule matcher semantically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct XoRuleKey(pub [u8; 32]);

impl XoRuleKey {
    /// Compute canonical hash for a matcher + `no_resolve` flag.
    #[must_use]
    pub fn from_matcher(matcher: &XoRuleMatcher, no_resolve: bool) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"XORULEKEY:v1\0");
        hash_matcher(&mut hasher, matcher);
        hasher.update([u8::from(no_resolve)]);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_slice());
        Self(out)
    }

    /// Format key as lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }
}

impl fmt::Display for XoRuleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Stable identifier for a proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct XoGroupKey(pub String);

impl XoGroupKey {
    /// Create a normalized group key (trimmed).
    #[must_use]
    pub fn new(name: impl AsRef<str>) -> Self {
        Self(name.as_ref().trim().to_owned())
    }
}

impl fmt::Display for XoGroupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonicalize a domain: ASCII lowercase and strip trailing dot(s) `.`.
#[must_use]
pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Clear host bits on an IP prefix so `192.168.1.5/24` canonicalizes to `192.168.1.0/24`.
#[must_use]
pub fn canonicalize_ipnet(net: IpNet) -> IpNet {
    net.trunc()
}

/// Sort, deduplicate, and merge adjacent/overlapping `(start, end)` port ranges.
#[must_use]
pub fn canonicalize_ports(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    for pair in &mut ranges {
        if pair.0 > pair.1 {
            std::mem::swap(&mut pair.0, &mut pair.1);
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

/// Strip emojis, decorative symbols, rate multipliers (`[1.5x]`, `2x`, `×3`),
/// and remaining quota labels (`剩余 120GB`, `120G`) for weak tier-3 matching.
#[must_use]
pub fn normalize_node_name(raw: &str) -> String {
    // Drop common quota suffix tags starting at "剩余" or "到期" or "expire"
    let mut working = raw.to_owned();
    for marker in ["剩余", "到期", "Expire", "expire", "Traffic", "traffic"] {
        if let Some(idx) = working.find(marker) {
            working.truncate(idx);
        }
    }

    // Keep letters, digits, CJK, ASCII dash/underscore/space; strip emoji & box decorations.
    let mut cleaned = String::with_capacity(working.len());
    let mut prev_space = true;
    for ch in working.chars() {
        let keep = ch.is_ascii_alphanumeric()
            || ch == '-'
            || ch == '_'
            || ch == '.'
            || is_cjk(ch)
            || ch == ' ';
        let is_bracket = matches!(ch, '[' | ']' | '(' | ')' | '{' | '}' | '【' | '】' | '|' | '/');
        if is_bracket || ch.is_whitespace() || !keep {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }

    // Filter out multiplier tokens like `1.5x`, `2x`, `0.1x`, `10x`
    let mut tokens: Vec<&str> = Vec::new();
    for tok in cleaned.split_whitespace() {
        if is_multiplier_token(tok) {
            continue;
        }
        tokens.push(tok);
    }
    tokens.join(" ")
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0x3040..=0x30FF | 0xAC00..=0xD7AF
    )
}

fn is_multiplier_token(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    let Some(num_part) = lower.strip_suffix('x') else {
        return false;
    };
    !num_part.is_empty() && num_part.chars().all(|c| c.is_ascii_digit() || c == '.')
}

fn feed_str(hasher: &mut Sha256, tag: u8, s: &str) {
    hasher.update([tag]);
    hasher.update((s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn feed_opt_str(hasher: &mut Sha256, tag: u8, s: Option<&str>) {
    match s {
        Some(v) => feed_str(hasher, tag, v),
        None => hasher.update([tag, 0xff]),
    }
}

fn compute_endpoint_hash(server: &str, port: u16, spec: &XoProxySpec) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"XONODEKEY:v1\0");
    feed_str(&mut h, 1, spec.protocol.tag());
    feed_str(&mut h, 2, &normalize_domain(server));
    h.update(port.to_le_bytes());

    // Credential & protocol digest
    match &spec.protocol {
        XoProtocolSpec::Direct => {}
        XoProtocolSpec::Reject { drop } => h.update([u8::from(*drop)]),
        XoProtocolSpec::Socks5 {
            username,
            password,
            udp,
        } => {
            feed_opt_str(&mut h, 10, username.as_deref());
            feed_opt_str(&mut h, 11, password.as_deref());
            h.update([u8::from(*udp)]);
        }
        XoProtocolSpec::Http { username, password } => {
            feed_opt_str(&mut h, 10, username.as_deref());
            feed_opt_str(&mut h, 11, password.as_deref());
        }
        XoProtocolSpec::Shadowsocks {
            cipher,
            password,
            plugin,
            udp,
            uot,
        } => {
            feed_str(&mut h, 10, &cipher.to_ascii_lowercase());
            feed_str(&mut h, 11, password);
            if let Some(p) = plugin {
                feed_str(&mut h, 12, &p.name);
                for (k, v) in &p.opts {
                    feed_str(&mut h, 13, k);
                    feed_str(&mut h, 14, v);
                }
            }
            h.update([u8::from(*udp), u8::from(*uot)]);
        }
        XoProtocolSpec::Trojan { password, udp } => {
            feed_str(&mut h, 10, password);
            h.update([u8::from(*udp)]);
        }
        XoProtocolSpec::Vless {
            uuid,
            encryption,
            flow,
            packet_encoding,
            udp,
        } => {
            feed_str(&mut h, 10, &uuid.to_ascii_lowercase());
            feed_str(&mut h, 11, encryption);
            feed_opt_str(&mut h, 12, flow.as_deref());
            feed_opt_str(&mut h, 13, packet_encoding.as_deref());
            h.update([u8::from(*udp)]);
        }
        XoProtocolSpec::Vmess {
            uuid,
            alter_id,
            security_cipher,
            packet_encoding,
            udp,
        } => {
            feed_str(&mut h, 10, &uuid.to_ascii_lowercase());
            h.update(alter_id.to_le_bytes());
            feed_str(&mut h, 11, &security_cipher.to_ascii_lowercase());
            feed_opt_str(&mut h, 12, packet_encoding.as_deref());
            h.update([u8::from(*udp)]);
        }
        XoProtocolSpec::Hysteria2 {
            auth,
            obfs,
            ports,
            ..
        } => {
            feed_str(&mut h, 10, auth);
            if let Some(o) = obfs {
                feed_str(&mut h, 11, &o.kind);
                feed_str(&mut h, 12, &o.password);
            }
            feed_opt_str(&mut h, 13, ports.as_deref());
        }
        XoProtocolSpec::Tuic {
            uuid,
            password,
            congestion_controller,
            udp_relay_mode,
            ..
        } => {
            feed_str(&mut h, 10, &uuid.to_ascii_lowercase());
            feed_str(&mut h, 11, password);
            feed_opt_str(&mut h, 12, congestion_controller.as_deref());
            feed_opt_str(&mut h, 13, udp_relay_mode.as_deref());
        }
        XoProtocolSpec::AnyTls { password, .. } => {
            feed_str(&mut h, 10, password);
        }
        XoProtocolSpec::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            reserved,
            ..
        } => {
            feed_str(&mut h, 10, private_key);
            feed_str(&mut h, 11, peer_public_key);
            feed_opt_str(&mut h, 12, pre_shared_key.as_deref());
            if let Some(r) = reserved {
                h.update(*r);
            }
        }
    }

    // Security layer digest
    feed_str(&mut h, 20, spec.security.tag());
    match &spec.security {
        XoSecuritySpec::None | XoSecuritySpec::Noise => {}
        XoSecuritySpec::Tls {
            sni,
            alpn,
            fingerprint,
            skip_cert_verify,
            ech_config,
            pin_sha256,
        } => {
            feed_opt_str(&mut h, 21, sni.as_deref());
            for a in alpn {
                feed_str(&mut h, 22, a);
            }
            feed_opt_str(&mut h, 23, fingerprint.as_deref());
            h.update([u8::from(*skip_cert_verify)]);
            feed_opt_str(&mut h, 24, ech_config.as_deref());
            feed_opt_str(&mut h, 25, pin_sha256.as_deref());
        }
        XoSecuritySpec::Reality {
            sni,
            fingerprint,
            public_key,
            short_id,
            spider_x,
            support_x25519_mlkem768,
        } => {
            feed_str(&mut h, 21, &normalize_domain(sni));
            feed_opt_str(&mut h, 22, fingerprint.as_deref());
            feed_str(&mut h, 23, public_key);
            feed_str(&mut h, 24, short_id);
            feed_opt_str(&mut h, 25, spider_x.as_deref());
            h.update([u8::from(*support_x25519_mlkem768)]);
        }
    }

    // Transport layer digest
    feed_str(&mut h, 30, spec.transport.tag());
    match &spec.transport {
        XoTransportSpec::Tcp | XoTransportSpec::Udp | XoTransportSpec::Quic => {}
        XoTransportSpec::WebSocket { path, headers, .. } => {
            feed_str(&mut h, 31, path);
            for (k, v) in headers {
                feed_str(&mut h, 32, &k.to_ascii_lowercase());
                feed_str(&mut h, 33, v);
            }
        }
        XoTransportSpec::Grpc {
            service_name,
            authority,
            multi_mode,
        } => {
            feed_str(&mut h, 31, service_name);
            feed_opt_str(&mut h, 32, authority.as_deref());
            h.update([u8::from(*multi_mode)]);
        }
        XoTransportSpec::HttpUpgrade {
            path,
            host,
            headers,
        } => {
            feed_str(&mut h, 31, path);
            feed_opt_str(&mut h, 32, host.as_deref());
            for (k, v) in headers {
                feed_str(&mut h, 33, &k.to_ascii_lowercase());
                feed_str(&mut h, 34, v);
            }
        }
        XoTransportSpec::XHttp { mode, path, host, .. } => {
            h.update([*mode as u8]);
            feed_str(&mut h, 31, path);
            feed_opt_str(&mut h, 32, host.as_deref());
        }
    }

    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

fn hash_matcher(h: &mut Sha256, m: &XoRuleMatcher) {
    feed_str(h, 0, m.type_name());
    match m {
        XoRuleMatcher::Domain { value }
        | XoRuleMatcher::DomainSuffix { value }
        | XoRuleMatcher::DomainKeyword { value } => {
            feed_str(h, 1, &normalize_domain(value));
        }
        XoRuleMatcher::DomainWildcard { pattern }
        | XoRuleMatcher::DomainSetWildcard { pattern } => {
            feed_str(h, 1, &normalize_domain(pattern));
        }
        XoRuleMatcher::DomainRegex { pattern } | XoRuleMatcher::UrlRegex { pattern } => {
            feed_str(h, 1, pattern);
        }
        XoRuleMatcher::IpCidr { net } | XoRuleMatcher::SrcIpCidr { net } => {
            let c = canonicalize_ipnet(*net);
            feed_str(h, 1, &c.to_string());
        }
        XoRuleMatcher::GeoIp { country } => {
            feed_str(h, 1, &country.to_ascii_uppercase());
        }
        XoRuleMatcher::IpAsn { asn } => {
            h.update(asn.to_le_bytes());
        }
        XoRuleMatcher::DstPort { ports } | XoRuleMatcher::SrcPort { ports } => {
            let norm = canonicalize_ports(ports.clone());
            h.update((norm.len() as u64).to_le_bytes());
            for (s, e) in norm {
                h.update(s.to_le_bytes());
                h.update(e.to_le_bytes());
            }
        }
        XoRuleMatcher::Network { network } | XoRuleMatcher::Protocol { protocol: network } => {
            feed_str(h, 1, &network.to_ascii_lowercase());
        }
        XoRuleMatcher::ProcessName { name } => feed_str(h, 1, name),
        XoRuleMatcher::ProcessPath { path } => feed_str(h, 1, path),
        XoRuleMatcher::UserAgent { pattern } => feed_str(h, 1, pattern),
        XoRuleMatcher::And { items } | XoRuleMatcher::Or { items } => {
            h.update((items.len() as u64).to_le_bytes());
            for item in items {
                hash_matcher(h, item);
            }
        }
        XoRuleMatcher::Not { item } => hash_matcher(h, item),
        XoRuleMatcher::SubRuleCall { name } => feed_str(h, 1, name.trim()),
        XoRuleMatcher::Final => {}
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) = (HEX.get((b >> 4) as usize), HEX.get((b & 0x0f) as usize)) {
            s.push(hi as char);
            s.push(lo as char);
        }
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::rule::XoRuleModifiers;

    #[test]
    fn rule_key_canonicalizes_domain_cidr_and_ports() {
        let k1 = XoRuleKey::from_matcher(
            &XoRuleMatcher::DomainSuffix {
                value: "Example.COM.".into(),
            },
            false,
        );
        let k2 = XoRuleKey::from_matcher(
            &XoRuleMatcher::DomainSuffix {
                value: "example.com".into(),
            },
            false,
        );
        assert_eq!(k1, k2);

        let k_no_resolve = XoRuleKey::from_matcher(
            &XoRuleMatcher::DomainSuffix {
                value: "example.com".into(),
            },
            true,
        );
        assert_ne!(k1, k_no_resolve);

        let ip1 = XoRuleKey::from_matcher(
            &XoRuleMatcher::IpCidr {
                net: "192.168.1.42/24".parse().unwrap(),
            },
            true,
        );
        let ip2 = XoRuleKey::from_matcher(
            &XoRuleMatcher::IpCidr {
                net: "192.168.1.0/24".parse().unwrap(),
            },
            true,
        );
        assert_eq!(ip1, ip2);

        let p1 = XoRuleKey::from_matcher(
            &XoRuleMatcher::DstPort {
                ports: vec![(443, 443), (80, 80), (443, 443)],
            },
            false,
        );
        let p2 = XoRuleKey::from_matcher(
            &XoRuleMatcher::DstPort {
                ports: vec![(80, 80), (443, 443)],
            },
            false,
        );
        assert_eq!(p1, p2);
        let _ = XoRuleModifiers::default();
    }

    #[test]
    fn node_key_ignores_display_name_and_normalizes_decorations() {
        let spec = XoProxySpec {
            protocol: XoProtocolSpec::Trojan {
                password: "secret".into(),
                udp: true,
            },
            security: XoSecuritySpec::Tls {
                sni: Some("edge.example.com".into()),
                alpn: vec!["h2".into()],
                fingerprint: Some("chrome".into()),
                skip_cert_verify: false,
                ech_config: None,
                pin_sha256: None,
            },
            transport: XoTransportSpec::Tcp,
        };
        let a = XoNodeKey::compute(None, "Edge.Example.COM", 443, &spec, "🇺🇸 US-01 [1.5x] 剩余 120GB");
        let b = XoNodeKey::compute(None, "edge.example.com.", 443, &spec, "US-01 Premium 2x");
        assert_eq!(a.endpoint_hash, b.endpoint_hash);
        assert_eq!(a.normalized_name, "us-01");
    }
}
