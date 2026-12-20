//! Clash/Mihomo YAML parser backed exclusively by `serde-saphyr` (never `serde_yaml`).
//!
//! Features:
//! - Explicit `budget!` limits (tightened under `ios-low-mem`) against billion-laughs bombs.
//! - `leading_zero_numbers_as_strings: true` so `short-id: 01234567` never becomes octal/int.
//! - Duplicate mapping keys detected in a single pass via `DuplicateKeyPolicy::PassThrough`
//!   and recorded as `XoLintIssue` warnings (`XO_DUP_KEY`) with `LastWins` semantics.
//! - Anchors (`&`), aliases (`*`), and merge keys (`<<`) supported natively by `serde-saphyr`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_saphyr::options::DuplicateKeyPolicy;
use tracing::warn;
use xo_core::key::XoGroupKey;
use xo_core::{
    XoDnsPolicyIR, XoError, XoGroupOverrideStrategy, XoHy2Obfs, XoLintIssue, XoLintSeverity,
    XoNodeKey, XoProfileIR, XoProtocolSpec, XoProxyGroupIR, XoProxyGroupKind, XoProxyNodeIR,
    XoProxySpec, XoRuleSetFormat, XoRuleSetSource, XoSecuritySpec, XoSsPlugin, XoSubRuleBlockIR,
    XoTransportSpec, XoXHttpExtra, XoXHttpMode, XoXHttpXMux, XoYamlLimits,
};

use crate::rule_parse::parse_rule_line;

/// Output of parsing a Clash/Mihomo YAML subscription.
#[derive(Debug, Clone)]
pub struct XoYamlParseResult {
    /// Normalized IR profile.
    pub profile: XoProfileIR,
    /// Non-fatal warnings (duplicate keys, skipped malformed items, unknown fields).
    pub warnings: Vec<XoLintIssue>,
}

/// Lossless intermediate YAML value that preserves duplicate-key observations.
#[derive(Debug, Clone)]
enum RawYaml {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(String),
    Str(String),
    Seq(Vec<RawYaml>),
    Map(BTreeMap<String, RawYaml>, Vec<String>),
}

impl RawYaml {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_string_lossy(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.clone()),
            Self::Int(i) => Some(i.to_string()),
            Self::Uint(u) => Some(u.to_string()),
            Self::Float(f) => Some(f.clone()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Null | Self::Seq(_) | Self::Map(_, _) => None,
        }
    }

    fn as_u16(&self) -> Option<u16> {
        match self {
            Self::Uint(u) => u16::try_from(*u).ok(),
            Self::Int(i) => u16::try_from(*i).ok(),
            Self::Str(s) => s.trim().parse::<u16>().ok(),
            _ => None,
        }
    }

    fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Uint(u) => u32::try_from(*u).ok(),
            Self::Int(i) => u32::try_from(*i).ok(),
            Self::Str(s) => s.trim().parse::<u32>().ok(),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(u) => Some(*u),
            Self::Int(i) => u64::try_from(*i).ok(),
            Self::Str(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" | "1" => Some(true),
                "false" | "no" | "0" => Some(false),
                _ => None,
            },
            Self::Uint(0) | Self::Int(0) => Some(false),
            Self::Uint(1) | Self::Int(1) => Some(true),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&BTreeMap<String, RawYaml>> {
        match self {
            Self::Map(m, _) => Some(m),
            _ => None,
        }
    }

    fn as_seq(&self) -> Option<&[RawYaml]> {
        match self {
            Self::Seq(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    fn collect_dup_warnings(&self, path: &str, out: &mut Vec<XoLintIssue>) {
        match self {
            Self::Map(map, dups) => {
                for key in dups {
                    let loc = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    out.push(XoLintIssue {
                        severity: XoLintSeverity::Warning,
                        code: "XO_DUP_KEY".into(),
                        message: format!("duplicate YAML mapping key '{loc}' (last value wins)"),
                        rule_id: None,
                        location: Some(loc),
                    });
                }
                for (k, v) in map {
                    let next = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    v.collect_dup_warnings(&next, out);
                }
            }
            Self::Seq(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let next = format!("{path}[{idx}]");
                    item.collect_dup_warnings(&next, out);
                }
            }
            _ => {}
        }
    }
}

impl<'de> Deserialize<'de> for RawYaml {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawVisitor;

        impl<'de> Visitor<'de> for RawVisitor {
            type Value = RawYaml;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid YAML value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(RawYaml::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(RawYaml::Int(v))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(RawYaml::Uint(v))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(RawYaml::Float(v.to_string()))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RawYaml::Str(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(RawYaml::Str(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(RawYaml::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RawYaml::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                RawYaml::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element::<RawYaml>()? {
                    out.push(elem);
                }
                Ok(RawYaml::Seq(out))
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = BTreeMap::new();
                let mut seen = HashSet::new();
                let mut dups = Vec::new();
                while let Some((k, v)) = access.next_entry::<RawYaml, RawYaml>()? {
                    let key_str = k.as_string_lossy().unwrap_or_default();
                    if !seen.insert(key_str.clone()) {
                        dups.push(key_str.clone());
                    }
                    map.insert(key_str, v);
                }
                Ok(RawYaml::Map(map, dups))
            }
        }

        deserializer.deserialize_any(RawVisitor)
    }
}

/// Parse a Clash/Mihomo YAML subscription document into `XoProfileIR`.
pub fn parse_clash_yaml(input: &str, limits: &XoYamlLimits) -> Result<XoYamlParseResult, XoError> {
    if input.trim().is_empty() {
        return Err(XoError::YamlSyntax("empty YAML document".into()));
    }

    let opts = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_documents: limits.max_documents,
            max_nodes: limits.max_nodes,
            max_events: limits.max_events,
            max_aliases: limits.max_aliases,
            max_anchors: limits.max_anchors,
            max_merge_keys: limits.max_merge_keys,
            max_depth: limits.max_depth,
        },
        duplicate_keys: DuplicateKeyPolicy::PassThrough,
        leading_zero_numbers_as_strings: true,
    };

    let root: RawYaml = serde_saphyr::from_str_with_options(input, opts).map_err(classify_yaml_err)?;

    let mut warnings = Vec::new();
    root.collect_dup_warnings("", &mut warnings);
    for w in &warnings {
        warn!(target: "xo::sub", code = %w.code, location = ?w.location, "{}", w.message);
    }

    let Some(map) = root.as_map() else {
        return Err(XoError::YamlSyntax(
            "top-level YAML value must be a mapping".into(),
        ));
    };

    let mut profile = XoProfileIR::default();
    if let Some(name) = map.get("name").and_then(RawYaml::as_str) {
        profile.name = Some(name.to_owned());
    }

    // Proxies
    if let Some(proxies_seq) = map.get("proxies").and_then(RawYaml::as_seq) {
        for (idx, item) in proxies_seq.iter().enumerate() {
            match parse_proxy_entry(item) {
                Ok(node) => profile.proxies.push(node),
                Err(err) => warnings.push(XoLintIssue {
                    severity: XoLintSeverity::Warning,
                    code: err.code().to_owned(),
                    message: format!("skipped proxy at index {idx}: {err}"),
                    rule_id: None,
                    location: Some(format!("proxies[{idx}]")),
                }),
            }
        }
    }

    // Proxy groups
    if let Some(groups_seq) = map.get("proxy-groups").and_then(RawYaml::as_seq) {
        for (idx, item) in groups_seq.iter().enumerate() {
            if let Some(group) = parse_proxy_group(item) {
                profile.proxy_groups.push(group);
            } else {
                warnings.push(XoLintIssue {
                    severity: XoLintSeverity::Warning,
                    code: "XO_YAML_SYNTAX".into(),
                    message: format!("skipped malformed proxy-group at index {idx}"),
                    rule_id: None,
                    location: Some(format!("proxy-groups[{idx}]")),
                });
            }
        }
    }

    // Rule providers
    if let Some(rp_map) = map.get("rule-providers").and_then(RawYaml::as_map) {
        for (name, val) in rp_map {
            if let Some(src) = parse_rule_provider(name, val) {
                profile.rule_providers.insert(name.clone(), src);
            }
        }
    }

    // Sub-rules
    if let Some(sr_map) = map.get("sub-rules").and_then(RawYaml::as_map) {
        for (block_name, val) in sr_map {
            let mut block_rules = Vec::new();
            if let Some(seq) = val.as_seq() {
                for (idx, entry) in seq.iter().enumerate() {
                    if let Some(line) = entry.as_str() {
                        match parse_rule_line(line) {
                            Ok(r) => block_rules.push(r),
                            Err(e) => warnings.push(XoLintIssue {
                                severity: XoLintSeverity::Warning,
                                code: e.code().to_owned(),
                                message: format!("sub-rule '{block_name}[{idx}]': {e}"),
                                rule_id: None,
                                location: Some(format!("sub-rules.{block_name}[{idx}]")),
                            }),
                        }
                    }
                }
            }
            profile.sub_rules.insert(
                block_name.clone(),
                XoSubRuleBlockIR {
                    name: block_name.clone(),
                    rules: block_rules,
                },
            );
        }
    }

    // Rules
    if let Some(rules_seq) = map.get("rules").and_then(RawYaml::as_seq) {
        for (idx, entry) in rules_seq.iter().enumerate() {
            if let Some(line) = entry.as_str() {
                match parse_rule_line(line) {
                    Ok(r) => profile.rules.push(r),
                    Err(e) => warnings.push(XoLintIssue {
                        severity: XoLintSeverity::Warning,
                        code: e.code().to_owned(),
                        message: format!("skipped rule[{idx}]: {e}"),
                        rule_id: None,
                        location: Some(format!("rules[{idx}]")),
                    }),
                }
            }
        }
    }

    // DNS policy
    if let Some(dns_map) = map.get("dns").and_then(RawYaml::as_map) {
        profile.dns = parse_dns_policy(dns_map);
    }

    Ok(XoYamlParseResult { profile, warnings })
}

fn classify_yaml_err(err: serde_saphyr::Error) -> XoError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("budget")
        || lower.contains("alias")
        || lower.contains("anchor")
        || lower.contains("limit")
        || lower.contains("depth")
        || lower.contains("billion")
        || lower.contains("too many")
        || lower.contains("exceed")
    {
        XoError::YamlBudget(msg)
    } else {
        XoError::YamlSyntax(msg)
    }
}

fn parse_proxy_entry(val: &RawYaml) -> Result<XoProxyNodeIR, XoError> {
    let map = val
        .as_map()
        .ok_or_else(|| XoError::YamlSyntax("proxy entry must be a mapping".into()))?;
    let name = get_str(map, &["name"])
        .ok_or_else(|| XoError::YamlSyntax("proxy missing 'name'".into()))?;
    let kind = get_str(map, &["type"])
        .ok_or_else(|| XoError::YamlSyntax(format!("proxy '{name}' missing 'type'")))?
        .to_ascii_lowercase();
    let server = get_str(map, &["server"]).unwrap_or_default();
    let port = map.get("port").and_then(RawYaml::as_u16).unwrap_or(0);
    let udp = map.get("udp").and_then(RawYaml::as_bool).unwrap_or(true);
    let explicit_id = get_str(map, &["id", "xo-id"]);
    let dialer_proxy = get_str(map, &["dialer-proxy"]);

    let protocol = match kind.as_str() {
        "direct" => XoProtocolSpec::Direct,
        "reject" => XoProtocolSpec::Reject { drop: false },
        "reject-drop" => XoProtocolSpec::Reject { drop: true },
        "socks5" => XoProtocolSpec::Socks5 {
            username: get_str(map, &["username"]),
            password: get_str(map, &["password"]),
            udp,
        },
        "http" => XoProtocolSpec::Http {
            username: get_str(map, &["username"]),
            password: get_str(map, &["password"]),
        },
        "ss" | "shadowsocks" => {
            let cipher = get_str(map, &["cipher", "method"]).unwrap_or_default();
            let password = get_str(map, &["password"]).unwrap_or_default();
            let uot = map
                .get("udp-over-tcp")
                .and_then(RawYaml::as_bool)
                .unwrap_or(false);
            let plugin = parse_ss_plugin(map);
            XoProtocolSpec::Shadowsocks {
                cipher,
                password,
                plugin,
                udp,
                uot,
            }
        }
        "trojan" => XoProtocolSpec::Trojan {
            password: get_str(map, &["password"]).unwrap_or_default(),
            udp,
        },
        "vless" => XoProtocolSpec::Vless {
            uuid: get_str(map, &["uuid"]).unwrap_or_default().to_ascii_lowercase(),
            encryption: get_str(map, &["encryption"]).unwrap_or_else(|| "none".into()),
            flow: get_str(map, &["flow"]).filter(|s| !s.is_empty()),
            packet_encoding: get_str(map, &["packet-encoding"]),
            udp,
        },
        "vmess" => XoProtocolSpec::Vmess {
            uuid: get_str(map, &["uuid"]).unwrap_or_default().to_ascii_lowercase(),
            alter_id: map
                .get("alterId")
                .or_else(|| map.get("alter-id"))
                .and_then(RawYaml::as_u16)
                .unwrap_or(0),
            security_cipher: get_str(map, &["cipher", "security"]).unwrap_or_else(|| "auto".into()),
            packet_encoding: get_str(map, &["packet-encoding"]),
            udp,
        },
        "hysteria2" | "hy2" => {
            let obfs = get_str(map, &["obfs"]).map(|kind| XoHy2Obfs {
                kind,
                password: get_str(map, &["obfs-password"]).unwrap_or_default(),
            });
            let up_mbps = get_str(map, &["up"]).and_then(|s| parse_bandwidth_mbps(&s));
            let down_mbps = get_str(map, &["down"]).and_then(|s| parse_bandwidth_mbps(&s));
            XoProtocolSpec::Hysteria2 {
                auth: get_str(map, &["password", "auth"]).unwrap_or_default(),
                obfs,
                up_mbps,
                down_mbps,
                ports: get_str(map, &["ports", "mport"]),
                hop_interval_secs: map
                    .get("hop-interval")
                    .and_then(RawYaml::as_u64),
                udp,
            }
        }
        "tuic" => XoProtocolSpec::Tuic {
            uuid: get_str(map, &["uuid"]).unwrap_or_default().to_ascii_lowercase(),
            password: get_str(map, &["password"]).unwrap_or_default(),
            congestion_controller: get_str(map, &["congestion-controller"]),
            udp_relay_mode: get_str(map, &["udp-relay-mode"]),
            reduce_rtt: map
                .get("reduce-rtt")
                .and_then(RawYaml::as_bool)
                .unwrap_or(false),
            udp,
        },
        "anytls" => XoProtocolSpec::AnyTls {
            password: get_str(map, &["password"]).unwrap_or_default(),
            idle_session_check_interval_secs: map
                .get("idle-session-check-interval")
                .and_then(RawYaml::as_u64),
            idle_session_timeout_secs: map
                .get("idle-session-timeout")
                .and_then(RawYaml::as_u64),
            min_idle_session: map
                .get("min-idle-session")
                .and_then(RawYaml::as_u32),
        },
        "wireguard" => XoProtocolSpec::WireGuard {
            private_key: get_str(map, &["private-key"]).unwrap_or_default(),
            peer_public_key: get_str(map, &["public-key"]).unwrap_or_default(),
            pre_shared_key: get_str(map, &["pre-shared-key"]),
            local_addresses: get_str_list(map, "ip")
                .into_iter()
                .chain(get_str_list(map, "ipv6"))
                .collect(),
            mtu: map.get("mtu").and_then(RawYaml::as_u16),
            reserved: parse_reserved_3(map.get("reserved")),
        },
        other => {
            return Err(XoError::YamlSyntax(format!(
                "unsupported proxy type '{other}' on '{name}'"
            )));
        }
    };

    let security = parse_security(map, &kind);
    let transport = parse_transport(map, &kind);

    let spec = XoProxySpec {
        protocol,
        security,
        transport,
    };
    let key = XoNodeKey::compute(explicit_id, &server, port, &spec, &name);

    Ok(XoProxyNodeIR {
        name,
        key,
        server,
        port,
        spec,
        dialer_proxy,
    })
}

fn parse_ss_plugin(map: &BTreeMap<String, RawYaml>) -> Option<XoSsPlugin> {
    let name = get_str(map, &["plugin"])?;
    let mut opts = BTreeMap::new();
    if let Some(opt_map) = map.get("plugin-opts").and_then(RawYaml::as_map) {
        for (k, v) in opt_map {
            if let Some(s) = v.as_string_lossy() {
                opts.insert(k.clone(), s);
            }
        }
    }
    Some(XoSsPlugin { name, opts })
}

fn parse_security(map: &BTreeMap<String, RawYaml>, proto_kind: &str) -> XoSecuritySpec {
    if proto_kind == "wireguard" {
        return XoSecuritySpec::Noise;
    }

    let sni = get_str(map, &["servername", "sni", "peer"]);
    let fingerprint = get_str(map, &["client-fingerprint", "fp"]);
    let alpn = get_str_list(map, "alpn");
    let skip_cert_verify = map
        .get("skip-cert-verify")
        .and_then(RawYaml::as_bool)
        .unwrap_or(false);
    let pin_sha256 = get_str(map, &["fingerprint", "pinSHA256"]);
    let ech_config = get_str(map, &["ech-opts"]).or_else(|| {
        map.get("ech-opts")
            .and_then(RawYaml::as_map)
            .and_then(|m| get_str(m, &["config"]))
    });

    if let Some(reality) = map.get("reality-opts").and_then(RawYaml::as_map) {
        let public_key = get_str(reality, &["public-key", "pbk"]).unwrap_or_default();
        let short_id = get_str(reality, &["short-id", "sid"]).unwrap_or_default();
        let spider_x = get_str(reality, &["spider-x", "spx"]);
        let support_mlkem = reality
            .get("support-x25519mlkem768")
            .and_then(RawYaml::as_bool)
            .unwrap_or(false);
        return XoSecuritySpec::Reality {
            sni: sni.unwrap_or_default(),
            fingerprint,
            public_key,
            short_id,
            spider_x,
            support_x25519_mlkem768: support_mlkem,
        };
    }

    let tls_enabled = map.get("tls").and_then(RawYaml::as_bool).unwrap_or({
        matches!(proto_kind, "trojan" | "hysteria2" | "hy2" | "tuic" | "anytls")
    });
    if tls_enabled {
        XoSecuritySpec::Tls {
            sni,
            alpn,
            fingerprint,
            skip_cert_verify,
            ech_config,
            pin_sha256,
        }
    } else {
        XoSecuritySpec::None
    }
}

fn parse_transport(map: &BTreeMap<String, RawYaml>, proto_kind: &str) -> XoTransportSpec {
    if matches!(proto_kind, "hysteria2" | "hy2" | "tuic") {
        return XoTransportSpec::Quic;
    }
    if proto_kind == "wireguard" {
        return XoTransportSpec::Udp;
    }
    let net = get_str(map, &["network"])
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    match net.as_str() {
        "ws" | "websocket" => {
            let ws = map.get("ws-opts").and_then(RawYaml::as_map);
            let path = ws
                .and_then(|m| get_str(m, &["path"]))
                .unwrap_or_else(|| "/".into());
            let headers = ws.map(|m| get_str_map(m, "headers")).unwrap_or_default();
            let max_early_data = ws
                .and_then(|m| m.get("max-early-data"))
                .and_then(RawYaml::as_u32);
            let early_data_header_name =
                ws.and_then(|m| get_str(m, &["early-data-header-name"]));
            XoTransportSpec::WebSocket {
                path,
                headers,
                max_early_data,
                early_data_header_name,
            }
        }
        "grpc" => {
            let g = map.get("grpc-opts").and_then(RawYaml::as_map);
            XoTransportSpec::Grpc {
                service_name: g
                    .and_then(|m| get_str(m, &["grpc-service-name", "service-name"]))
                    .unwrap_or_default(),
                authority: g.and_then(|m| get_str(m, &["authority"])),
                multi_mode: g
                    .and_then(|m| m.get("multi-mode"))
                    .and_then(RawYaml::as_bool)
                    .unwrap_or(false),
            }
        }
        "httpupgrade" => {
            let h = map.get("httpupgrade-opts").and_then(RawYaml::as_map);
            XoTransportSpec::HttpUpgrade {
                path: h
                    .and_then(|m| get_str(m, &["path"]))
                    .unwrap_or_else(|| "/".into()),
                host: h.and_then(|m| get_str(m, &["host"])),
                headers: h.map(|m| get_str_map(m, "headers")).unwrap_or_default(),
            }
        }
        "xhttp" | "splithttp" => {
            let x = map
                .get("xhttp-opts")
                .or_else(|| map.get("splithttp-opts"))
                .and_then(RawYaml::as_map);
            let mode_str = x
                .and_then(|m| get_str(m, &["mode"]))
                .unwrap_or_else(|| "auto".into());
            let mode = match mode_str.to_ascii_lowercase().as_str() {
                "packet-up" => XoXHttpMode::PacketUp,
                "stream-up" => XoXHttpMode::StreamUp,
                "stream-one" => XoXHttpMode::StreamOne,
                _ => XoXHttpMode::Auto,
            };
            let path = x
                .and_then(|m| get_str(m, &["path"]))
                .unwrap_or_else(|| "/".into());
            let host = x.and_then(|m| get_str(m, &["host"]));
            let extra = x.and_then(|m| m.get("extra")).and_then(RawYaml::as_map).map(|em| {
                let xmux = em.get("xmux").and_then(RawYaml::as_map).map(|xm| XoXHttpXMux {
                    max_concurrency: get_str(xm, &["maxConcurrency", "max-concurrency"]),
                    max_connections: get_str(xm, &["maxConnections", "max-connections"]),
                    c_max_reuse_times: get_str(xm, &["cMaxReuseTimes", "c-max-reuse-times"]),
                    h_max_request_times: get_str(xm, &["hMaxRequestTimes", "h-max-request-times"]),
                    h_max_reusable_secs: get_str(xm, &["hMaxReusableSecs", "h-max-reusable-secs"]),
                    h_keep_alive_period: xm
                        .get("hKeepAlivePeriod")
                        .and_then(RawYaml::as_u64)
                        .and_then(|v| i64::try_from(v).ok()),
                });
                XoXHttpExtra {
                    headers: get_str_map(em, "headers"),
                    x_padding_bytes: get_str(em, &["xPaddingBytes", "x-padding-bytes"]),
                    xmux,
                    download_settings: None,
                }
            });
            XoTransportSpec::XHttp {
                mode,
                path,
                host,
                extra,
            }
        }
        "udp" => XoTransportSpec::Udp,
        _ => XoTransportSpec::Tcp,
    }
}

fn parse_proxy_group(val: &RawYaml) -> Option<XoProxyGroupIR> {
    let map = val.as_map()?;
    let name = get_str(map, &["name"])?;
    let kind_str = get_str(map, &["type"])
        .unwrap_or_else(|| "select".into())
        .to_ascii_lowercase();
    let kind = match kind_str.as_str() {
        "url-test" => XoProxyGroupKind::UrlTest,
        "fallback" => XoProxyGroupKind::Fallback,
        "load-balance" => XoProxyGroupKind::LoadBalance,
        "relay" => XoProxyGroupKind::Relay,
        _ => XoProxyGroupKind::Select,
    };
    let members = get_str_list(map, "proxies");
    let test_url = get_str(map, &["url"]);
    let interval_secs = map.get("interval").and_then(RawYaml::as_u64);
    Some(XoProxyGroupIR {
        key: XoGroupKey::new(name),
        kind,
        members,
        test_url,
        interval_secs,
        override_strategy: XoGroupOverrideStrategy::Standard,
    })
}

fn parse_rule_provider(name: &str, val: &RawYaml) -> Option<XoRuleSetSource> {
    let map = val.as_map()?;
    let fmt_str = get_str(map, &["format"])
        .unwrap_or_else(|| "yaml".into())
        .to_ascii_lowercase();
    let format = match fmt_str.as_str() {
        "mrs" => XoRuleSetFormat::Mrs,
        "text" => XoRuleSetFormat::Text,
        "inline" => XoRuleSetFormat::Inline,
        "mmdb" => XoRuleSetFormat::Mmdb,
        _ => XoRuleSetFormat::Yaml,
    };
    let behavior = get_str(map, &["behavior"]).unwrap_or_else(|| "classical".into());
    let url = get_str(map, &["url"]).unwrap_or_default();
    let path = get_str(map, &["path"]);
    let interval_secs = map.get("interval").and_then(RawYaml::as_u64);
    Some(XoRuleSetSource {
        name: name.to_owned(),
        format,
        behavior,
        url,
        path,
        interval_secs,
    })
}

fn parse_dns_policy(map: &BTreeMap<String, RawYaml>) -> XoDnsPolicyIR {
    let mut policy = XoDnsPolicyIR::default();
    if let Some(enable) = map.get("enable").and_then(RawYaml::as_bool) {
        policy.enable = enable;
    }
    if let Some(mode) = get_str(map, &["enhanced-mode"]) {
        policy.fake_ip_enabled = mode.eq_ignore_ascii_case("fake-ip");
    }
    if let Some(r) = get_str(map, &["fake-ip-range"]) {
        policy.fake_ip_range = r;
    }
    if let Some(r6) = get_str(map, &["fake-ip-range6"]) {
        policy.fake_ip_range_v6 = Some(r6);
    }
    let filter = get_str_list(map, "fake-ip-filter");
    if !filter.is_empty() {
        policy.fake_ip_filter = filter;
    }
    let boot = get_str_list(map, "default-nameserver");
    if !boot.is_empty() {
        policy.bootstrap_servers = boot;
    }
    let ns = get_str_list(map, "nameserver");
    if !ns.is_empty() {
        policy.nameservers = ns;
    }
    let fb = get_str_list(map, "fallback");
    if !fb.is_empty() {
        policy.fallback_servers = fb;
    }
    if let Some(ns_pol) = map.get("nameserver-policy").and_then(RawYaml::as_map) {
        for (domain, val) in ns_pol {
            let servers: Vec<String> = match val {
                RawYaml::Seq(items) => items.iter().filter_map(RawYaml::as_string_lossy).collect(),
                other => other.as_string_lossy().into_iter().collect(),
            };
            if !servers.is_empty() {
                policy.nameserver_policy.insert(domain.clone(), servers);
            }
        }
    }
    policy
}

fn get_str(map: &BTreeMap<String, RawYaml>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = map.get(*k).and_then(RawYaml::as_string_lossy) {
            return Some(v);
        }
    }
    None
}

fn get_str_list(map: &BTreeMap<String, RawYaml>, key: &str) -> Vec<String> {
    map.get(key)
        .and_then(RawYaml::as_seq)
        .map(|items| items.iter().filter_map(RawYaml::as_string_lossy).collect())
        .unwrap_or_default()
}

fn get_str_map(map: &BTreeMap<String, RawYaml>, key: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(m) = map.get(key).and_then(RawYaml::as_map) {
        for (k, v) in m {
            if let Some(s) = v.as_string_lossy() {
                out.insert(k.clone(), s);
            }
        }
    }
    out
}

fn parse_reserved_3(val: Option<&RawYaml>) -> Option<[u8; 3]> {
    let seq = val?.as_seq()?;
    let b0 = u8::try_from(seq.first()?.as_u16()?).ok()?;
    let b1 = u8::try_from(seq.get(1)?.as_u16()?).ok()?;
    let b2 = u8::try_from(seq.get(2)?.as_u16()?).ok()?;
    Some([b0, b1, b2])
}

/// Parse bandwidth strings like `"100 Mbps"`, `"50"`, `"1 Gbps"` into Mbps `u32`.
#[must_use]
pub fn parse_bandwidth_mbps(raw: &str) -> Option<u32> {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(num) = lower.strip_suffix("gbps") {
        return num.trim().parse::<u32>().ok().and_then(|v| v.checked_mul(1_000));
    }
    if let Some(num) = lower.strip_suffix("mbps") {
        return num.trim().parse::<u32>().ok();
    }
    if let Some(num) = lower.strip_suffix("kbps") {
        return num.trim().parse::<u32>().ok().map(|v| v / 1_000);
    }
    let digits: String = lower.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_anchors_leading_zero_short_id_and_duplicate_key_warning() {
        let yaml = r#"
x-base: &base
  type: vless
  server: edge.example.com
  port: 443
  tls: true
  client-fingerprint: chrome
  reality-opts:
    public-key: TEST_PUBKEY_BASE64URL
    short-id: 01234567
    support-x25519mlkem768: true
proxies:
  - name: "Node-A"
    <<: *base
    uuid: 11111111-1111-4111-8111-111111111111
    uuid: 22222222-2222-4222-8222-222222222222
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Node-A, DIRECT]
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - MATCH,DIRECT
"#;
        let res = parse_clash_yaml(yaml, &XoYamlLimits::default()).unwrap();
        assert_eq!(res.profile.proxies.len(), 1);
        let node = &res.profile.proxies[0];
        match &node.spec.security {
            XoSecuritySpec::Reality {
                short_id,
                support_x25519_mlkem768,
                ..
            } => {
                assert_eq!(short_id, "01234567");
                assert!(*support_x25519_mlkem768);
            }
            other => panic!("expected reality, got {other:?}"),
        }
        assert!(res.warnings.iter().any(|w| w.code == "XO_DUP_KEY"));
    }

    #[test]
    fn rejects_billion_laughs_yaml_bomb_with_budget_error() {
        let bomb = r#"
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
"#;
        let err = parse_clash_yaml(bomb, &XoYamlLimits::low_mem()).unwrap_err();
        assert_eq!(err.code(), "XO_YAML_BUDGET");
    }
}
