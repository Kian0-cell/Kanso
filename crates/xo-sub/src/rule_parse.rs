//! Rule line normalizer supporting Mihomo/Clash, Surge, Loon, and Quantumult X dialects.

use ipnet::IpNet;
use xo_core::key::{canonicalize_ipnet, canonicalize_ports, normalize_domain};
use xo_core::{XoError, XoRuleIR, XoRuleMatcher, XoRuleModifiers, XoRuleOrigin};

/// Parse and normalize a single routing rule line.
///
/// Supports Mihomo/Clash (`DOMAIN-SUFFIX,google.com,PROXY`), Surge/Loon aliases
/// (`HOST`, `HOST-SUFFIX`, `HOST-KEYWORD`, `DEST-PORT`, `IP6-CIDR`, `FINAL`),
/// logical expressions (`AND`, `OR`, `NOT`), `SUB-RULE`, and modifiers
/// (`no-resolve`, `extended-matching`, `pre-matching`, `dns-failed`).
pub fn parse_rule_line(raw_line: &str) -> Result<XoRuleIR, XoError> {
    let line = strip_inline_comment(raw_line).trim();
    if line.is_empty() {
        return Err(XoError::RuleParse("empty rule line".into()));
    }

    let parts = split_top_level_commas(line);
    let Some(raw_kind) = parts.first().map(|s| s.trim()) else {
        return Err(XoError::RuleParse(format!("missing rule kind: {line}")));
    };
    let upper_kind = raw_kind.to_ascii_uppercase();
    let mut origin = detect_dialect_origin(&upper_kind);

    if matches!(upper_kind.as_str(), "MATCH" | "FINAL") {
        let target = parts
            .get(1)
            .map(|s| normalize_target(s.trim()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| XoError::RuleParse(format!("missing target on FINAL/MATCH: {line}")))?;
        let modifiers = parse_modifiers(parts.get(2..).unwrap_or(&[]));
        return Ok(XoRuleIR::new(
            XoRuleMatcher::Final,
            target,
            modifiers,
            origin,
            Some(line.to_owned()),
        ));
    }

    if matches!(upper_kind.as_str(), "AND" | "OR" | "NOT") {
        let Some(expr) = parts.get(1).map(|s| s.trim()) else {
            return Err(XoError::RuleParse(format!("missing logical expression: {line}")));
        };
        let target = parts
            .get(2)
            .map(|s| normalize_target(s.trim()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| XoError::RuleParse(format!("missing target: {line}")))?;
        let modifiers = parse_modifiers(parts.get(3..).unwrap_or(&[]));
        let matcher = parse_logical_matcher(&upper_kind, expr, &mut origin)?;
        return Ok(XoRuleIR::new(
            matcher,
            target,
            modifiers,
            origin,
            Some(line.to_owned()),
        ));
    }

    let Some(value) = parts.get(1).map(|s| s.trim()) else {
        return Err(XoError::RuleParse(format!("missing rule value: {line}")));
    };
    let target = parts
        .get(2)
        .map(|s| normalize_target(s.trim()))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| XoError::RuleParse(format!("missing rule target: {line}")))?;
    let modifiers = parse_modifiers(parts.get(3..).unwrap_or(&[]));

    let matcher = parse_simple_matcher(&upper_kind, value)?;
    Ok(XoRuleIR::new(
        matcher,
        target,
        modifiers,
        origin,
        Some(line.to_owned()),
    ))
}

fn detect_dialect_origin(upper_kind: &str) -> XoRuleOrigin {
    match upper_kind {
        "HOST" | "HOST-SUFFIX" | "HOST-KEYWORD" | "HOST-WILDCARD" | "IP6-CIDR" => {
            XoRuleOrigin::QuantumultX
        }
        "FINAL" | "DEST-PORT" | "PROTOCOL" => XoRuleOrigin::Surge,
        _ => XoRuleOrigin::Mihomo,
    }
}

fn normalize_target(raw: &str) -> String {
    match raw.to_ascii_uppercase().as_str() {
        "PROXY" => "PROXY".into(),
        "DIRECT" => "DIRECT".into(),
        "REJECT" | "BLOCK" => "REJECT".into(),
        "REJECT-DROP" => "REJECT-DROP".into(),
        "REJECT-200" | "REJECT-NO-DROP" => "REJECT-200".into(),
        "REJECT-IMG" | "REJECT-TINYGIF" => "REJECT-IMG".into(),
        "REJECT-DICT" => "REJECT-DICT".into(),
        "REJECT-ARRAY" => "REJECT-ARRAY".into(),
        _ => raw.to_owned(),
    }
}

fn parse_modifiers(slice: &[String]) -> XoRuleModifiers {
    let mut m = XoRuleModifiers::default();
    for item in slice {
        match item.trim().to_ascii_lowercase().as_str() {
            "no-resolve" => m.no_resolve = true,
            "extended-matching" => m.extended_matching = true,
            "pre-matching" => m.pre_matching = true,
            "dns-failed" => m.dns_failed = true,
            _ => {}
        }
    }
    m
}

fn parse_simple_matcher(upper_kind: &str, value: &str) -> Result<XoRuleMatcher, XoError> {
    match upper_kind {
        "DOMAIN" | "HOST" => Ok(XoRuleMatcher::Domain {
            value: normalize_domain(value),
        }),
        "DOMAIN-SUFFIX" | "HOST-SUFFIX" => Ok(XoRuleMatcher::DomainSuffix {
            value: normalize_domain(value),
        }),
        "DOMAIN-KEYWORD" | "HOST-KEYWORD" => Ok(XoRuleMatcher::DomainKeyword {
            value: normalize_domain(value),
        }),
        "DOMAIN-WILDCARD" | "HOST-WILDCARD" => Ok(XoRuleMatcher::DomainWildcard {
            pattern: normalize_domain(value),
        }),
        "DOMAIN-SET-WILDCARD" => Ok(XoRuleMatcher::DomainSetWildcard {
            pattern: normalize_domain(value),
        }),
        "DOMAIN-REGEX" => Ok(XoRuleMatcher::DomainRegex {
            pattern: value.to_owned(),
        }),
        "IP-CIDR" | "IP-CIDR6" | "IP6-CIDR" => {
            let net = parse_ip_or_cidr(value)?;
            Ok(XoRuleMatcher::IpCidr {
                net: canonicalize_ipnet(net),
            })
        }
        "SRC-IP-CIDR" | "SRC-IP" => {
            let net = parse_ip_or_cidr(value)?;
            Ok(XoRuleMatcher::SrcIpCidr {
                net: canonicalize_ipnet(net),
            })
        }
        "GEOIP" => Ok(XoRuleMatcher::GeoIp {
            country: value.trim().to_ascii_uppercase(),
        }),
        "IP-ASN" => {
            let asn = value
                .trim()
                .trim_start_matches("AS")
                .trim_start_matches("as")
                .parse::<u32>()
                .map_err(|_| XoError::RuleParse(format!("invalid IP-ASN: {value}")))?;
            Ok(XoRuleMatcher::IpAsn { asn })
        }
        "DST-PORT" | "DEST-PORT" => {
            let ports = parse_port_spec(value)?;
            Ok(XoRuleMatcher::DstPort { ports })
        }
        "SRC-PORT" => {
            let ports = parse_port_spec(value)?;
            Ok(XoRuleMatcher::SrcPort { ports })
        }
        "NETWORK" => Ok(XoRuleMatcher::Network {
            network: value.trim().to_ascii_lowercase(),
        }),
        "PROTOCOL" => Ok(XoRuleMatcher::Protocol {
            protocol: value.trim().to_ascii_lowercase(),
        }),
        "PROCESS-NAME" => Ok(XoRuleMatcher::ProcessName {
            name: value.trim().to_owned(),
        }),
        "PROCESS-PATH" => Ok(XoRuleMatcher::ProcessPath {
            path: value.trim().to_owned(),
        }),
        "USER-AGENT" => Ok(XoRuleMatcher::UserAgent {
            pattern: value.trim().to_owned(),
        }),
        "URL-REGEX" => Ok(XoRuleMatcher::UrlRegex {
            pattern: value.trim().to_owned(),
        }),
        "SUB-RULE" => Ok(XoRuleMatcher::SubRuleCall {
            name: value.trim().to_owned(),
        }),
        other => Err(XoError::RuleParse(format!("unsupported rule type: {other}"))),
    }
}

fn parse_logical_matcher(
    upper_kind: &str,
    expr: &str,
    origin: &mut XoRuleOrigin,
) -> Result<XoRuleMatcher, XoError> {
    let inner = strip_outer_parens(expr)?;
    let children = split_logical_children(inner)?;
    if children.is_empty() {
        return Err(XoError::RuleParse(format!("empty logical matcher: {expr}")));
    }
    let mut parsed = Vec::with_capacity(children.len());
    for child in children {
        let child_inner = strip_outer_parens(child.trim())?;
        let parts = split_top_level_commas(child_inner);
        let Some(k) = parts.first().map(|s| s.trim().to_ascii_uppercase()) else {
            return Err(XoError::RuleParse(format!("empty sub-matcher: {child}")));
        };
        if matches!(k.as_str(), "AND" | "OR" | "NOT") {
            let sub_expr = parts
                .get(1)
                .ok_or_else(|| XoError::RuleParse(format!("missing nested expr: {child}")))?;
            parsed.push(parse_logical_matcher(&k, sub_expr, origin)?);
        } else {
            let val = parts
                .get(1)
                .ok_or_else(|| XoError::RuleParse(format!("missing sub-matcher value: {child}")))?;
            let child_origin = detect_dialect_origin(&k);
            if *origin == XoRuleOrigin::Mihomo && child_origin != XoRuleOrigin::Mihomo {
                *origin = child_origin;
            }
            parsed.push(parse_simple_matcher(&k, val)?);
        }
    }

    match upper_kind {
        "AND" => Ok(XoRuleMatcher::And { items: parsed }),
        "OR" => Ok(XoRuleMatcher::Or { items: parsed }),
        "NOT" => {
            let first = parsed
                .into_iter()
                .next()
                .ok_or_else(|| XoError::RuleParse(format!("NOT requires an operand: {expr}")))?;
            Ok(XoRuleMatcher::Not {
                item: Box::new(first),
            })
        }
        _ => Err(XoError::RuleParse(format!("unknown logical op: {upper_kind}"))),
    }
}

fn parse_ip_or_cidr(raw: &str) -> Result<IpNet, XoError> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(XoError::RuleParse(format!("invalid IP/CIDR: {trimmed}")))
}

fn parse_port_spec(raw: &str) -> Result<Vec<(u16, u16)>, XoError> {
    let mut ranges = Vec::new();
    for segment in raw.split('/').flat_map(|s| s.split('|')) {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some((a, b)) = seg.split_once('-') {
            let start = a
                .trim()
                .parse::<u16>()
                .map_err(|_| XoError::RuleParse(format!("invalid port range start: {raw}")))?;
            let end = b
                .trim()
                .parse::<u16>()
                .map_err(|_| XoError::RuleParse(format!("invalid port range end: {raw}")))?;
            ranges.push((start, end));
        } else {
            let p = seg
                .parse::<u16>()
                .map_err(|_| XoError::RuleParse(format!("invalid port: {raw}")))?;
            ranges.push((p, p));
        }
    }
    if ranges.is_empty() {
        return Err(XoError::RuleParse(format!("empty port spec: {raw}")));
    }
    Ok(canonicalize_ports(ranges))
}

fn strip_outer_parens(s: &str) -> Result<&str, XoError> {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
        Ok(inner)
    } else {
        Err(XoError::RuleParse(format!("expected parentheses around: {t}")))
    }
}

fn split_logical_children(inner: &str) -> Result<Vec<String>, XoError> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(XoError::RuleParse(format!("unbalanced parens: {inner}")));
                }
            }
            ',' if depth == 0 => {
                if let Some(seg) = inner.get(start..idx) {
                    let t = seg.trim();
                    if !t.is_empty() {
                        out.push(t.to_owned());
                    }
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(XoError::RuleParse(format!("unclosed parens: {inner}")));
    }
    if let Some(seg) = inner.get(start..) {
        let t = seg.trim();
        if !t.is_empty() {
            out.push(t.to_owned());
        }
    }
    Ok(out)
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            ',' if depth == 0 => {
                if let Some(seg) = input.get(start..idx) {
                    out.push(seg.to_owned());
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(seg) = input.get(start..) {
        out.push(seg.to_owned());
    }
    out
}

fn strip_inline_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with(';') {
        return "";
    }
    if let Some(idx) = line.find(" //") {
        return line.get(..idx).unwrap_or(line);
    }
    line
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use xo_core::XoVisibilityScope;

    #[test]
    fn normalizes_vendor_aliases_and_modifiers() {
        let r1 = parse_rule_line("HOST-SUFFIX,Google.COM.,proxy").unwrap();
        let r2 = parse_rule_line("DOMAIN-SUFFIX,google.com,PROXY").unwrap();
        assert_eq!(r1.key, r2.key);
        assert_eq!(r1.target, "PROXY");
        assert_eq!(r1.origin, XoRuleOrigin::QuantumultX);

        let r_ip = parse_rule_line("IP6-CIDR,2001:db8::1/32,DIRECT,no-resolve").unwrap();
        assert!(r_ip.modifiers.no_resolve);
        assert_eq!(r_ip.matcher.type_name(), "IP-CIDR6");

        let r_proc = parse_rule_line("PROCESS-NAME,Game.exe,DIRECT").unwrap();
        assert_eq!(r_proc.visibility_scope, XoVisibilityScope::DesktopOnly);

        let r_ua = parse_rule_line("USER-AGENT,Mozilla*,PROXY").unwrap();
        assert_eq!(r_ua.visibility_scope, XoVisibilityScope::MitmOrPlainHttp);
    }

    #[test]
    fn parses_logical_and_sub_rule_expressions() {
        let r = parse_rule_line(
            "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443/80)),PROXY,extended-matching",
        )
        .unwrap();
        assert!(r.modifiers.extended_matching);
        assert!(matches!(r.matcher, XoRuleMatcher::And { .. }));

        let sr = parse_rule_line("SUB-RULE,ai-rules,AI-Group").unwrap();
        assert!(matches!(sr.matcher, XoRuleMatcher::SubRuleCall { .. }));
    }
}
