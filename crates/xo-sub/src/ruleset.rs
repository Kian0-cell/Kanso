//! RuleSet loader, expansion (`yaml` / `text` / `inline`), MMDB header check,
//! and safety guards (0-byte rejection, >50% shrink rejection, deferred `.mrs`).

use serde::Deserialize;
use xo_core::{
    RULESET_MAX_SHRINK_RATIO, XoError, XoRuleIR, XoRuleMatcher, XoRuleModifiers, XoRuleOrigin,
    XoRuleSetFormat, XoRuleSetSource,
};

use crate::domain_set::{XoDomainSetEntry, parse_domain_set_entry};
use crate::rule_parse::parse_rule_line;

/// Raw ruleset payload supplied from disk, cache, or inline YAML.
#[derive(Debug, Clone)]
pub struct XoRuleSetPayload<'a> {
    /// Logical provider source metadata.
    pub source: &'a XoRuleSetSource,
    /// Raw payload bytes.
    pub bytes: &'a [u8],
    /// Previous known entry count for shrink protection (if any).
    pub previous_count: Option<usize>,
    /// Target policy label applied when entries omit a target.
    pub default_target: &'a str,
    /// Whether expanded IP rules inherit `no-resolve`.
    pub no_resolve: bool,
}

#[derive(Debug, Deserialize)]
struct YamlRuleSetDoc {
    #[serde(default)]
    payload: Vec<String>,
}

/// MaxMind DB metadata marker bytes required at the tail of valid `.mmdb` / `.metadb` files.
const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// Validate non-empty bytes and (for known formats) basic structural integrity.
pub fn validate_ruleset_payload(source: &XoRuleSetSource, bytes: &[u8]) -> Result<(), XoError> {
    if bytes.is_empty() {
        return Err(XoError::RuleSetEmpty(source.name.clone()));
    }
    match source.format {
        XoRuleSetFormat::Mrs => Err(XoError::FormatDeferred(format!(
            "rules provider '{}' uses .mrs (zstd decoder deferred beyond Phase 1)",
            source.name
        ))),
        XoRuleSetFormat::Mmdb => validate_mmdb_header(&source.name, bytes),
        XoRuleSetFormat::Yaml | XoRuleSetFormat::Text | XoRuleSetFormat::Inline => Ok(()),
    }
}

/// Verify an `.mmdb` / `.metadb` buffer contains the MaxMind metadata marker.
pub fn validate_mmdb_header(source_name: &str, bytes: &[u8]) -> Result<(), XoError> {
    if bytes.is_empty() {
        return Err(XoError::RuleSetEmpty(source_name.to_owned()));
    }
    let found = bytes
        .windows(MMDB_METADATA_MARKER.len())
        .rev()
        .take(128 * 1024)
        .any(|w| w == MMDB_METADATA_MARKER);
    if !found {
        return Err(XoError::RuleParse(format!(
            "ruleset '{source_name}' is not a valid mmdb database (missing metadata marker)"
        )));
    }
    Ok(())
}

/// Expand a validated ruleset payload into normalized `XoRuleIR` entries while
/// enforcing non-empty and >50% shrink protections.
pub fn expand_ruleset(payload: &XoRuleSetPayload<'_>) -> Result<Vec<XoRuleIR>, XoError> {
    validate_ruleset_payload(payload.source, payload.bytes)?;

    let text = std::str::from_utf8(payload.bytes).map_err(|e| {
        XoError::RuleParse(format!("ruleset '{}' invalid UTF-8: {e}", payload.source.name))
    })?;

    let raw_entries: Vec<String> = match payload.source.format {
        XoRuleSetFormat::Yaml => {
            let opts = serde_saphyr::options! {
                budget: serde_saphyr::budget! {
                    max_documents: 1,
                    max_nodes: xo_core::YAML_MAX_NODES,
                    max_aliases: 1_024,
                },
            };
            let doc: YamlRuleSetDoc = serde_saphyr::from_str_with_options(text, opts)
                .map_err(|e| XoError::YamlSyntax(format!("{}: {e}", payload.source.name)))?;
            doc.payload
        }
        XoRuleSetFormat::Text | XoRuleSetFormat::Inline => text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
            .map(str::to_owned)
            .collect(),
        XoRuleSetFormat::Mmdb => {
            return Err(XoError::RuleParse(format!(
                "ruleset '{}' is binary mmdb and cannot expand into text rules",
                payload.source.name
            )));
        }
        XoRuleSetFormat::Mrs => {
            return Err(XoError::FormatDeferred(format!(
                "ruleset '{}' uses .mrs format",
                payload.source.name
            )));
        }
    };

    let behavior = payload.source.behavior.trim().to_ascii_lowercase();
    let mut rules = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rule = match behavior.as_str() {
            "domain" => {
                let parsed = parse_domain_set_entry(trimmed)?;
                let matcher = match parsed {
                    XoDomainSetEntry::Exact(v) => XoRuleMatcher::Domain { value: v },
                    XoDomainSetEntry::Suffix(v) => XoRuleMatcher::DomainSuffix { value: v },
                    XoDomainSetEntry::SingleLabelWildcard(pat) => {
                        XoRuleMatcher::DomainSetWildcard { pattern: pat }
                    }
                };
                XoRuleIR::new(
                    matcher,
                    payload.default_target,
                    XoRuleModifiers::default(),
                    XoRuleOrigin::RuleSet,
                    Some(trimmed.to_owned()),
                )
            }
            "ipcidr" => {
                let net: ipnet::IpNet = trimmed.parse().map_err(|_| {
                    XoError::RuleParse(format!(
                        "ruleset '{}' invalid CIDR entry: {trimmed}",
                        payload.source.name
                    ))
                })?;
                let mods = XoRuleModifiers {
                    no_resolve: payload.no_resolve,
                    ..XoRuleModifiers::default()
                };
                XoRuleIR::new(
                    XoRuleMatcher::IpCidr {
                        net: xo_core::key::canonicalize_ipnet(net),
                    },
                    payload.default_target,
                    mods,
                    XoRuleOrigin::RuleSet,
                    Some(trimmed.to_owned()),
                )
            }
            _ => {
                if trimmed.split(',').count() >= 3 || trimmed.to_ascii_uppercase().starts_with("MATCH,") || trimmed.to_ascii_uppercase().starts_with("FINAL,") {
                    let mut r = parse_rule_line(trimmed)?;
                    r.origin = XoRuleOrigin::RuleSet;
                    r
                } else {
                    let mut r = parse_rule_line(&format!("{trimmed},{}", payload.default_target))?;
                    if payload.no_resolve && r.matcher.requires_ip() {
                        r.modifiers.no_resolve = true;
                    }
                    r.origin = XoRuleOrigin::RuleSet;
                    r
                }
            }
        };
        rules.push(rule);
    }

    if rules.is_empty() {
        return Err(XoError::RuleSetEmpty(payload.source.name.clone()));
    }

    if let Some(prev) = payload.previous_count
        && prev > 0
    {
        let current = rules.len();
        let drop_ratio = (prev.saturating_sub(current)) as f64 / (prev as f64);
        if current < prev && drop_ratio > RULESET_MAX_SHRINK_RATIO {
            return Err(XoError::RuleSetShrunk {
                source_name: payload.source.name.clone(),
                previous: prev,
                current,
            });
        }
    }

    Ok(rules)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn text_source(name: &str, behavior: &str) -> XoRuleSetSource {
        XoRuleSetSource {
            name: name.into(),
            format: XoRuleSetFormat::Text,
            behavior: behavior.into(),
            url: "https://example.invalid/list.txt".into(),
            path: None,
            interval_secs: None,
        }
    }

    #[test]
    fn rejects_empty_and_shrunk_rulesets_and_defers_mrs() {
        let src = text_source("cn-domain", "domain");
        let err_empty = expand_ruleset(&XoRuleSetPayload {
            source: &src,
            bytes: b"",
            previous_count: None,
            default_target: "DIRECT",
            no_resolve: false,
        })
        .unwrap_err();
        assert_eq!(err_empty.code(), "XO_RULESET_EMPTY");

        let mut ten = String::new();
        for i in 0..10 {
            ten.push_str(&format!("+.d{i}.example.cn\n"));
        }
        let err_shrunk = expand_ruleset(&XoRuleSetPayload {
            source: &src,
            bytes: ten.as_bytes(),
            previous_count: Some(100),
            default_target: "DIRECT",
            no_resolve: false,
        })
        .unwrap_err();
        assert_eq!(err_shrunk.code(), "XO_RULESET_SHRUNK");

        let mrs_src = XoRuleSetSource {
            format: XoRuleSetFormat::Mrs,
            ..src
        };
        let err_mrs = validate_ruleset_payload(&mrs_src, b"MRS!dummy").unwrap_err();
        assert_eq!(err_mrs.code(), "XO_FORMAT_DEFERRED");
    }
}
