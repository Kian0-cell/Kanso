//! Rule preset expansion implementing `BypassCn` (L0-L8 ladder), `Allowlist`,
//! `Upstream`, and `PurifyOnly`.

use ipnet::IpNet;
use xo_core::key::normalize_domain;
use xo_core::{XoProfileIR, XoRuleIR, XoRuleMatcher, XoRuleModifiers, XoRuleOrigin, XoRulePreset};

/// Private/reserved CIDRs routed `DIRECT` at L0 with `no-resolve`.
const PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// Calibrated anti-false-positive allowlist domains (L1) for leak checks and common AI tools.
const CALIBRATED_PROXY_DOMAINS: &[&str] = &[
    "ipleak.net",
    "browserleaks.com",
    "dnsleaktest.com",
    "openai.com",
    "chatgpt.com",
    "anthropic.com",
    "claude.ai",
    "gemini.google.com",
];

/// Lightweight ad/telemetry suffix sample for `PurifyOnly` / optional L3 purification.
const PURIFY_REJECT_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
];

/// Transform a profile's rule list according to the selected `XoRulePreset`.
#[must_use]
pub fn apply_preset(mut profile: XoProfileIR, preset: XoRulePreset) -> XoProfileIR {
    let no_resolve_mods = XoRuleModifiers {
        no_resolve: true,
        ..XoRuleModifiers::default()
    };
    let pre_match_mods = XoRuleModifiers {
        pre_matching: true,
        ..XoRuleModifiers::default()
    };

    match preset {
        XoRulePreset::Upstream => profile,
        XoRulePreset::PurifyOnly => {
            let mut rules = Vec::new();
            // L0: Node servers & private CIDRs DIRECT
            push_l0_rules(&mut rules, &profile, no_resolve_mods);
            // L3: Ad/tracker rejection
            for suf in PURIFY_REJECT_SUFFIXES {
                rules.push(XoRuleIR::new(
                    XoRuleMatcher::DomainSuffix {
                        value: (*suf).to_owned(),
                    },
                    "REJECT",
                    pre_match_mods,
                    XoRuleOrigin::Preset,
                    Some(format!("DOMAIN-SUFFIX,{suf},REJECT,pre-matching")),
                ));
            }
            // Final DIRECT
            rules.push(XoRuleIR::new(
                XoRuleMatcher::Final,
                "DIRECT",
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some("FINAL,DIRECT".into()),
            ));
            profile.rules = rules;
            profile
        }
        XoRulePreset::Allowlist => {
            let mut rules = Vec::new();
            push_l0_rules(&mut rules, &profile, no_resolve_mods);
            push_calibrated_l1_rules(&mut rules);
            for r in profile.rules {
                if !matches!(r.matcher, XoRuleMatcher::Final) {
                    rules.push(r);
                }
            }
            rules.push(XoRuleIR::new(
                XoRuleMatcher::Final,
                "DIRECT",
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some("FINAL,DIRECT".into()),
            ));
            profile.rules = rules;
            profile
        }
        XoRulePreset::BypassCn => {
            let mut out = Vec::new();
            // L0: Proxy server hosts, private CIDRs, NTP/STUN direct
            push_l0_rules(&mut out, &profile, no_resolve_mods);
            // L1: Calibrated proxy allowlist
            push_calibrated_l1_rules(&mut out);

            // Partition upstream rules into L4 (HTTP/MITM), L6 (domain), L7 (IP/Geo/ASN/other), L8 (final)
            let mut l4_http = Vec::new();
            let mut l5_other = Vec::new();
            let mut l6_domains = Vec::new();
            let mut l7_ip = Vec::new();
            let mut has_final = false;
            let mut final_target = "PROXY".to_owned();

            for r in profile.rules {
                if matches!(r.matcher, XoRuleMatcher::Final) {
                    has_final = true;
                    final_target = r.target;
                    continue;
                }
                if r.visibility_scope == xo_core::XoVisibilityScope::MitmOrPlainHttp {
                    l4_http.push(r);
                } else if r.matcher.is_pure_domain() {
                    l6_domains.push(r);
                } else if r.matcher.requires_ip() {
                    l7_ip.push(r);
                } else {
                    l5_other.push(r);
                }
            }

            out.extend(l4_http);
            out.extend(l5_other);
            out.extend(l6_domains);
            out.extend(l7_ip);

            // Default GeoIP CN bypass before final fallback if not already present
            out.push(XoRuleIR::new(
                XoRuleMatcher::GeoIp {
                    country: "CN".into(),
                },
                "DIRECT",
                no_resolve_mods,
                XoRuleOrigin::Preset,
                Some("GEOIP,CN,DIRECT,no-resolve".into()),
            ));

            out.push(XoRuleIR::new(
                XoRuleMatcher::Final,
                if has_final { final_target } else { "PROXY".into() },
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some("FINAL,PROXY".into()),
            ));
            profile.rules = out;
            profile
        }
    }
}

fn push_l0_rules(out: &mut Vec<XoRuleIR>, profile: &XoProfileIR, no_resolve_mods: XoRuleModifiers) {
    // Self node server bypass (prevents routing loops)
    for node in &profile.proxies {
        let srv = normalize_domain(&node.server);
        if srv.is_empty() {
            continue;
        }
        if let Ok(ip) = srv.parse::<std::net::IpAddr>() {
            out.push(XoRuleIR::new(
                XoRuleMatcher::IpCidr {
                    net: IpNet::from(ip),
                },
                "DIRECT",
                no_resolve_mods,
                XoRuleOrigin::Preset,
                Some(format!("IP-CIDR,{},DIRECT,no-resolve", IpNet::from(ip))),
            ));
        } else {
            out.push(XoRuleIR::new(
                XoRuleMatcher::Domain { value: srv.clone() },
                "DIRECT",
                XoRuleModifiers::default(),
                XoRuleOrigin::Preset,
                Some(format!("DOMAIN,{srv},DIRECT")),
            ));
        }
    }

    for cidr in PRIVATE_CIDRS {
        if let Ok(net) = cidr.parse::<IpNet>() {
            out.push(XoRuleIR::new(
                XoRuleMatcher::IpCidr { net },
                "DIRECT",
                no_resolve_mods,
                XoRuleOrigin::Preset,
                Some(format!("IP-CIDR,{net},DIRECT,no-resolve")),
            ));
        }
    }

    // Local/NTP/STUN quick bypass
    for suf in ["local", "lan", "home.arpa", "pool.ntp.org"] {
        out.push(XoRuleIR::new(
            XoRuleMatcher::DomainSuffix {
                value: (*suf).to_owned(),
            },
            "DIRECT",
            XoRuleModifiers::default(),
            XoRuleOrigin::Preset,
            Some(format!("DOMAIN-SUFFIX,{suf},DIRECT")),
        ));
    }
}

fn push_calibrated_l1_rules(out: &mut Vec<XoRuleIR>) {
    for dom in CALIBRATED_PROXY_DOMAINS {
        out.push(XoRuleIR::new(
            XoRuleMatcher::DomainSuffix {
                value: (*dom).to_owned(),
            },
            "PROXY",
            XoRuleModifiers::default(),
            XoRuleOrigin::Preset,
            Some(format!("DOMAIN-SUFFIX,{dom},PROXY")),
        ));
    }
}
