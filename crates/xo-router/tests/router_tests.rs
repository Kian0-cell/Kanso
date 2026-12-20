#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::IpAddr;
use std::time::Instant;

use sha2::{Digest, Sha256};
use xo_core::{
    XoBuiltinAction, XoPlatform, XoProfileIR, XoRuleMatcher, XoRuleModifiers, XoRuleOrigin,
};
use xo_router::{
    XoCompiledRules, XoDnsOracle, XoMapDnsOracle, XoNoopTraceSink, XoOverlayRule,
    XoRecordingTraceSink, XoRuleTargetResolved, XoSkipDnsOracle, XoSkipReason, evaluate,
    evaluate_with_overlay,
};
use xo_sub::{XoCompileOptions, compile_runtime_artifacts, merge_overrides, parse_rule_line};

fn compile_lines(lines: &[&str], compile_gen: u64) -> Vec<u8> {
    let mut profile = XoProfileIR::default();
    for line in lines {
        profile.rules.push(parse_rule_line(line).unwrap());
    }
    let merged = merge_overrides(&profile, &[]);
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen,
            low_mem: false,
            lint_issues: vec![],
        },
    )
    .unwrap();
    artifacts.runtime_bytes
}

#[test]
fn tampered_headers_checksum_alignment_and_overlap_are_rejected_without_panic() {
    let base = compile_lines(&["DOMAIN-SUFFIX,google.com,PROXY", "FINAL,DIRECT"], 1);
    assert!(XoCompiledRules::from_bytes_owned(base.clone()).is_ok());

    // 1. Bad magic
    let mut bad_magic = base.clone();
    bad_magic[0] = b'X';
    bad_magic[1] = b'X';
    assert_eq!(
        XoCompiledRules::from_bytes_owned(bad_magic)
            .err()
            .unwrap()
            .code(),
        "XO_BIN_MAGIC"
    );

    // 2. Bad version
    let mut bad_ver = base.clone();
    bad_ver[6] = 99;
    assert_eq!(
        XoCompiledRules::from_bytes_owned(bad_ver)
            .err()
            .unwrap()
            .code(),
        "XO_BIN_VERSION"
    );

    // 3. Single-byte flip in payload -> SHA-256 mismatch
    let mut bad_sha = base.clone();
    let last = bad_sha.len() - 1;
    bad_sha[last] ^= 0x01;
    assert_eq!(
        XoCompiledRules::from_bytes_owned(bad_sha)
            .err()
            .unwrap()
            .code(),
        "XO_BIN_CHECKSUM"
    );

    // Helper to resign payload SHA-256 after mutating section directory
    let resign = |buf: &mut Vec<u8>| {
        let len = buf.len() as u64;
        buf[24..32].copy_from_slice(&len.to_le_bytes());
        let sha = Sha256::digest(&buf[64..]);
        buf[32..64].copy_from_slice(sha.as_slice());
    };

    // 4. Misaligned section offset
    let mut misalign = base.clone();
    let orig_off = u64::from_le_bytes(misalign[64 + 8..64 + 16].try_into().unwrap());
    misalign[64 + 8..64 + 16].copy_from_slice(&(orig_off + 1).to_le_bytes());
    resign(&mut misalign);
    assert_eq!(
        XoCompiledRules::from_bytes_owned(misalign)
            .err()
            .unwrap()
            .code(),
        "XO_BIN_BOUNDS"
    );

    // 5. Out-of-bounds overflow offset+len
    let mut overflow = base.clone();
    overflow[64 + 16..64 + 24].copy_from_slice(&u64::MAX.to_le_bytes());
    resign(&mut overflow);
    assert_eq!(
        XoCompiledRules::from_bytes_owned(overflow)
            .err()
            .unwrap()
            .code(),
        "XO_BIN_BOUNDS"
    );

    // 6. Overlapping sections
    let mut overlap = base;
    let sec0_off = u64::from_le_bytes(overlap[64 + 8..64 + 16].try_into().unwrap());
    // Point section 1 at section 0's offset
    overlap[64 + 24 + 8..64 + 24 + 16].copy_from_slice(&sec0_off.to_le_bytes());
    resign(&mut overlap);
    assert_eq!(
        XoCompiledRules::from_bytes_owned(overlap)
            .err()
            .unwrap()
            .code(),
        "XO_BIN_BOUNDS"
    );
}

#[test]
fn cidr_same_target_overlap_returns_smallest_rule_id() {
    let bytes = compile_lines(
        &[
            "DOMAIN,placeholder.invalid,PROXY", // rule_id = 0
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", // rule_id = 1
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", // rule_id = 2
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", // rule_id = 3
            "IP-CIDR,10.1.0.0/16,DIRECT,no-resolve", // rule_id = 4 (overlaps rule_id=1!)
            "FINAL,PROXY", // rule_id = 5
        ],
        7,
    );
    let rules = XoCompiledRules::from_bytes_owned(bytes).unwrap();
    let mut ctx = xo_router::XoPacketContext::simple("internal.local", 443);
    ctx.dst_ip = Some("10.1.2.3".parse::<IpAddr>().unwrap());
    let mut dns = XoSkipDnsOracle::default();
    let mut trace = XoNoopTraceSink;
    let dec = evaluate(&rules, &ctx, &mut dns, &mut trace);
    assert_eq!(dec.matched_rule_id, Some(1));
    assert!(matches!(
        dec.target,
        XoRuleTargetResolved::Builtin {
            action: XoBuiltinAction::Direct,
            ..
        }
    ));
}

#[test]
fn no_resolve_skips_dns_and_non_no_resolve_queries_once() {
    // 5 no-resolve IP rules
    let bytes_nr = compile_lines(
        &[
            "IP-CIDR,1.1.1.0/24,PROXY,no-resolve",
            "IP-CIDR,2.2.2.0/24,DIRECT,no-resolve",
            "IP-CIDR,3.3.3.0/24,PROXY,no-resolve",
            "IP-CIDR,4.4.4.0/24,DIRECT,no-resolve",
            "IP-CIDR,5.5.5.0/24,PROXY,no-resolve",
            "FINAL,DIRECT",
        ],
        1,
    );
    let rules_nr = XoCompiledRules::from_bytes_owned(bytes_nr).unwrap();
    let ctx = xo_router::XoPacketContext::simple("example.com", 443);
    let mut dns_nr = XoMapDnsOracle::with_records([(
        "example.com".into(),
        vec!["9.9.9.9".parse().unwrap()],
    )]);
    let mut trace = XoRecordingTraceSink::default();
    let _ = evaluate(&rules_nr, &ctx, &mut dns_nr, &mut trace);
    assert_eq!(dns_nr.resolve_count(), 0);

    // 2 non-no-resolve IP rules -> MUST call DNS exactly once and reuse result
    let bytes_res = compile_lines(
        &[
            "IP-CIDR,1.1.1.0/24,PROXY",
            "IP-CIDR,9.9.9.0/24,DIRECT",
            "FINAL,PROXY",
        ],
        2,
    );
    let rules_res = XoCompiledRules::from_bytes_owned(bytes_res).unwrap();
    let mut dns_res = XoMapDnsOracle::with_records([(
        "example.com".into(),
        vec!["9.9.9.9".parse().unwrap()],
    )]);
    let mut trace2 = XoRecordingTraceSink::default();
    let dec = evaluate(&rules_res, &ctx, &mut dns_res, &mut trace2);
    assert_eq!(dns_res.resolve_count(), 1);
    assert_eq!(dec.dns_queries, 1);
    assert!(matches!(
        dec.target,
        XoRuleTargetResolved::Builtin {
            action: XoBuiltinAction::Direct,
            ..
        }
    ));
}

#[test]
fn visibility_domain_boundary_and_what_if_overlay() {
    let bytes = compile_lines(
        &[
            "PROCESS-NAME,game.exe,DIRECT",
            "USER-AGENT,MyApp,REJECT",
            "DOMAIN-SUFFIX,google.com,PROXY",
            "FINAL,DIRECT",
        ],
        1,
    );
    let rules = XoCompiledRules::from_bytes_owned(bytes).unwrap();

    // `notgoogle.com` must NOT match `DOMAIN-SUFFIX,google.com`
    let mut ctx = xo_router::XoPacketContext::simple("notgoogle.com", 443);
    ctx.platform = XoPlatform::Ios;
    let mut dns = XoSkipDnsOracle::default();
    let mut trace = XoRecordingTraceSink::default();
    let dec = evaluate(&rules, &ctx, &mut dns, &mut trace);
    assert!(dec.skipped_reasons.contains(&XoSkipReason::UnsupportedPlatform));
    assert!(dec.skipped_reasons.contains(&XoSkipReason::RequiresHttpOrMitm));
    assert!(matches!(
        dec.target,
        XoRuleTargetResolved::Builtin {
            action: XoBuiltinAction::Direct,
            ..
        }
    ));

    // What-If overlay flips `notgoogle.com` to REJECT without modifying underlying rules
    let overlay = vec![XoOverlayRule {
        matcher: XoRuleMatcher::DomainSuffix {
            value: "notgoogle.com".into(),
        },
        target_label: "REJECT".into(),
        no_resolve: false,
    }];
    let what_if = evaluate_with_overlay(&rules, &overlay, &ctx, &mut dns, &mut trace);
    assert!(what_if.changed);
    assert!(matches!(
        what_if.before.target,
        XoRuleTargetResolved::Builtin {
            action: XoBuiltinAction::Direct,
            ..
        }
    ));
    assert!(matches!(
        what_if.after.target,
        XoRuleTargetResolved::Builtin {
            action: XoBuiltinAction::Reject,
            ..
        }
    ));
    assert!(what_if.after.from_overlay);
    let _ = (XoRuleModifiers::default(), XoRuleOrigin::Mihomo);
}

#[test]
fn fifty_thousand_rules_compile_and_lookup_benchmark() {
    let mut profile = XoProfileIR::default();
    for i in 0..50_000u32 {
        profile.rules.push(xo_core::XoRuleIR::new(
            XoRuleMatcher::DomainSuffix {
                value: format!("s{i}.bench.example"),
            },
            "PROXY",
            XoRuleModifiers::default(),
            XoRuleOrigin::RuleSet,
            None,
        ));
    }
    profile
        .rules
        .push(parse_rule_line("DOMAIN-SUFFIX,target.hit.example,DIRECT").unwrap());
    profile.rules.push(parse_rule_line("FINAL,REJECT").unwrap());

    let t0 = Instant::now();
    let merged = merge_overrides(&profile, &[]);
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen: 99,
            low_mem: false,
            lint_issues: vec![],
        },
    )
    .unwrap();
    let compile_ms = t0.elapsed().as_millis();
    let bin_bytes = artifacts.runtime_bytes.len();

    let rules = XoCompiledRules::from_bytes_owned(artifacts.runtime_bytes).unwrap();
    let ctx = xo_router::XoPacketContext::simple("sub.s49999.bench.example", 443);
    let mut dns = XoSkipDnsOracle::default();
    let mut trace = XoNoopTraceSink;

    let t1 = Instant::now();
    let mut last_hit = None;
    for _ in 0..1_000 {
        last_hit = evaluate(&rules, &ctx, &mut dns, &mut trace).matched_rule_id;
    }
    let lookup_us = t1.elapsed().as_micros();
    eprintln!(
        "50k bench: compile={compile_ms}ms, binary={bin_bytes} bytes, 1000 lookups={lookup_us}us"
    );
    assert_eq!(last_hit, Some(49_999));
}
