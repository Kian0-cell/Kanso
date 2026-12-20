#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use xo_core::XoError;
use xo_mitm::{
    TRANSPARENT_1X1_GIF, XoCaptureController, XoJsLimits, XoJsScriptInput, XoJsVm, XoJsVmPool,
    XoLeafCertCache, XoMemoryScriptStore, XoMitmConfig, XoMitmHttpHook, XoModuleStore, XoRootCa,
    XoStoredDialect, XoStoredHeaderOp, XoStoredHeaderRule, XoStoredJqRule, XoStoredPhase,
    apply_header_rewrites, apply_jq_rewrites, buffer_or_passthrough, decompress_bounded,
    evaluate_url_phase, rewrite_http_response, validate_subrequest_url,
};
use xo_module::{XoModuleDialect, compile_modules, parse_module, write_modules_atomic};
use xo_proto::XoHttpHook;

#[tokio::test]
async fn xomod1_roundtrip_tamper_and_fingerprint_mismatch() {
    let mut m = parse_module(
        r#"
[MITM]
hostname = api.example.com, -skip.example.com
[URL Rewrite]
^https://ads\.example\.com/ _ reject-img
[Body Rewrite]
http-response-jq ^https://api\.example\.com/ '.vip = true'
[Script]
s1 = type=http-response, pattern=^https://api\.example\.com/, requires-body=1
cron1 = type=cron, script-path=https://cdn.example.com/cron.js
"#,
        Some(XoModuleDialect::Surge),
        None,
    )
    .unwrap();
    m.scripts[0].inline_source = Some("export default function() { return 1; }".into());

    let compiled = compile_modules(&[m], 3, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = write_modules_atomic(dir.path(), &compiled).unwrap();

    let store = XoModuleStore::open(&path).unwrap();
    assert_eq!(store.compile_gen, 3);
    assert_eq!(store.scripts.len(), 1); // cron1 stripped
    assert!(!store.script_bytecode(&store.scripts[0]).unwrap().is_empty());

    let url_res = evaluate_url_phase("https://ads.example.com/a.png", &store).unwrap();
    assert_eq!(
        url_res,
        xo_mitm::XoUrlRewriteOutcome::SyntheticResponse {
            status: 200,
            content_type: "image/gif",
            body: TRANSPARENT_1X1_GIF.to_vec(),
        }
    );

    // Tamper magic bytes -> Err(BinMagic)
    let mut bad_magic = compiled.bundle_bytes.clone();
    bad_magic[0] = b'Z';
    let p_magic = dir.path().join("bad-magic.bin");
    std::fs::write(&p_magic, &bad_magic).unwrap();
    assert_eq!(XoModuleStore::open(&p_magic).err(), Some(XoError::BinMagic));

    // Tamper payload -> Err(BinChecksum)
    let mut bad_sha = compiled.bundle_bytes.clone();
    let last = bad_sha.len() - 1;
    bad_sha[last] ^= 0xff;
    let p_sha = dir.path().join("bad-sha.bin");
    std::fs::write(&p_sha, &bad_sha).unwrap();
    assert_eq!(XoModuleStore::open(&p_sha).err(), Some(XoError::BinChecksum));
}

#[tokio::test]
async fn root_ca_public_export_and_singleflight_leaf_cache() {
    let ca = XoRootCa::generate().unwrap();
    let pub_pem = ca.export_public_cert_pem();
    assert!(pub_pem.contains("BEGIN CERTIFICATE"));
    assert!(!pub_pem.contains("PRIVATE KEY"));
    assert_eq!(ca.sha256_fingerprint_hex().len(), 64);

    let cache = Arc::new(XoLeafCertCache::new(ca, 64));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let c = Arc::clone(&cache);
        handles.push(tokio::spawn(async move {
            c.get_or_issue("example.test").await.unwrap()
        }));
    }
    for h in handles {
        let ident = h.await.unwrap();
        assert_eq!(ident.cert_chain.len(), 2);
    }
    // Singleflight guarantees 16 concurrent callers sign only 1 leaf cert.
    assert_eq!(cache.issued_count(), 1);
}

#[test]
fn gzip_bomb_and_crlf_header_injection_are_blocked() {
    // Compress 4 MiB of zeros into a few KB.
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    let zeros = vec![0u8; 4 * 1024 * 1024];
    enc.write_all(&zeros).unwrap();
    let bomb = enc.finish().unwrap();
    assert!(bomb.len() < 32 * 1024);

    let err = decompress_bounded(&bomb, Some("gzip"), 1024 * 1024).unwrap_err();
    assert!(matches!(err, XoError::MitmBodyTooLarge { .. }));

    let mut headers = Vec::new();
    let rules = vec![XoStoredHeaderRule {
        phase: XoStoredPhase::Response,
        url_pattern: ".*".into(),
        op: XoStoredHeaderOp::Add {
            name: "X-Ok".into(),
            value: "safe\r\nX-Evil: 1".into(),
        },
        source_line: 1,
    }];
    let hdr_err =
        apply_header_rewrites("https://example.com/", XoStoredPhase::Response, &mut headers, &rules)
            .unwrap_err();
    assert_eq!(hdr_err.code(), "XO_MITM_HEADER_INVALID");
}

#[test]
fn jq_rewrite_xjon_firewall_and_timeout_fuse() {
    let rules = vec![XoStoredJqRule {
        phase: XoStoredPhase::Response,
        url_pattern: "api\\.test".into(),
        expr: ".vip = true".into(),
        source_line: 1,
    }];
    let (out, changed) = apply_jq_rewrites(
        "https://api.test/v1",
        XoStoredPhase::Response,
        br#"{"vip":false}"#,
        &rules,
        1024 * 1024,
        64,
        250,
    )
    .unwrap();
    assert!(changed);
    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["vip"], true);

    // XJON firewall blocks NaN / Infinity.
    let nan_rule = vec![XoStoredJqRule {
        phase: XoStoredPhase::Response,
        url_pattern: ".*".into(),
        expr: "{x: (0/0)}".into(),
        source_line: 1,
    }];
    assert!(
        apply_jq_rewrites(
            "https://api.test/nan",
            XoStoredPhase::Response,
            b"{}",
            &nan_rule,
            1024 * 1024,
            64,
            250
        )
        .is_err()
    );

    // Deep nesting guard.
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert!(
        apply_jq_rewrites(
            "https://api.test/deep",
            XoStoredPhase::Response,
            deep.as_bytes(),
            &rules,
            1024 * 1024,
            64,
            250
        )
        .is_err()
    );

    // Infinite recursion timeout fuse.
    let loop_rule = vec![XoStoredJqRule {
        phase: XoStoredPhase::Response,
        url_pattern: ".*".into(),
        expr: "def f: 1 + f; f".into(),
        source_line: 1,
    }];
    assert!(
        apply_jq_rewrites(
            "https://api.test/loop",
            XoStoredPhase::Response,
            b"{}",
            &loop_rule,
            1024 * 1024,
            64,
            120
        )
        .is_err()
    );
}

#[test]
fn quickjs_sandbox_fuses_atomics_and_dual_shims() {
    let store = XoMemoryScriptStore::default();
    let limits = XoJsLimits {
        memory_limit_bytes: 2 * 1024 * 1024,
        stack_limit_bytes: 128 * 1024,
        timeout_ms: 150,
        max_idle_vms: 1,
        idle_ttl_secs: 10,
    };
    let vm = XoJsVm::new(limits).unwrap();
    let input = XoJsScriptInput {
        url: "https://api.example.com/v1".into(),
        method: "GET".into(),
        status: Some(200),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: Some(r#"{"ok":false}"#.into()),
        argument: Some("demo".into()),
    };

    // 1) Infinite loop interrupted cleanly.
    let loop_err = vm
        .execute_source(XoStoredDialect::Surge, "m1", "while (true) {}", &input, &store)
        .unwrap_err();
    assert_eq!(loop_err.code(), "XO_MITM_JS_ERROR");

    // 2) Memory bomb caught by set_memory_limit (proves rust-alloc is NOT enabled!).
    let mem_err = vm
        .execute_source(
            XoStoredDialect::Surge,
            "m1",
            "const a = []; while (true) { a.push('x'.repeat(262144)); }",
            &input,
            &store,
        )
        .unwrap_err();
    assert_eq!(mem_err.code(), "XO_MITM_JS_ERROR");

    // 3) Stack overflow caught by set_max_stack_size.
    let stack_err = vm
        .execute_source(
            XoStoredDialect::Surge,
            "m1",
            "function f() { return f() + 1; } f();",
            &input,
            &store,
        )
        .unwrap_err();
    assert_eq!(stack_err.code(), "XO_MITM_JS_ERROR");

    // 4) Dual Shims (Surge + QX) and Atomics defense-in-depth verified.
    let pool = XoJsVmPool::new(limits);
    assert_eq!(pool.idle_count(), 0);
    let surge_out = pool
        .execute_source(
            XoStoredDialect::Surge,
            "m1",
            "$persistentStore.write('v', 'k'); $done({ body: $persistentStore.read('k') + ':' + $argument });",
            &input,
            &store,
        )
        .unwrap();
    assert!(surge_out.done_called);
    assert!(!surge_out.atomics_present);
    assert_eq!(surge_out.body.as_deref(), Some("v:demo"));
    assert_eq!(pool.idle_count(), 1);

    let qx_out = pool
        .execute_source(
            XoStoredDialect::QuantumultX,
            "m2",
            "$prefs.setValueForKey('qv', 'qk'); $done({ statusCode: 201, body: $prefs.valueForKey('qk') });",
            &input,
            &store,
        )
        .unwrap();
    assert_eq!(qx_out.status, Some(201));
    assert_eq!(qx_out.body.as_deref(), Some("qv"));

    // Pressure trim destroys idle VM immediately.
    pool.trim_and_evict_vms();
    assert_eq!(pool.idle_count(), 0);
}

#[test]
fn ssrf_guard_pinning_bypass_and_capture_auto_off() {
    for bad in [
        "http://127.0.0.1:8080/a",
        "http://localhost/a",
        "http://198.18.0.1/fakeip",
        "http://10.0.0.5/internal",
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
    ] {
        assert_eq!(
            validate_subrequest_url(bad, false).unwrap_err().code(),
            "XO_MITM_SSRF_BLOCKED",
            "expected SSRF block for {bad}"
        );
    }
    assert!(validate_subrequest_url("https://example.com/ok", false).is_ok());

    // Gate #1: Pinning bypass even when wildcard '*' is enabled.
    let m = parse_module("[MITM]\nhostname = *\n", Some(XoModuleDialect::Surge), None).unwrap();
    let compiled = compile_modules(&[m], 1, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p = write_modules_atomic(dir.path(), &compiled).unwrap();
    let store = Arc::new(XoModuleStore::open(&p).unwrap());
    let ca = XoRootCa::generate().unwrap();
    let hook = XoMitmHttpHook::new(XoMitmConfig {
        enabled: true,
        ..XoMitmConfig::ios_low_mem()
    });
    hook.set_leaf_cache(Some(Arc::new(XoLeafCertCache::new(ca, 16))));
    hook.swap_module_store(Some(store));

    assert!(hook.should_intercept("api.example.com", 443));
    assert!(!hook.should_intercept("icloud.com", 443));
    assert!(!hook.should_intercept("idmsa.apple.com", 443));

    // Gate #4: 15-minute auto-off clock (900s).
    let cap = XoCaptureController::new(900, 16, 16 * 1024);
    assert!(!cap.is_active(1000));
    cap.enable(1000);
    assert!(cap.is_active(1899));
    assert!(!cap.is_active(1901));
    let redacted = XoCaptureController::redact_headers(&[
        ("Authorization".into(), "Bearer secret".into()),
        ("Content-Type".into(), "application/json".into()),
    ]);
    assert_eq!(redacted[0].1, "<redacted>");
    assert_eq!(redacted[1].1, "application/json");
}

#[tokio::test]
async fn five_mib_response_streams_passthrough_under_ios_low_mem_limit() {
    let payload: Vec<u8> = (0..(5 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_sha = Sha256::digest(&payload);

    let mut reader = std::io::Cursor::new(payload);
    let mut writer = Vec::new();
    let cfg = XoMitmConfig::ios_low_mem(); // 1.5 MiB hard cap
    let buffered = buffer_or_passthrough(&mut reader, &mut writer, cfg.max_response_body_bytes)
        .await
        .unwrap();
    assert!(buffered.is_none()); // Must bypass buffering seamlessly!
    assert_eq!(Sha256::digest(&writer), expected_sha);
}

#[test]
fn full_gzip_json_rewrite_pipeline_produces_redacted_diff() {
    let m = parse_module(
        "[MITM]\nhostname = api.example.com\n[Header Rewrite]\nhttp-response ^https://api\\.example\\.com/ header-add X-Xo-Rewritten 1\n[Body Rewrite]\nhttp-response-jq ^https://api\\.example\\.com/ '.vip = true'\n",
        Some(XoModuleDialect::Surge),
        None,
    )
    .unwrap();
    let compiled = compile_modules(&[m], 2, false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p = write_modules_atomic(dir.path(), &compiled).unwrap();
    let store = XoModuleStore::open(&p).unwrap();
    let cfg = XoMitmConfig::desktop();
    let cap = XoCaptureController::new(900, 16, 16 * 1024);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    cap.enable(now);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"vip":false}"#).unwrap();
    let gz_body = gz.finish().unwrap();

    let res = rewrite_http_response(
        "https://api.example.com/profile",
        "api.example.com",
        200,
        vec![("Content-Encoding".into(), "gzip".into())],
        &gz_body,
        &store,
        &cfg,
        &cap,
    );
    assert!(res.modified);
    assert!(!res.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")));
    let v: serde_json::Value = serde_json::from_slice(&res.body).unwrap();
    assert_eq!(v["vip"], true);
    let diffs = cap.snapshot();
    assert_eq!(diffs.len(), 1);
    assert!(diffs[0].after_preview.contains("true"));
    let _ = Duration::from_secs(1);
}

#[cfg(windows)]
#[test]
#[ignore = "requires interactive Windows user confirmation"]
fn windows_root_ca_install_check_and_remove() {
    let ca = XoRootCa::generate().unwrap();
    xo_mitm::trust_win::install_root_ca_der(ca.cert_der()).unwrap();
    assert!(xo_mitm::trust_win::is_root_ca_installed(ca.cert_der()).unwrap());
    let removed = xo_mitm::trust_win::remove_root_ca_der(ca.cert_der()).unwrap();
    assert!(removed >= 1);
}
