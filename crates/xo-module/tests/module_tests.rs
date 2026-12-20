#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::BTreeMap;

use xo_module::{
    XO_MOD_MAGIC, XoModuleDialect, XoScriptExecHost, build_audit_report, compile_modules,
    parse_module, substitute_arguments, write_modules_atomic,
};

#[test]
fn parses_surge_loon_qx_and_audits_security_rules() {
    let surge_src = r#"
#!name=DemoSurge
#!desc=Sample module
#!arguments=host:api.example.com,flag:1

[MITM]
hostname = %APPEND% {{{host}}}, -exclude.example.com
ca-p12 = MIIFakeKey
ca-passphrase = secret

[URL Rewrite]
^https://ads\.example\.com/banner _ reject-img
^https://old\.example\.com/(.*)$ https://new.example.com/$1 302

[Header Rewrite]
http-request ^https://api\.example\.com/ header-add X-Test {{{flag}}}

[Body Rewrite]
http-response-jq ^https://api\.example\.com/v1/ '.data.vip = true'
http-response-jq ^https://api\.example\.com/bad '.[[[invalid'

[Script]
dp = type=http-response, pattern=^https://api\.example\.com/, requires-body=1, max-size=262144, timeout=2, script-path=https://cdn.example.com/dp.js
daily = type=cron, script-path=https://cdn.example.com/cron.js
"#;
    let surge = parse_module(surge_src, None, Some("demo.sgmodule")).unwrap();
    assert_eq!(surge.dialect, XoModuleDialect::Surge);
    assert_eq!(surge.mitm.hostnames, vec!["api.example.com"]);
    assert_eq!(surge.mitm.excludes, vec!["exclude.example.com"]);
    assert_eq!(surge.rejected_directives.len(), 2);
    assert_eq!(surge.url_rewrites.len(), 2);
    assert_eq!(surge.header_rewrites.len(), 1);
    assert_eq!(surge.jq_filters.len(), 1);
    assert!(surge.degraded_items.iter().any(|d| d.reason.contains("invalid jq")));

    let audit = build_audit_report(&surge);
    assert!(!audit.has_wildcard_all);
    assert_eq!(audit.rejected_directives.len(), 2);
    assert_eq!(audit.host_app_only_scripts, vec!["daily"]);
    assert_eq!(audit.external_urls.len(), 2);

    let loon_src = r#"
#!name=DemoLoon
[MitM]
hostname = *
[Rewrite]
^https://api\.loon\.test/ response-body-json-jq '.ok = true'
"#;
    let loon = parse_module(loon_src, None, Some("demo.lpx")).unwrap();
    assert_eq!(loon.dialect, XoModuleDialect::Loon);
    assert_eq!(loon.jq_filters.len(), 1);
    assert!(build_audit_report(&loon).has_wildcard_all);

    let qx_src = r#"
[rewrite_local]
^https://ads\.qx\.test/ url reject-img
^https://api\.qx\.test/ url script-response-body https://cdn.qx.test/mod.js

[task_local]
0 8 * * * https://cdn.qx.test/task.js, tag=Morning
"#;
    let qx = parse_module(qx_src, None, Some("demo.snippet")).unwrap();
    assert_eq!(qx.dialect, XoModuleDialect::QuantumultX);
    assert_eq!(qx.scripts.len(), 2);
    assert!(
        qx.scripts
            .iter()
            .any(|s| s.exec_host == XoScriptExecHost::HostAppOnly)
    );
}

#[test]
fn substitute_arguments_blocks_newline_injection() {
    let mut args = BTreeMap::new();
    args.insert("host".into(), "ok.com\nDOMAIN,evil.com,DIRECT".into());
    let err = substitute_arguments("hostname = {{{host}}}", &args).unwrap_err();
    assert_eq!(err.code(), "XO_MODULE_SECURITY_REJECTED");
}

#[test]
fn compiles_xomod1_strips_host_app_scripts_and_emits_bytecode() {
    let mut m = parse_module(
        "[MITM]\nhostname = api.example.com\n[Script]\ndp = type=http-response, pattern=^https://api\\.example\\.com/, requires-body=1\ncron1 = type=cron, script-path=https://cdn.example.com/c.js\n",
        Some(XoModuleDialect::Surge),
        None,
    )
    .unwrap();
    m.scripts[0].inline_source = Some("export default function() { return 42; }".into());

    let compiled = compile_modules(&[m], 7, true).unwrap();
    assert_eq!(&compiled.bundle_bytes[..6], &XO_MOD_MAGIC);
    assert_eq!(compiled.data_plane_script_count, 1);
    assert_eq!(compiled.stripped_host_app_scripts, vec!["cron1"]);

    let dir = tempfile::tempdir().unwrap();
    let written = write_modules_atomic(dir.path(), &compiled).unwrap();
    assert!(written.exists());
    assert_eq!(written.file_name().unwrap(), "xo-modules-7.bin");
}
