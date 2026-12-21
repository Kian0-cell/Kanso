#![cfg(feature = "frb")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use xo_ctl::frb_api::{
    XoFrbSimulateReq, XoFrbTimelineEventInputDto, frb_compile_profile, frb_create_session,
    frb_diff_subscriptions, frb_enrich_timeline_event, frb_get_capabilities, frb_get_status_sync,
    frb_get_storage_info, frb_import_subscription_text, frb_ingest_pending_batches, frb_init_paths,
    frb_query_node_latency_history, frb_query_traffic_ranking, frb_set_rates_subscribed,
    frb_set_timeline_subscribed, frb_simulate_rule,
};
use xo_ipc::{XoStatBatch, XoStatDeltaRow};

#[test]
fn frb_api_capabilities_isolation_compile_sim_and_stats_roundtrip() {
    let session = frb_create_session();

    // 1) Capabilities mark MITM supported (Phase 7) and Phase 8 items deferred.
    let caps = frb_get_capabilities();
    let mitm = caps.items.iter().find(|c| c.id == "mitm").unwrap();
    assert!(mitm.supported);
    assert!(mitm.phase_hint.is_none());
    let audit = xo_ctl::frb_api::frb_audit_module_text(
        "[MITM]\nhostname = *\nca-p12 = bad\n[Script]\nt = type=cron\n".into(),
        Some("test.sgmodule".into()),
    )
    .unwrap();
    assert!(audit.has_wildcard_all);
    assert_eq!(audit.rejected_directives.len(), 1);
    assert_eq!(audit.host_app_only_scripts, vec!["t"]);
    let sync = caps.items.iter().find(|c| c.id == "e2ee_sync").unwrap();
    assert!(sync.supported);
    assert!(sync.phase_hint.is_none());
    let tier2 = caps.items.iter().find(|c| c.id == "tier2_protocols").unwrap();
    assert!(tier2.supported);
    assert!(tier2.phase_hint.is_none());

    // 2) Subscription flags toggle synchronously.
    frb_set_timeline_subscribed(&session, true);
    frb_set_rates_subscribed(&session, true);
    let st = frb_get_status_sync(&session);
    assert!(st.timeline_subscribed && st.rates_subscribed);

    // 3) Path isolation guard rejects equal/nested dirs.
    let base = tempfile::tempdir().unwrap();
    let same = base.path().join("same");
    let err = frb_init_paths(
        &session,
        same.to_string_lossy().into_owned(),
        same.to_string_lossy().into_owned(),
    )
    .unwrap_err();
    assert_eq!(err.code, "XO_SHARED_SQLITE_FORBIDDEN");

    let priv_dir = base.path().join("priv");
    let share_dir = base.path().join("share");
    let _ = frb_init_paths(
        &session,
        priv_dir.to_string_lossy().into_owned(),
        share_dir.to_string_lossy().into_owned(),
    )
    .unwrap();

    // 4) Import + semantic diff + honest empty latency history.
    let yaml_v1 = "proxies: []\nproxy-groups: []\nrules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - MATCH,PROXY\n";
    let yaml_v2 = "proxies: []\nproxy-groups: []\nrules:\n  - DOMAIN-SUFFIX,example.com,REJECT\n  - MATCH,PROXY\n";
    let imp = frb_import_subscription_text(yaml_v1.into()).unwrap();
    assert_eq!(imp.detected_format, "yaml");
    assert_eq!(imp.rule_count, 2);
    let diff = frb_diff_subscriptions(yaml_v1.into(), yaml_v2.into()).unwrap();
    assert_eq!(diff.rules_modified, 1);
    let imp_secret = frb_import_subscription_text(
        "trojan://super-secret-pass@example.com:443?sni=example.com#NodeA".into(),
    )
    .unwrap();
    assert_eq!(imp_secret.detected_format, "uri");
    assert_eq!(imp_secret.nodes.len(), 1);
    assert_eq!(imp_secret.nodes[0].protocol, "trojan");
    assert_eq!(imp_secret.nodes[0].security, "tls");
    assert_eq!(imp_secret.nodes[0].transport, "tcp");
    assert!(!imp_secret.nodes[0].protocol.contains("super-secret-pass"));
    assert!(frb_query_node_latency_history("deadbeef".into()).is_empty());

    // 5) Compile -> simulate What-If -> enrich timeline strictly by (compile_gen, rule_id).
    let compiled = frb_compile_profile(&session, yaml_v1.into(), "upstream".into(), None, 1, false).unwrap();
    assert_eq!(compiled.compile_gen, 1);
    let storage = frb_get_storage_info(&session).unwrap();
    assert!(storage.meta_db_bytes > 0);

    let sim = frb_simulate_rule(XoFrbSimulateReq {
        runtime_bin_path: compiled.runtime_bin_path,
        host: "example.com".into(),
        dst_ip: None,
        dst_port: 443,
        network: "tcp".into(),
        platform: "windows".into(),
        process_name: None,
        user_agent: None,
        url: None,
        overlay_rules: vec!["DOMAIN-SUFFIX,example.com,REJECT".into()],
    })
    .unwrap();
    assert!(sim.changed && sim.from_overlay);

    let enriched = frb_enrich_timeline_event(
        &session,
        XoFrbTimelineEventInputDto {
            event_id: 1,
            compile_gen: 1,
            rule_id: Some(0),
            ts_unix_ms: 100,
            inbound_proto: "tun-tcp".into(),
            target_display: "example.com:443".into(),
            process_name: None,
            outbound_label: "DIRECT".into(),
            action: "DIRECT".into(),
            bytes_up: 10,
            bytes_down: 20,
            end_reason: "normal".into(),
        },
    )
    .unwrap();
    assert!(!enriched.archived_gen);
    assert!(enriched.rule_raw_text.is_some());

    let archived = frb_enrich_timeline_event(
        &session,
        XoFrbTimelineEventInputDto {
            event_id: 2,
            compile_gen: 77,
            rule_id: Some(0),
            ts_unix_ms: 200,
            inbound_proto: "tun-tcp".into(),
            target_display: "example.com:443".into(),
            process_name: None,
            outbound_label: "DIRECT".into(),
            action: "DIRECT".into(),
            bytes_up: 10,
            bytes_down: 20,
            end_reason: "normal".into(),
        },
    )
    .unwrap();
    assert!(archived.archived_gen);

    // 6) Batch ingest + ranking report.
    let batch = XoStatBatch {
        boot_id: 10,
        batch_seq: 1,
        rows: vec![XoStatDeltaRow {
            hour_bucket: 480_000,
            net_type: 1,
            domain_key: "api.example.com".into(),
            process_name: Some("chrome.exe".into()),
            node_key: "node-a".into(),
            group_key: "Proxy".into(),
            action: 1,
            bytes_up: 100,
            bytes_down: 400,
            conn_count: 1,
            blocked_count: 0,
            rewritten_count: 0,
        }],
    };
    std::fs::write(share_dir.join(batch.filename()), batch.encode().unwrap()).unwrap();
    let ing = frb_ingest_pending_batches(&session).unwrap();
    assert_eq!(ing.ingested, 1);

    let rep = frb_query_traffic_ranking(&session, "day".into(), "domain".into(), 5, 480_000).unwrap();
    assert_eq!(rep.current_total_bytes, 500);
    assert_eq!(rep.entries[0].key, "api.example.com");
}
