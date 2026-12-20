#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::fs;
use std::time::Duration;

use xo_core::{XoPlatform, XoRuleMatcher, XoRulePreset};
use xo_ctl::{
    XoConnectionPhase, XoController, XoDataPaths, XoRuleProvenance, XoStatsDb, XoStatsDimension,
    XoTimeWindow, coordinate_hot_reload, enrich_timeline_event, ingest_pending_batches,
    simulate_with_overlay,
};
use xo_ipc::{
    XoDaemonStateSnapshot, XoIpcClient, XoIpcMessage, XoIpcReloadClosePolicy, XoIpcTimelineEvent,
    XoStatBatch, XoStatDeltaRow, read_frame, write_frame,
};
use xo_router::{XoOverlayRule, XoPacketContext};
use xo_sub::{XoMetaDb, parse_clash_yaml};

#[test]
fn data_paths_reject_equal_and_nested_directories() {
    let base = tempfile::tempdir().unwrap();
    let p = base.path().join("same");
    assert_eq!(
        XoDataPaths::new(&p, &p).unwrap_err().code(),
        "XO_SHARED_SQLITE_FORBIDDEN"
    );
    let nested = p.join("sub");
    assert_eq!(
        XoDataPaths::new(&p, &nested).unwrap_err().code(),
        "XO_SHARED_SQLITE_FORBIDDEN"
    );
    assert_eq!(
        XoDataPaths::new(&nested, &p).unwrap_err().code(),
        "XO_SHARED_SQLITE_FORBIDDEN"
    );
    assert!(XoDataPaths::new(base.path().join("priv"), base.path().join("shared")).is_ok());
}

#[test]
fn batch_ingester_is_idempotent_quarantines_corrupt_and_computes_top_k() {
    let priv_dir = tempfile::tempdir().unwrap();
    let share_dir = tempfile::tempdir().unwrap();
    let paths = XoDataPaths::new(priv_dir.path(), share_dir.path()).unwrap();
    let mut db = XoStatsDb::open(&paths.stats_db_path()).unwrap();

    let now_hour = 480_000i64;
    let b1 = XoStatBatch {
        boot_id: 1,
        batch_seq: 1,
        rows: vec![
            XoStatDeltaRow {
                hour_bucket: now_hour,
                net_type: 1,
                domain_key: "alpha.example".into(),
                process_name: Some("app.exe".into()),
                node_key: "n1".into(),
                group_key: "G".into(),
                action: 1,
                bytes_up: 100,
                bytes_down: 900,
                conn_count: 1,
                blocked_count: 0,
                rewritten_count: 0,
            },
            XoStatDeltaRow {
                hour_bucket: now_hour,
                net_type: 1,
                domain_key: "beta.example".into(),
                process_name: Some("b.exe".into()),
                node_key: "n1".into(),
                group_key: "G".into(),
                action: 1,
                bytes_up: 50,
                bytes_down: 150,
                conn_count: 1,
                blocked_count: 0,
                rewritten_count: 0,
            },
            XoStatDeltaRow {
                hour_bucket: now_hour - 30, // previous 24h window
                net_type: 1,
                domain_key: "prev.example".into(),
                process_name: Some("c.exe".into()),
                node_key: "n1".into(),
                group_key: "G".into(),
                action: 1,
                bytes_up: 100,
                bytes_down: 400,
                conn_count: 1,
                blocked_count: 0,
                rewritten_count: 0,
            },
        ],
    };
    let b1_bytes = b1.encode().unwrap();
    fs::write(share_dir.path().join(b1.filename()), &b1_bytes).unwrap();

    // First ingest consumes b1 and deletes the file.
    let s1 = ingest_pending_batches(&paths, &mut db).unwrap();
    assert_eq!(s1.ingested, 1);
    assert!(!share_dir.path().join(b1.filename()).exists());

    // Re-place identical b1 -> MUST NOT double-count!
    fs::write(share_dir.path().join(b1.filename()), &b1_bytes).unwrap();
    let s2 = ingest_pending_batches(&paths, &mut db).unwrap();
    assert_eq!(s2.ingested, 0);
    assert_eq!(s2.duplicates, 1);

    // Write corrupt batch + valid batch b2 -> corrupt quarantined, b2 still consumed!
    let mut bad = b1_bytes.clone();
    bad[40] ^= 0xff;
    fs::write(share_dir.path().join("xo-stat-1-99.bin"), &bad).unwrap();

    let b2 = XoStatBatch {
        boot_id: 1,
        batch_seq: 2,
        rows: vec![XoStatDeltaRow {
            hour_bucket: now_hour,
            net_type: 1,
            domain_key: "gamma.example".into(),
            process_name: Some("g.exe".into()),
            node_key: "n1".into(),
            group_key: "G".into(),
            action: 1,
            bytes_up: 10,
            bytes_down: 40,
            conn_count: 1,
            blocked_count: 0,
            rewritten_count: 0,
        }],
    };
    fs::write(share_dir.path().join(b2.filename()), b2.encode().unwrap()).unwrap();
    let s3 = ingest_pending_batches(&paths, &mut db).unwrap();
    assert_eq!(s3.quarantined, 1);
    assert_eq!(s3.ingested, 1);
    assert!(paths.corrupt_batch_dir().join("xo-stat-1-99.bin").exists());

    // Top-1 + 其他 folding & period-over-period check.
    let rep = db
        .query_top_k(XoTimeWindow::Day, XoStatsDimension::Domain, 1, now_hour)
        .unwrap();
    assert_eq!(rep.current_total_bytes, 1_250);
    assert_eq!(rep.previous_total_bytes, 500);
    assert_eq!(rep.entries.len(), 2);
    assert_eq!(rep.entries[0].key, "alpha.example");
    assert_eq!(rep.entries[1].key, "其他");
    assert_eq!(rep.entries[1].bytes_up + rep.entries[1].bytes_down, 250);
}

#[tokio::test]
async fn six_step_reload_commit_rollback_timeline_enrich_and_simulator() {
    let priv_dir = tempfile::tempdir().unwrap();
    let share_dir = tempfile::tempdir().unwrap();
    let paths = XoDataPaths::new(priv_dir.path(), share_dir.path()).unwrap();
    let mut meta = XoMetaDb::open(&paths.meta_db_path()).unwrap();

    let yaml1 = r#"
proxies: []
proxy-groups: []
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - MATCH,PROXY
"#;
    let profile1 = parse_clash_yaml(yaml1, &Default::default()).unwrap().profile;

    let (c_io, mut s_io) = tokio::io::duplex(32 * 1024);
    let (client, _events) = XoIpcClient::from_stream(c_io);
    let ctrl = XoController::new(paths.clone());

    let daemon = tokio::spawn(async move {
        // 1) Hello alignment
        let f0 = read_frame(&mut s_io).await.unwrap();
        let ack0 = XoIpcMessage::HelloAck {
            proto_ver: 1,
            compatible: true,
            boot_id: 7,
            state: XoDaemonStateSnapshot {
                running: true,
                active_gen: 0,
                ..Default::default()
            },
        };
        write_frame(&mut s_io, &ack0.to_frame(f0.req_id).unwrap()).await.unwrap();

        // 2) Reload gen 1 -> OK
        let f1 = read_frame(&mut s_io).await.unwrap();
        let ok1 = XoIpcMessage::ReloadAck {
            compile_gen: 1,
            ok: true,
            error_code: None,
            error_msg: None,
            warnings: Vec::new(),
        };
        write_frame(&mut s_io, &ok1.to_frame(f1.req_id).unwrap()).await.unwrap();

        // 3) Reload gen 2 -> OK
        let f2 = read_frame(&mut s_io).await.unwrap();
        let ok2 = XoIpcMessage::ReloadAck {
            compile_gen: 2,
            ok: true,
            error_code: None,
            error_msg: None,
            warnings: Vec::new(),
        };
        write_frame(&mut s_io, &ok2.to_frame(f2.req_id).unwrap()).await.unwrap();

        // 4) Reload gen 3 -> REJECTED (simulated memory pressure)
        let f3 = read_frame(&mut s_io).await.unwrap();
        let rej3 = XoIpcMessage::ReloadAck {
            compile_gen: 3,
            ok: false,
            error_code: Some("XO_RELOAD_REJECTED".into()),
            error_msg: Some("low memory headroom".into()),
            warnings: Vec::new(),
        };
        write_frame(&mut s_io, &rej3.to_frame(f3.req_id).unwrap()).await.unwrap();
    });

    let _ = ctrl.align_with_daemon(&client, Duration::from_secs(2)).await.unwrap();
    assert_eq!(ctrl.phase().await, XoConnectionPhase::Connected { boot_id: 7 });

    let r1 = coordinate_hot_reload(
        &paths,
        &mut meta,
        &client,
        &profile1,
        XoRulePreset::Upstream,
        &[],
        0,
        XoIpcReloadClosePolicy::KeepExisting,
        false,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(r1.accepted && r1.active_gen == 1);

    let r2 = coordinate_hot_reload(
        &paths,
        &mut meta,
        &client,
        &profile1,
        XoRulePreset::Upstream,
        &[],
        1,
        XoIpcReloadClosePolicy::KeepExisting,
        false,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(r2.accepted && r2.active_gen == 2);

    // Rejected gen 3 must clean up unactivated artifacts and keep meta_db at gen 2.
    let r3 = coordinate_hot_reload(
        &paths,
        &mut meta,
        &client,
        &profile1,
        XoRulePreset::Upstream,
        &[],
        2,
        XoIpcReloadClosePolicy::KeepExisting,
        false,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(!r3.accepted && r3.active_gen == 2);
    assert!(!share_dir.path().join("xo-runtime-3.bin").exists());

    // Timeline enrich pinned to (gen=1, rule_id=0) still resolves cleanly!
    let ev1 = XoIpcTimelineEvent {
        event_id: 1,
        compile_gen: 1,
        rule_id: Some(0),
        ts_unix_ms: 1,
        inbound_proto: "tun-tcp".into(),
        target_display: "example.com:443".into(),
        process_name: None,
        outbound_label: "DIRECT".into(),
        action: "DIRECT".into(),
        bytes_up: 10,
        bytes_down: 20,
        end_reason: "normal".into(),
    };
    let enriched = enrich_timeline_event(&meta, ev1).unwrap();
    assert!(matches!(enriched.provenance, XoRuleProvenance::Resolved { compile_gen: 1, rule_id: 0, .. }));

    // Unknown gen 99 -> explicit ArchivedGen (never guesses from gen 2!).
    let ev99 = XoIpcTimelineEvent {
        event_id: 2,
        compile_gen: 99,
        rule_id: Some(0),
        ts_unix_ms: 2,
        inbound_proto: "tun-tcp".into(),
        target_display: "example.com:443".into(),
        process_name: None,
        outbound_label: "DIRECT".into(),
        action: "DIRECT".into(),
        bytes_up: 10,
        bytes_down: 20,
        end_reason: "normal".into(),
    };
    let enriched99 = enrich_timeline_event(&meta, ev99).unwrap();
    assert_eq!(enriched99.provenance, XoRuleProvenance::ArchivedGen { compile_gen: 99 });

    // Direct simulator What-If check against gen 2 runtime binary.
    let bin2 = share_dir.path().join("xo-runtime-2.bin");
    let ctx = XoPacketContext {
        host: Some("example.com".into()),
        dst_ip: None,
        dst_port: 443,
        src_ip: None,
        src_port: None,
        network: "tcp".into(),
        protocol: None,
        platform: XoPlatform::Windows,
        process_name: None,
        process_path: None,
        user_agent: None,
        url: None,
    };
    let overlay = vec![XoOverlayRule {
        matcher: XoRuleMatcher::DomainSuffix {
            value: "example.com".into(),
        },
        target_label: "REJECT".into(),
        no_resolve: false,
    }];
    let what_if = simulate_with_overlay(&bin2, &ctx, &overlay).unwrap();
    assert!(what_if.changed);
    assert!(what_if.after.from_overlay);

    daemon.await.unwrap();
}
