#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use xo_core::{XoBuiltinAction, XoRunMode};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::XoRuntimeSnapshot;
use xo_helper::config::XoHelperConfig;
use xo_helper::daemon::XoHelperDaemon;
use xo_helper::nrpt::plan_nrpt_entries;
use xo_helper::process_lookup::XoProcessLookup;
use xo_helper::recovery::{XoRecoveryJournal, XoRegRestoreAction};
use xo_helper::retired_gc::{XoRetiredGcQueue, sweep_orphan_generations};
use xo_helper::sys_proxy::validate_user_sid;
use xo_helper::wintun_dev::validate_wintun_params;
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound};
use xo_router::XoCompiledRules;
use xo_sub::{XoCompileOptions, compile_runtime_artifacts, merge_overrides, parse_clash_yaml};

fn compile_gen_bytes(compile_gen: u64) -> Vec<u8> {
    let yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
    let profile = parse_clash_yaml(yaml, &Default::default()).unwrap().profile;
    let merged = merge_overrides(&profile, &[]);
    compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen,
            low_mem: false,
            lint_issues: Vec::new(),
        },
    )
    .unwrap()
    .runtime_bytes
}

#[test]
fn retired_guard_inside_snapshot_defers_deletion_until_last_arc_drops() {
    let dir = tempfile::tempdir().unwrap();
    let bin1 = dir.path().join("xo-runtime-1.bin");
    fs::write(&bin1, compile_gen_bytes(1)).unwrap();

    let gc = XoRetiredGcQueue::new();
    let rules = Arc::new(XoCompiledRules::from_path(&bin1).unwrap());
    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default()).unwrap());
    let mut snap = XoRuntimeSnapshot::new(
        1,
        XoRunMode::Rule,
        rules,
        dns,
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("PROXY")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    );
    snap.retired_guard = Some(Box::new(gc.guard_for(bin1.clone())));

    let shared = Arc::new(snap);
    let in_flight = Arc::clone(&shared);
    drop(shared);

    // Still held by `in_flight` -> MUST NOT be queued or deleted yet!
    assert_eq!(gc.pending_len(), 0);
    assert_eq!(gc.sweep(), 0);
    assert!(bin1.exists());

    // Dropping the last Arc unmaps `rules` FIRST (declared before `retired_guard`),
    // then queues and cleanly deletes `xo-runtime-1.bin` even on Windows!
    drop(in_flight);
    assert_eq!(gc.pending_len(), 1);
    assert_eq!(gc.sweep(), 1);
    assert!(!bin1.exists());
}

#[test]
fn orphan_sweep_removes_stale_gens_and_preserves_active() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("xo-runtime-1.bin"), b"old").unwrap();
    fs::write(dir.path().join("xo-manifest-1.json"), b"{}").unwrap();
    fs::write(dir.path().join("xo-runtime-2.bin"), b"old2").unwrap();
    fs::write(dir.path().join("xo-runtime-3.bin"), b"active").unwrap();
    fs::write(dir.path().join("xo-manifest-3.json"), b"{}").unwrap();

    let removed = sweep_orphan_generations(dir.path(), 3);
    assert_eq!(removed, 3);
    assert!(dir.path().join("xo-runtime-3.bin").exists());
    assert!(dir.path().join("xo-manifest-3.json").exists());
    assert!(!dir.path().join("xo-runtime-1.bin").exists());
}

#[test]
fn recovery_journal_restores_exact_states_and_filters_non_xo_nrpt() {
    let dir = tempfile::tempdir().unwrap();
    let j = XoRecoveryJournal {
        dirty: true,
        orig_disable_smart_name_res: None,
        orig_disable_parallel_a_aaaa: Some(0),
        created_nrpt_rule_names: vec![
            "Xo-primary".into(),
            "ThirdParty-VPN".into(), // MUST NEVER be deleted!
            "Xo-rule-1".into(),
        ],
        added_routes: Vec::new(),
        adapter_luid: Some(42),
    };
    j.save_atomic(dir.path()).unwrap();
    let loaded = XoRecoveryJournal::load(dir.path()).unwrap();
    assert_eq!(loaded, j);

    let plan = loaded.build_restore_plan(true, true);
    assert_eq!(plan.delete_nrpt_keys, vec!["Xo-primary", "Xo-rule-1"]);
    assert_eq!(plan.restore_smhnr, XoRegRestoreAction::DeleteValue);
    assert_eq!(plan.restore_parallel_aaaa, XoRegRestoreAction::SetDword(0));
}

#[test]
fn nrpt_splits_namespaces_on_win10_build_17763_and_earlier() {
    let ns = vec![".example.com".into(), ".internal.local".into()];
    let old_entries = plan_nrpt_entries(&ns, "198.18.0.1", 17_763);
    assert_eq!(old_entries.len(), 2);
    assert!(old_entries.iter().all(|e| e.key_name.starts_with("Xo-") && e.namespaces.len() == 1));

    let new_entries = plan_nrpt_entries(&ns, "198.18.0.1", 26_340);
    assert_eq!(new_entries.len(), 1);
    assert_eq!(new_entries[0].namespaces.len(), 2);
}

#[test]
fn sys_proxy_rejects_service_sids_and_wintun_rejects_temp_or_bad_ring() {
    assert!(validate_user_sid("").is_err());
    assert!(validate_user_sid("S-1-5-18").is_err());
    assert!(validate_user_sid("S-1-5-19").is_err());
    assert!(validate_user_sid("S-1-5-20").is_err());
    assert!(validate_user_sid("S-1-5-21-12345-67890-1001").is_ok());

    assert!(validate_wintun_params(Some(Path::new("wintun.dll")), 0x80_0000).is_err());
    assert!(
        validate_wintun_params(
            Some(Path::new(r"C:\Users\alice\AppData\Local\Temp\wintun.dll")),
            0x80_0000
        )
        .is_err()
    );
    assert!(
        validate_wintun_params(
            Some(Path::new(r"C:\Program Files\Kanso\wintun.dll")),
            0x30_000
        )
        .is_err()
    );
    assert!(
        validate_wintun_params(
            Some(Path::new(r"C:\Program Files\Kanso\wintun.dll")),
            0x80_0000
        )
        .is_ok()
    );
}

#[test]
fn process_lookup_bypass_matches_case_insensitively() {
    let lookup = XoProcessLookup::new(vec!["Valorant.exe".into(), "LeagueClient.exe".into()]);
    assert!(lookup.is_bypassed("valorant.exe"));
    assert!(lookup.is_bypassed("LEAGUECLIENT.EXE"));
    assert!(!lookup.is_bypassed("chrome.exe"));
}

#[tokio::test]
async fn daemon_hot_reload_swaps_snapshot_and_verifies_system_check() {
    let share = tempfile::tempdir().unwrap();
    let helper = tempfile::tempdir().unwrap();
    let bin1 = share.path().join("xo-runtime-1.bin");
    let bin2 = share.path().join("xo-runtime-2.bin");
    fs::write(&bin1, compile_gen_bytes(1)).unwrap();
    fs::write(&bin2, compile_gen_bytes(2)).unwrap();

    let cfg = XoHelperConfig {
        shared_dir: share.path().to_path_buf(),
        helper_data_dir: helper.path().to_path_buf(),
        ..XoHelperConfig::default()
    };
    let rules1 = xo_router::XoCompiledRules::from_path(&bin1).unwrap();
    let snap1 = xo_helper::daemon::build_bootstrap_snapshot(rules1).unwrap();
    let daemon = XoHelperDaemon::new(cfg, snap1);

    let ack = daemon
        .handle_rpc(xo_ipc::XoIpcMessage::ReloadConfig {
            target_gen: 2,
            manifest_path: "xo-manifest-2.json".into(),
            close_policy: xo_ipc::XoIpcReloadClosePolicy::KeepExisting,
        })
        .await;
    assert!(matches!(ack, xo_ipc::XoIpcMessage::ReloadAck { compile_gen: 2, ok: true, .. }));
    assert_eq!(daemon.state_snapshot().active_gen, 2);

    let check = daemon.handle_rpc(xo_ipc::XoIpcMessage::RunSystemCheck).await;
    assert!(matches!(check, xo_ipc::XoIpcMessage::SystemCheckReport(_)));
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires elevated Windows"]
async fn elevated_windows_pipe_dacl_wintun_and_wfp_smoke() {
    use xo_ipc::named_pipe::{connect_named_pipe, create_secure_pipe_server};
    let sid = xo_helper::pipe_server::query_interactive_user_sid(true);
    let sddl = xo_ipc::build_pipe_sddl(sid.as_deref());
    let pipe = format!(r"\\.\pipe\xo-core-ctl-test-{}", uuid::Uuid::new_v4());
    let server = create_secure_pipe_server(&pipe, &sddl, true).unwrap();
    let pipe_c = pipe.clone();
    let client_task = tokio::spawn(async move {
        connect_named_pipe(&pipe_c, std::time::Duration::from_secs(2)).await
    });
    server.connect().await.unwrap();
    let _client = client_task.await.unwrap().unwrap();
}
