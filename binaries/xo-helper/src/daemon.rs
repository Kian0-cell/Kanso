//! `XoHelperDaemon` orchestrating `ArcSwap<XoRuntimeSnapshot>` (with `_retired_guard`
//! stored strictly inside `XoRuntimeSnapshot` after `rules`), recovery journal startup
//! rollback, deferred GC sweeps, stat batch flushing, and IPC RPC dispatch.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use xo_core::{XoBuiltinAction, XoError, XoPlatform, XoProxyNodeIR, XoRunMode};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::{
    XoReloadClosePolicy, XoRuntimeSnapshot, XoStatsAggregator, XoXRayRing, reload_snapshot,
};
use xo_ipc::{
    XO_IPC_PROTOCOL_VERSION, XoDaemonStateSnapshot, XoIpcMessage, XoIpcReloadClosePolicy,
    XoStatBatch, XoSystemCheckReport, XoTunLaunchParams, read_active_gen_ptr, read_crash_marker,
    write_atomic_file,
};
use xo_proto::XoOutbound;
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound, build_outbound};
use xo_router::XoCompiledRules;

use crate::config::XoHelperConfig;
use crate::nrpt::{detect_nrpt_gpo_shadowing, remove_nrpt_entries};
use crate::process_lookup::XoProcessLookup;
use crate::recovery::{
    XoRecoveryJournal, XoRegRestoreAction, XoSavedRoute, flush_dns_resolver_cache,
};
use crate::retired_gc::{XoRetiredGcQueue, sweep_orphan_generations};
use crate::smhnr::{
    DNSCACHE_PARAMS_KEY, PARALLEL_AAAA_VALUE_NAME, SMHNR_POLICY_KEY, SMHNR_VALUE_NAME,
    is_smhnr_disabled, query_os_build,
};
use crate::wfp::XoWfpKillSwitch;
use crate::wintun_dev::is_wintun_ready;

/// Live tunnel session state held while TUN data plane & OS policies are active.
struct ActiveTunnelHandle {
    tun_shutdown: CancellationToken,
    tun_task: Option<tokio::task::JoinHandle<()>>,
    wfp: Option<XoWfpKillSwitch>,
    #[cfg_attr(not(windows), allow(dead_code))]
    adapter_luid: Option<u64>,
    #[cfg_attr(not(windows), allow(dead_code))]
    proxy_bypass_ipv4: Option<String>,
    connected_since_unix: u64,
    smhnr_modified: bool,
    parallel_aaaa_modified: bool,
}

/// Core daemon state shared across Named Pipe client handlers.
pub struct XoHelperDaemon {
    config: XoHelperConfig,
    boot_id: u64,
    batch_seq: AtomicU64,
    running: AtomicBool,
    wfp_active: AtomicBool,
    active_gen: AtomicU64,
    connected_since_unix: AtomicU64,
    snapshot: Arc<ArcSwap<XoRuntimeSnapshot>>,
    xray: Arc<XoXRayRing>,
    stats: Arc<XoStatsAggregator>,
    tunnel: Mutex<Option<ActiveTunnelHandle>>,
    retired_gc: XoRetiredGcQueue,
    process_lookup: Mutex<XoProcessLookup>,
    last_crash_marker: Option<String>,
}

/// Apply an `XoRecoveryJournal` restore plan (NRPT, SMHNR, ParallelAAAA, DNS cache flush).
fn apply_recovery_journal_rollback(
    helper_data_dir: &std::path::Path,
    journal: &XoRecoveryJournal,
    smhnr_modified: bool,
    parallel_modified: bool,
) {
    let plan = journal.build_restore_plan(smhnr_modified, parallel_modified);
    if !plan.delete_nrpt_keys.is_empty() {
        remove_nrpt_entries(&plan.delete_nrpt_keys);
    }
    #[cfg(windows)]
    {
        crate::wintun_dev::cleanup_wintun_routes(None);
        for r in &journal.added_routes {
            if let Some(ip) = r.destination_prefix.strip_suffix("/32") {
                crate::wintun_dev::cleanup_wintun_routes(Some(ip));
            }
        }
    }
    #[cfg(windows)]
    {
        match plan.restore_smhnr {
            XoRegRestoreAction::Untouched => {}
            XoRegRestoreAction::DeleteValue => {
                crate::smhnr::delete_hklm_value(SMHNR_POLICY_KEY, SMHNR_VALUE_NAME);
            }
            XoRegRestoreAction::SetDword(v) => {
                let _ = crate::smhnr::write_hklm_dword(SMHNR_POLICY_KEY, SMHNR_VALUE_NAME, v);
            }
        }
        match plan.restore_parallel_aaaa {
            XoRegRestoreAction::Untouched => {}
            XoRegRestoreAction::DeleteValue => {
                crate::smhnr::delete_hklm_value(DNSCACHE_PARAMS_KEY, PARALLEL_AAAA_VALUE_NAME);
            }
            XoRegRestoreAction::SetDword(v) => {
                let _ = crate::smhnr::write_hklm_dword(
                    DNSCACHE_PARAMS_KEY,
                    PARALLEL_AAAA_VALUE_NAME,
                    v,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (&plan.restore_smhnr, &plan.restore_parallel_aaaa);
        let _ = (SMHNR_POLICY_KEY, SMHNR_VALUE_NAME, DNSCACHE_PARAMS_KEY, PARALLEL_AAAA_VALUE_NAME);
    }
    let _ = flush_dns_resolver_cache();
    let mut clean = journal.clone();
    let _ = clean.mark_clean_and_save(helper_data_dir);
}

impl XoHelperDaemon {
    /// Initialize daemon state, run dirty `RecoveryJournal` rollback, and sweep orphan files.
    pub fn new(config: XoHelperConfig, initial_snapshot: Arc<XoRuntimeSnapshot>) -> Self {
        let boot_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1);

        // Check dirty journal from previous abrupt crash and restore all OS mutations.
        if let Ok(journal) = XoRecoveryJournal::load(&config.helper_data_dir)
            && journal.dirty
        {
            warn!(target: "xo::helper", "detected dirty recovery journal from prior crash; restoring");
            apply_recovery_journal_rollback(&config.helper_data_dir, &journal, true, true);
        }

        let initial_gen = initial_snapshot.compile_gen;
        let ptr_gen = read_active_gen_ptr(&config.shared_dir)
            .ok()
            .flatten()
            .map(|p| p.compile_gen)
            .unwrap_or(initial_gen);
        let swept = sweep_orphan_generations(&config.shared_dir, ptr_gen.max(initial_gen));
        if swept > 0 {
            info!(target: "xo::helper", swept, "cleaned orphan generation files on startup");
        }

        let marker = read_crash_marker(&config.shared_dir, false)
            .ok()
            .flatten()
            .and_then(|m| serde_json::to_string(&m).ok());

        Self {
            process_lookup: Mutex::new(XoProcessLookup::new(config.process_bypass.clone())),
            config,
            boot_id,
            batch_seq: AtomicU64::new(1),
            running: AtomicBool::new(false),
            wfp_active: AtomicBool::new(false),
            active_gen: AtomicU64::new(initial_gen),
            connected_since_unix: AtomicU64::new(0),
            snapshot: Arc::new(ArcSwap::from(initial_snapshot)),
            xray: Arc::new(XoXRayRing::default()),
            stats: Arc::new(XoStatsAggregator::new()),
            tunnel: Mutex::new(None),
            retired_gc: XoRetiredGcQueue::new(),
            last_crash_marker: marker,
        }
    }

    /// Borrow the deferred-GC retry queue.
    #[must_use]
    pub fn retired_gc(&self) -> &XoRetiredGcQueue {
        &self.retired_gc
    }

    /// Snapshot current daemon status for `HelloAck` / `GetState`.
    #[must_use]
    pub fn state_snapshot(&self) -> XoDaemonStateSnapshot {
        let since = self.connected_since_unix.load(Ordering::Relaxed);
        XoDaemonStateSnapshot {
            running: self.running.load(Ordering::Relaxed),
            connected_since_unix: (since > 0).then_some(since),
            run_mode: Some(self.snapshot.load().run_mode),
            active_gen: self.active_gen.load(Ordering::Relaxed),
            active_conns: 0,
            udp_sessions: 0,
            mem_bytes: 0,
            mem_available_bytes: None,
            last_crash_marker: self.last_crash_marker.clone(),
        }
    }

    /// Start the real Wintun L3 data plane (`XoWintunDevice` -> `XoTunRunner`),
    /// apply DNS / NRPT / SMHNR policies with `XoRecoveryJournal` protection,
    /// and optionally activate the dynamic-session `XoWfpKillSwitch`.
    pub async fn start_tunnel(
        &self,
        mode: XoRunMode,
        tun_params: XoTunLaunchParams,
    ) -> Result<(), XoError> {
        let mut guard = self.tunnel.lock().await;
        if guard.is_some() {
            return Ok(());
        }

        // Refresh real proxy outbound from `shared_dir/xo-active-node.json` so
        // TUN traffic never silently falls back to `XoDirectOutbound("PROXY")`.
        let prev = self.snapshot.load_full();
        let (loaded_proxy, proxy_server_host, has_real_proxy) =
            load_active_proxy_outbound(&self.config.shared_dir);
        let default_proxy = if has_real_proxy {
            loaded_proxy
        } else {
            Arc::clone(&prev.default_proxy)
        };
        let effective_mode = if prev.rules.segment_count() == 0
            && mode == XoRunMode::Rule
            && has_real_proxy
        {
            XoRunMode::Global
        } else {
            mode
        };
        let dns = build_tun_dns_resolver(proxy_server_host.as_deref())
            .unwrap_or_else(|_| Arc::clone(&prev.dns));
        let next = XoRuntimeSnapshot::new(
            prev.compile_gen,
            effective_mode,
            Arc::clone(&prev.rules),
            dns,
            Arc::clone(&prev.direct),
            default_proxy,
            Arc::clone(&prev.reject),
        );
        let _ = reload_snapshot(
            &self.snapshot,
            Arc::new(next),
            XoReloadClosePolicy::KeepExisting,
        );

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        #[cfg(windows)]
        {
            use crate::nrpt::{install_nrpt_entries, plan_nrpt_entries};
            use crate::smhnr::{read_hklm_dword, write_hklm_dword};
            use crate::wintun_dev::{
                XoWintunDevice, cleanup_wintun_routes, configure_wintun_ipv4_and_routes,
                set_interface_dns_via_luid,
            };

            let dll_path = self.config.wintun_dll_path.as_deref().ok_or_else(|| {
                XoError::Wintun(
                    "wintun.dll path is not configured; place signed wintun.dll beside xo-helper.exe"
                        .into(),
                )
            })?;
            let ring_bytes = if tun_params.wintun_ring_bytes > 0 {
                tun_params.wintun_ring_bytes
            } else {
                self.config.wintun_ring_bytes
            };
            let mtu = tun_params.mtu.clamp(xo_tun::TUN_MIN_MTU_V4, xo_tun::TUN_MAX_MTU);

            let device = XoWintunDevice::open_or_create(dll_path, "Kanso", ring_bytes, mtu)?;
            let luid = device.luid();
            let if_index = device.if_index();
            let proxy_bypass_ipv4 = configure_wintun_ipv4_and_routes(
                if_index,
                proxy_server_host.as_deref(),
                mtu,
            )?;

            // Persist dirty recovery journal BEFORE mutating any OS DNS / registry state.
            let os_build = query_os_build();
            let orig_smhnr = read_hklm_dword(SMHNR_POLICY_KEY, SMHNR_VALUE_NAME);
            let orig_parallel = read_hklm_dword(DNSCACHE_PARAMS_KEY, PARALLEL_AAAA_VALUE_NAME);
            let planned_nrpt = plan_nrpt_entries(&[".".to_owned()], "198.18.0.2", os_build);

            let mut journal = XoRecoveryJournal {
                dirty: true,
                orig_disable_smart_name_res: orig_smhnr,
                orig_disable_parallel_a_aaaa: orig_parallel,
                created_nrpt_rule_names: Vec::new(),
                added_routes: proxy_bypass_ipv4
                    .as_ref()
                    .map(|ip| XoSavedRoute {
                        destination_prefix: format!("{ip}/32"),
                        interface_luid: luid,
                    })
                    .into_iter()
                    .collect(),
                adapter_luid: Some(luid),
            };
            let _ = journal.save_atomic(&self.config.helper_data_dir);

            // Configure interface DNS (preferred on Win10 >= 19041) or fall back to NRPT.
            if let Err(dns_err) = set_interface_dns_via_luid(luid, "198.18.0.2") {
                warn!(
                    target: "xo::helper",
                    "SetInterfaceDnsSettings failed ({dns_err}); falling back to NRPT"
                );
                if !detect_nrpt_gpo_shadowing() {
                    if let Ok(keys) = install_nrpt_entries(&planned_nrpt) {
                        journal.created_nrpt_rule_names = keys;
                        let _ = journal.save_atomic(&self.config.helper_data_dir);
                    }
                }
            }

            // Harden SMHNR & Parallel A/AAAA to prevent multi-homed DNS leaks.
            let mut smhnr_modified = false;
            if orig_smhnr != Some(1) {
                if write_hklm_dword(SMHNR_POLICY_KEY, SMHNR_VALUE_NAME, 1).is_ok() {
                    smhnr_modified = true;
                }
            }
            let mut parallel_aaaa_modified = false;
            if orig_parallel != Some(1) {
                if write_hklm_dword(DNSCACHE_PARAMS_KEY, PARALLEL_AAAA_VALUE_NAME, 1).is_ok() {
                    parallel_aaaa_modified = true;
                }
            }
            let _ = flush_dns_resolver_cache();

            // Enable dynamic WFP Kill Switch if configured.
            let wfp = if self.config.kill_switch {
                match XoWfpKillSwitch::enable(luid, self.config.allow_lan) {
                    Ok(ks) => {
                        self.wfp_active.store(true, Ordering::Relaxed);
                        Some(ks)
                    }
                    Err(e) => {
                        cleanup_wintun_routes(proxy_bypass_ipv4.as_deref());
                        apply_recovery_journal_rollback(
                            &self.config.helper_data_dir,
                            &journal,
                            smhnr_modified,
                            parallel_aaaa_modified,
                        );
                        return Err(e);
                    }
                }
            } else {
                None
            };

            let tun_cfg = xo_tun::XoTunConfig {
                mtu,
                enable_ipv6: tun_params.enable_ipv6,
                ..xo_tun::XoTunConfig::default()
            };
            let pool = xo_tun::XoPacketPool::new(xo_core::TUN_POOL_MAX_BUFFERS, tun_cfg.mtu);
            let stack = match xo_tun::XoSmoltcpStack::new(tun_cfg.clone(), pool) {
                Ok(s) => s,
                Err(e) => {
                    drop(wfp);
                    self.wfp_active.store(false, Ordering::Relaxed);
                    cleanup_wintun_routes(proxy_bypass_ipv4.as_deref());
                    apply_recovery_journal_rollback(
                        &self.config.helper_data_dir,
                        &journal,
                        smhnr_modified,
                        parallel_aaaa_modified,
                    );
                    return Err(e);
                }
            };
            let bridge = Arc::new(xo_tun::XoTunRouterBridge::new(
                Arc::clone(&self.snapshot),
                Arc::clone(&self.xray),
                Arc::clone(&self.stats),
                XoPlatform::Windows,
                Duration::from_secs(120),
                tun_params.enable_fake_ip,
            ));
            let tun_shutdown = CancellationToken::new();
            let mut runner =
                match xo_tun::XoTunRunner::new(tun_cfg, device, stack, bridge, tun_shutdown.clone())
                {
                    Ok(r) => r,
                    Err(e) => {
                        drop(wfp);
                        self.wfp_active.store(false, Ordering::Relaxed);
                        cleanup_wintun_routes(proxy_bypass_ipv4.as_deref());
                        apply_recovery_journal_rollback(
                            &self.config.helper_data_dir,
                            &journal,
                            smhnr_modified,
                            parallel_aaaa_modified,
                        );
                        return Err(e);
                    }
                };

            let tun_task = tokio::spawn(async move {
                if let Err(e) = runner.run().await {
                    warn!(target: "xo::helper", "XoTunRunner exited with error: {e}");
                }
            });

            self.running.store(true, Ordering::Relaxed);
            self.connected_since_unix.store(now_unix, Ordering::Relaxed);
            *guard = Some(ActiveTunnelHandle {
                tun_shutdown,
                tun_task: Some(tun_task),
                wfp,
                adapter_luid: Some(luid),
                proxy_bypass_ipv4,
                connected_since_unix: now_unix,
                smhnr_modified,
                parallel_aaaa_modified,
            });
            info!(target: "xo::helper", luid, if_index, mtu, "Wintun data plane started with IPv4 routes");
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let _ = (tun_params, XoPlatform::Windows, Duration::from_secs(1));
            let tun_shutdown = CancellationToken::new();
            self.running.store(true, Ordering::Relaxed);
            self.connected_since_unix.store(now_unix, Ordering::Relaxed);
            *guard = Some(ActiveTunnelHandle {
                tun_shutdown,
                tun_task: None,
                wfp: None,
                adapter_luid: None,
                proxy_bypass_ipv4: None,
                connected_since_unix: now_unix,
                smhnr_modified: false,
                parallel_aaaa_modified: false,
            });
            Ok(())
        }
    }

    /// Gracefully stop the active Wintun data plane, tear down WFP Kill Switch,
    /// and roll back NRPT / SMHNR policies via `XoRecoveryJournal`.
    pub async fn stop_tunnel(&self) {
        let handle = self.tunnel.lock().await.take();
        if let Some(mut h) = handle {
            let _ = h.connected_since_unix;
            h.tun_shutdown.cancel();
            // Drop dynamic WFP session first so outbound host traffic is immediately unblocked.
            drop(h.wfp);
            self.wfp_active.store(false, Ordering::Relaxed);
            #[cfg(windows)]
            crate::wintun_dev::cleanup_wintun_routes(h.proxy_bypass_ipv4.as_deref());
            if let Some(task) = h.tun_task.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
            }
            if let Ok(journal) = XoRecoveryJournal::load(&self.config.helper_data_dir)
                && journal.dirty
            {
                apply_recovery_journal_rollback(
                    &self.config.helper_data_dir,
                    &journal,
                    h.smhnr_modified,
                    h.parallel_aaaa_modified,
                );
            }
        }
        self.running.store(false, Ordering::Relaxed);
        self.connected_since_unix.store(0, Ordering::Relaxed);
        self.wfp_active.store(false, Ordering::Relaxed);
    }

    /// Handle one typed IPC control RPC.
    pub async fn handle_rpc(&self, msg: XoIpcMessage) -> XoIpcMessage {
        match msg {
            XoIpcMessage::Hello { proto_ver, .. } => {
                let compatible = proto_ver == XO_IPC_PROTOCOL_VERSION;
                XoIpcMessage::HelloAck {
                    proto_ver: XO_IPC_PROTOCOL_VERSION,
                    compatible,
                    boot_id: self.boot_id,
                    state: self.state_snapshot(),
                }
            }
            XoIpcMessage::GetState => XoIpcMessage::StateResponse(self.state_snapshot()),
            XoIpcMessage::StartTunnel { mode, tun_cfg, .. } => {
                match self.start_tunnel(mode, tun_cfg).await {
                    Ok(()) => XoIpcMessage::SimpleAck {
                        ok: true,
                        error_code: None,
                        error_msg: None,
                    },
                    Err(e) => XoIpcMessage::SimpleAck {
                        ok: false,
                        error_code: Some(e.code().to_owned()),
                        error_msg: Some(e.to_string()),
                    },
                }
            }
            XoIpcMessage::StopTunnel => {
                self.stop_tunnel().await;
                XoIpcMessage::SimpleAck {
                    ok: true,
                    error_code: None,
                    error_msg: None,
                }
            }
            XoIpcMessage::ReloadConfig {
                target_gen,
                close_policy,
                ..
            } => {
                let bin_path = self.config.shared_dir.join(format!("xo-runtime-{target_gen}.bin"));
                let policy = match close_policy {
                    XoIpcReloadClosePolicy::KeepExisting => XoReloadClosePolicy::KeepExisting,
                    XoIpcReloadClosePolicy::CloseMatching => XoReloadClosePolicy::CloseMatching,
                };
                match self.reload_from_bin(target_gen, &bin_path, policy) {
                    Ok(()) => XoIpcMessage::ReloadAck {
                        compile_gen: target_gen,
                        ok: true,
                        error_code: None,
                        error_msg: None,
                        warnings: Vec::new(),
                    },
                    Err(e) => XoIpcMessage::ReloadAck {
                        compile_gen: self.active_gen.load(Ordering::Relaxed),
                        ok: false,
                        error_code: Some(e.code().to_owned()),
                        error_msg: Some(e.to_string()),
                        warnings: Vec::new(),
                    },
                }
            }
            XoIpcMessage::SetProcessBypass { exe_names } => {
                self.process_lookup.lock().await.set_bypass_names(exe_names);
                XoIpcMessage::SimpleAck {
                    ok: true,
                    error_code: None,
                    error_msg: None,
                }
            }
            XoIpcMessage::SetKillSwitch { enabled, allow_lan } => {
                let mut guard = self.tunnel.lock().await;
                if !enabled {
                    if let Some(h) = guard.as_mut() {
                        h.wfp = None;
                    }
                    self.wfp_active.store(false, Ordering::Relaxed);
                    return XoIpcMessage::SimpleAck {
                        ok: true,
                        error_code: None,
                        error_msg: None,
                    };
                }
                #[cfg(windows)]
                {
                    if let Some(h) = guard.as_mut() {
                        if let Some(luid) = h.adapter_luid {
                            match XoWfpKillSwitch::enable(luid, allow_lan) {
                                Ok(ks) => {
                                    h.wfp = Some(ks);
                                    self.wfp_active.store(true, Ordering::Relaxed);
                                    XoIpcMessage::SimpleAck {
                                        ok: true,
                                        error_code: None,
                                        error_msg: None,
                                    }
                                }
                                Err(e) => XoIpcMessage::SimpleAck {
                                    ok: false,
                                    error_code: Some(e.code().to_owned()),
                                    error_msg: Some(e.to_string()),
                                },
                            }
                        } else {
                            XoIpcMessage::SimpleAck {
                                ok: false,
                                error_code: Some("XO_SYSTEM_POLICY".into()),
                                error_msg: Some("Wintun adapter LUID unavailable".into()),
                            }
                        }
                    } else {
                        XoIpcMessage::SimpleAck {
                            ok: false,
                            error_code: Some("XO_SYSTEM_POLICY".into()),
                            error_msg: Some(
                                "start Wintun tunnel before enabling WFP Kill Switch".into(),
                            ),
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = allow_lan;
                    self.wfp_active.store(true, Ordering::Relaxed);
                    XoIpcMessage::SimpleAck {
                        ok: true,
                        error_code: None,
                        error_msg: None,
                    }
                }
            }
            XoIpcMessage::FlushStatsNow => match self.flush_empty_or_pending_stats() {
                Ok(written_files) => XoIpcMessage::FlushStatsAck { written_files },
                Err(_) => XoIpcMessage::FlushStatsAck {
                    written_files: Vec::new(),
                },
            },
            XoIpcMessage::RunSystemCheck => XoIpcMessage::SystemCheckReport(XoSystemCheckReport {
                smhnr_disabled: is_smhnr_disabled(),
                nrpt_gpo_shadowing: detect_nrpt_gpo_shadowing(),
                wintun_ready: is_wintun_ready(self.config.wintun_dll_path.as_deref()),
                wfp_active: self.wfp_active.load(Ordering::Relaxed),
                helper_version: env!("CARGO_PKG_VERSION").to_owned(),
                os_build: query_os_build(),
            }),
            _ => XoIpcMessage::SimpleAck {
                ok: true,
                error_code: None,
                error_msg: None,
            },
        }
    }

    /// Validate and atomically swap in `xo-runtime-{target_gen}.bin`.
    ///
    /// Attaches `XoRetiredFileGuard` directly onto `XoRuntimeSnapshot::retired_guard`
    /// (declared **after** `rules`), guaranteeing the old `Mmap` unmaps before deletion.
    pub fn reload_from_bin(
        &self,
        target_gen: u64,
        bin_path: &std::path::Path,
        policy: XoReloadClosePolicy,
    ) -> Result<(), XoError> {
        let rules = Arc::new(XoCompiledRules::from_path(bin_path)?);
        let prev = self.snapshot.load_full();
        let (loaded_proxy, proxy_server_host, has_real_proxy) =
            load_active_proxy_outbound(&self.config.shared_dir);
        let default_proxy = if has_real_proxy {
            loaded_proxy
        } else {
            Arc::clone(&prev.default_proxy)
        };
        let dns = if proxy_server_host.is_some() {
            build_tun_dns_resolver(proxy_server_host.as_deref())
                .unwrap_or_else(|_| Arc::clone(&prev.dns))
        } else {
            Arc::clone(&prev.dns)
        };
        let mut next = XoRuntimeSnapshot::new(
            target_gen,
            prev.run_mode,
            rules,
            dns,
            Arc::clone(&prev.direct),
            default_proxy,
            Arc::clone(&prev.reject),
        );
        // Placed INSIDE XoRuntimeSnapshot strictly after `rules` field!
        next.retired_guard = Some(Box::new(self.retired_gc.guard_for(bin_path.to_path_buf())));
        let _old = reload_snapshot(&self.snapshot, Arc::new(next), policy)?;
        self.active_gen.store(target_gen, Ordering::Relaxed);
        drop(_old);
        let _ = self.retired_gc.sweep();
        Ok(())
    }

    fn flush_empty_or_pending_stats(&self) -> Result<Vec<String>, XoError> {
        let seq = self.batch_seq.fetch_add(1, Ordering::Relaxed);
        let batch = XoStatBatch {
            boot_id: self.boot_id,
            batch_seq: seq,
            rows: Vec::new(),
        };
        let bytes = batch.encode()?;
        let fname = batch.filename();
        let _ = write_atomic_file(&self.config.shared_dir, &fname, &bytes)?;
        Ok(vec![fname])
    }
}

/// Build a TUN DNS resolver with the active proxy server added to `fake_ip_filter`
/// so domain-based proxy endpoints are never hijacked by Fake-IP.
fn build_tun_dns_resolver(proxy_server_host: Option<&str>) -> Result<Arc<XoDnsResolver>, XoError> {
    let mut dns_cfg = XoDnsConfig::default();
    if let Some(host) = proxy_server_host {
        let trimmed = host.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::IpAddr>().is_err() {
            dns_cfg.fake_ip_filter.push(trimmed.to_owned());
        }
    }
    Ok(Arc::new(XoDnsResolver::new(dns_cfg)?))
}

/// Load the active proxy outbound from `shared_dir/xo-active-node.json`.
///
/// Returns `(outbound, proxy_server_host, has_real_proxy)`. Falls back to
/// `XoDirectOutbound::new("PROXY")` only when no active node file exists yet.
fn load_active_proxy_outbound(
    shared_dir: &std::path::Path,
) -> (Arc<dyn XoOutbound>, Option<String>, bool) {
    let node_path = shared_dir.join("xo-active-node.json");
    let raw = match std::fs::read_to_string(&node_path) {
        Ok(s) if !s.trim().is_empty() => s,
        _ => return (Arc::new(XoDirectOutbound::new("PROXY")), None, false),
    };
    match serde_json::from_str::<XoProxyNodeIR>(&raw) {
        Ok(node) => {
            let server = node.server.clone();
            match build_outbound(&node) {
                Ok(ob) => {
                    info!(
                        target: "xo::helper",
                        node = %node.name,
                        "loaded active proxy outbound for TUN data plane"
                    );
                    (ob, Some(server), true)
                }
                Err(e) => {
                    warn!(
                        target: "xo::helper",
                        error = %e,
                        "failed to build outbound from xo-active-node.json"
                    );
                    (Arc::new(XoDirectOutbound::new("PROXY")), None, false)
                }
            }
        }
        Err(e) => {
            warn!(
                target: "xo::helper",
                error = %e,
                "failed to parse xo-active-node.json"
            );
            (Arc::new(XoDirectOutbound::new("PROXY")), None, false)
        }
    }
}

/// Helper building a minimal boot snapshot for `--console` / `--service` startup.
pub fn build_bootstrap_snapshot(empty_rules: XoCompiledRules) -> Result<Arc<XoRuntimeSnapshot>, XoError> {
    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default())?);
    Ok(Arc::new(XoRuntimeSnapshot::new(
        empty_rules.compile_gen(),
        XoRunMode::Rule,
        Arc::new(empty_rules),
        dns,
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("PROXY")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    )))
}

/// Build an initial daemon snapshot loading any persisted `xo-active-node.json`
/// from `shared_dir` so TUN PROXY traffic routes through the real outbound.
pub fn build_bootstrap_snapshot_from_shared(
    rules: XoCompiledRules,
    shared_dir: &std::path::Path,
) -> Result<Arc<XoRuntimeSnapshot>, XoError> {
    let (default_proxy, proxy_server_host, has_real_proxy) = load_active_proxy_outbound(shared_dir);
    let dns = build_tun_dns_resolver(proxy_server_host.as_deref())?;
    let initial_mode = if rules.segment_count() == 0 && has_real_proxy {
        XoRunMode::Global
    } else {
        XoRunMode::Rule
    };
    Ok(Arc::new(XoRuntimeSnapshot::new(
        rules.compile_gen(),
        initial_mode,
        Arc::new(rules),
        dns,
        Arc::new(XoDirectOutbound::new("DIRECT")),
        default_proxy,
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    )))
}

/// Run the full `XoHelperService` daemon loop (Named Pipe server + periodic deferred GC sweep).
pub async fn run_daemon_loop(
    config: XoHelperConfig,
    shutdown: CancellationToken,
) -> Result<(), XoError> {
    let bin_path = config.shared_dir.join("xo-runtime-1.bin");
    let rules = if bin_path.exists() {
        XoCompiledRules::from_path(&bin_path)?
    } else {
        warn!(
            target: "xo::helper",
            "xo-runtime-1.bin missing in shared_dir; booting with empty fallback rules"
        );
        XoCompiledRules::empty_default(1)
    };
    let snap = build_bootstrap_snapshot_from_shared(rules, &config.shared_dir)?;
    let daemon = Arc::new(XoHelperDaemon::new(config.clone(), snap));

    // When launched with `--tun-autostart`, start Wintun L3 data plane immediately.
    if config.tun_autostart {
        let tun_params = XoTunLaunchParams {
            mtu: 1500,
            wintun_ring_bytes: config.wintun_ring_bytes,
            enable_ipv6: false,
            enable_fake_ip: true,
        };
        daemon.start_tunnel(config.initial_mode, tun_params).await?;
    }

    // Watch graceful stop sentinel file in shared_dir so Kanso can stop TUN
    // cleanly without hard-terminating the process (guaranteeing route/DNS rollback).
    let stop_signal_path = config.shared_dir.join("xo-tun-stop.signal");
    let _ = std::fs::remove_file(&stop_signal_path);
    let sig_shut = shutdown.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(250));
        loop {
            tokio::select! {
                () = sig_shut.cancelled() => break,
                _ = tick.tick() => {
                    if stop_signal_path.exists() {
                        let _ = std::fs::remove_file(&stop_signal_path);
                        info!(target: "xo::helper", "received xo-tun-stop.signal; shutting down gracefully");
                        sig_shut.cancel();
                        break;
                    }
                }
            }
        }
    });

    let gc_daemon = Arc::clone(&daemon);
    let gc_shut = shutdown.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            tokio::select! {
                () = gc_shut.cancelled() => break,
                _ = tick.tick() => {
                    let _ = gc_daemon.retired_gc().sweep();
                }
            }
        }
    });

    #[cfg(windows)]
    {
        let res = crate::pipe_server::run_pipe_server(
            config.pipe_name,
            config.console_mode,
            Arc::clone(&daemon),
            shutdown,
        )
        .await;
        daemon.stop_tunnel().await;
        res
    }
    #[cfg(not(windows))]
    {
        shutdown.cancelled().await;
        daemon.stop_tunnel().await;
        Ok(())
    }
}
