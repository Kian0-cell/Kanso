//! `XoHelperDaemon` orchestrating `ArcSwap<XoRuntimeSnapshot>` (with `_retired_guard`
//! stored strictly inside `XoRuntimeSnapshot` after `rules`), recovery journal startup
//! rollback, deferred GC sweeps, stat batch flushing, and IPC RPC dispatch.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use xo_core::{XoBuiltinAction, XoError, XoRunMode};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::{XoReloadClosePolicy, XoRuntimeSnapshot, reload_snapshot};
use xo_ipc::{
    XO_IPC_PROTOCOL_VERSION, XoDaemonStateSnapshot, XoIpcMessage, XoIpcReloadClosePolicy,
    XoStatBatch, XoSystemCheckReport, read_active_gen_ptr, read_crash_marker, write_atomic_file,
};
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound};
use xo_router::XoCompiledRules;

use crate::config::XoHelperConfig;
use crate::nrpt::detect_nrpt_gpo_shadowing;
use crate::process_lookup::XoProcessLookup;
use crate::recovery::XoRecoveryJournal;
use crate::retired_gc::{XoRetiredGcQueue, sweep_orphan_generations};
use crate::smhnr::{is_smhnr_disabled, query_os_build};
use crate::wintun_dev::is_wintun_ready;

/// Core daemon state shared across Named Pipe client handlers.
pub struct XoHelperDaemon {
    config: XoHelperConfig,
    boot_id: u64,
    batch_seq: AtomicU64,
    running: AtomicBool,
    wfp_active: AtomicBool,
    active_gen: AtomicU64,
    snapshot: Arc<ArcSwap<XoRuntimeSnapshot>>,
    retired_gc: XoRetiredGcQueue,
    process_lookup: Mutex<XoProcessLookup>,
    last_crash_marker: Option<String>,
}

impl XoHelperDaemon {
    /// Initialize daemon state, run dirty `RecoveryJournal` notice, and sweep orphan files.
    pub fn new(config: XoHelperConfig, initial_snapshot: Arc<XoRuntimeSnapshot>) -> Self {
        let boot_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1);

        // Check dirty journal from previous abrupt crash.
        if let Ok(journal) = XoRecoveryJournal::load(&config.helper_data_dir)
            && journal.dirty
        {
            warn!(target: "xo::helper", "detected dirty recovery journal from prior crash; restoring");
            let plan = journal.build_restore_plan(true, true);
            crate::nrpt::remove_nrpt_entries(&plan.delete_nrpt_keys);
            let mut clean = journal;
            let _ = clean.mark_clean_and_save(&config.helper_data_dir);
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
            snapshot: Arc::new(ArcSwap::from(initial_snapshot)),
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
        XoDaemonStateSnapshot {
            running: self.running.load(Ordering::Relaxed),
            connected_since_unix: None,
            run_mode: Some(self.snapshot.load().run_mode),
            active_gen: self.active_gen.load(Ordering::Relaxed),
            active_conns: 0,
            udp_sessions: 0,
            mem_bytes: 0,
            mem_available_bytes: None,
            last_crash_marker: self.last_crash_marker.clone(),
        }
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
            XoIpcMessage::StartTunnel { .. } => {
                self.running.store(true, Ordering::Relaxed);
                XoIpcMessage::SimpleAck {
                    ok: true,
                    error_code: None,
                    error_msg: None,
                }
            }
            XoIpcMessage::StopTunnel => {
                self.running.store(false, Ordering::Relaxed);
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
            XoIpcMessage::SetKillSwitch { enabled, .. } => {
                self.wfp_active.store(enabled, Ordering::Relaxed);
                XoIpcMessage::SimpleAck {
                    ok: true,
                    error_code: None,
                    error_msg: None,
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
        let mut next = XoRuntimeSnapshot::new(
            target_gen,
            prev.run_mode,
            rules,
            Arc::clone(&prev.dns),
            Arc::clone(&prev.direct),
            Arc::clone(&prev.default_proxy),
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

/// Run the full `XoHelperService` daemon loop (Named Pipe server + periodic deferred GC sweep).
pub async fn run_daemon_loop(
    config: XoHelperConfig,
    shutdown: CancellationToken,
) -> Result<(), XoError> {
    let bin_path = config.shared_dir.join("xo-runtime-1.bin");
    let rules = if bin_path.exists() {
        XoCompiledRules::from_path(&bin_path)?
    } else {
        return Err(XoError::HelperService(
            "initial xo-runtime-1.bin missing in shared_dir".into(),
        ));
    };
    let snap = build_bootstrap_snapshot(rules)?;
    let daemon = Arc::new(XoHelperDaemon::new(config.clone(), snap));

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
        crate::pipe_server::run_pipe_server(config.pipe_name, config.console_mode, daemon, shutdown)
            .await
    }
    #[cfg(not(windows))]
    {
        let _ = daemon;
        shutdown.cancelled().await;
        Ok(())
    }
}
