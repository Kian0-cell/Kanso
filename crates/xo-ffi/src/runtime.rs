//! Embedded `XoFfiRuntime` orchestrating Tokio (`1..=2` workers, `max_blocking_threads(4)`),
//! `ArcSwap<XoRuntimeSnapshot>`, `XoTunRunner`, `xo.sock` UDS listener, memory watchdog,
//! crash marker persistence, `xo-stat-*.bin` flush, and `handleAppMessage` light RPCs.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use xo_core::{XoBuiltinAction, XoError, XoPlatform, XoRunMode};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::{
    XoReloadClosePolicy, XoRuntimeSnapshot, XoStatsAggregator, XoXRayRing, reload_snapshot,
};
use xo_ipc::{
    XO_IPC_PROTOCOL_VERSION, XoCrashMarker, XoDaemonStateSnapshot, XoIpcMessage,
    XoIpcReloadClosePolicy, XoStatBatch, validate_sun_path, write_atomic_file,
    write_crash_marker,
};
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound, build_outbound};
use xo_router::XoCompiledRules;
use xo_tun::{
    XoPacketPool, XoSmoltcpStack, XoTunConfig, XoTunRouterBridge, XoTunRunner,
};

use crate::abi::{
    XoFfiCallbacks, XoFfiMemInfo, XoFfiNotifyKind, XoFfiPressureLevel, XoFfiRuntimeStats,
    XoFfiStatus,
};
use crate::mem_watchdog::{XoMemThresholds, XoMemWatchdog};
use crate::packet_device::{XoFfiPacketDevice, XoFfiRxFeeder};
use crate::safety::set_crash_marker_dir;

/// Maximum response payload returned over `handleAppMessage` (`16 KiB`).
pub const XO_APP_MESSAGE_MAX_RESP: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Created,
    Starting,
    Running,
    Stopping,
    Stopped,
}

/// Decoded owned configuration validated inside `xo_ffi_start`.
#[derive(Debug, Clone)]
pub struct XoValidatedStartConfig {
    pub shared_dir: PathBuf,
    pub socket_name: String,
    pub manifest_path: PathBuf,
    pub run_mode: XoRunMode,
    pub mtu: usize,
    pub enable_ipv6: bool,
    pub tokio_workers: usize,
    pub thresholds: XoMemThresholds,
}

struct RunningContext {
    runtime: Runtime,
    shutdown: CancellationToken,
    feeder: XoFfiRxFeeder,
    snapshot: Arc<ArcSwap<XoRuntimeSnapshot>>,
    dns: Arc<XoDnsResolver>,
    stats: Arc<XoStatsAggregator>,
    watchdog: Arc<XoMemWatchdog>,
    shared_dir: PathBuf,
    socket_path: PathBuf,
    boot_id: u64,
    batch_seq: AtomicU64,
    active_gen: AtomicU64,
}

/// Opaque handle backing `XoFfiHandle*`.
pub struct XoFfiRuntime {
    cbs: XoFfiCallbacks,
    state: Mutex<LifecycleState>,
    inner: Mutex<Option<Arc<RunningContext>>>,
}

impl XoFfiRuntime {
    /// Construct a new stopped `XoFfiRuntime` bound to host callbacks.
    #[must_use]
    pub fn new(cbs: XoFfiCallbacks) -> Self {
        Self {
            cbs,
            state: Mutex::new(LifecycleState::Created),
            inner: Mutex::new(None),
        }
    }

    /// Start the embedded Tokio runtime, `XoTunRunner`, `xo.sock` (Unix), and watchdog.
    pub fn start(&self, cfg: XoValidatedStartConfig) -> Result<(), XoFfiStatus> {
        {
            let mut st = self.state.lock().map_err(|_| XoFfiStatus::ErrInternal)?;
            if *st == LifecycleState::Running || *st == LifecycleState::Starting {
                return Err(XoFfiStatus::ErrAlreadyRunning);
            }
            *st = LifecycleState::Starting;
        }

        // Validate Darwin 103B sun_path limit on ALL platforms before starting anything.
        let socket_path = cfg.shared_dir.join(&cfg.socket_name);
        if validate_sun_path(&socket_path).is_err() {
            if let Ok(mut st) = self.state.lock() {
                *st = LifecycleState::Stopped;
            }
            return Err(XoFfiStatus::ErrSocketPathTooLong);
        }
        if !cfg.shared_dir.exists() && std::fs::create_dir_all(&cfg.shared_dir).is_err() {
            if let Ok(mut st) = self.state.lock() {
                *st = LifecycleState::Stopped;
            }
            return Err(XoFfiStatus::ErrIo);
        }

        set_crash_marker_dir(Some(cfg.shared_dir.clone()));

        // Resolve initial xo-runtime-{gen}.bin from manifest directory.
        // If no compiled binary exists yet (e.g., fresh iOS PacketTunnelProvider boot),
        // fall back cleanly to an empty rule table and route via the active proxy node.
        let (rules, has_compiled_rules) = match resolve_initial_runtime_bin(&cfg.shared_dir, &cfg.manifest_path) {
            Ok(p) => match XoCompiledRules::from_path(&p) {
                Ok(r) => (Arc::new(r), true),
                Err(_) => {
                    if let Ok(mut st) = self.state.lock() {
                        *st = LifecycleState::Stopped;
                    }
                    return Err(XoFfiStatus::ErrRuntimeCorrupt);
                }
            },
            Err(_) => (Arc::new(XoCompiledRules::empty_default(1)), false),
        };
        let initial_gen = rules.compile_gen();

        // Build real proxy outbound from `shared_dir/xo-active-node.json` written by
        // the host app / PacketTunnelProvider (falls back to DIRECT only if absent).
        let node_json_path = cfg.shared_dir.join("xo-active-node.json");
        let parsed_node = std::fs::read_to_string(&node_json_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<xo_core::XoProxyNodeIR>(&raw).ok());
        let proxy_server_host = parsed_node
            .as_ref()
            .map(|n| n.server.trim().to_owned())
            .filter(|s| !s.is_empty());
        let proxy_outbound: Arc<dyn xo_proto::XoOutbound> = parsed_node
            .as_ref()
            .and_then(|node| build_outbound(node).ok())
            .unwrap_or_else(|| Arc::new(XoDirectOutbound::new("PROXY")));

        let effective_run_mode = if !has_compiled_rules && cfg.run_mode == XoRunMode::Rule {
            XoRunMode::Global
        } else {
            cfg.run_mode
        };

        let mut dns_cfg = XoDnsConfig::default();
        if let Some(ref srv) = proxy_server_host {
            dns_cfg.fake_ip_filter.push(srv.clone());
        }
        let dns = match XoDnsResolver::new(dns_cfg) {
            Ok(d) => Arc::new(d),
            Err(_) => {
                if let Ok(mut st) = self.state.lock() {
                    *st = LifecycleState::Stopped;
                }
                return Err(XoFfiStatus::ErrInternal);
            }
        };

        // Cap BOTH worker_threads (1..=2) AND max_blocking_threads (4) for iOS 50 MiB footprint!
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(cfg.tokio_workers.clamp(1, 2))
            .max_blocking_threads(4)
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(_) => {
                if let Ok(mut st) = self.state.lock() {
                    *st = LifecycleState::Stopped;
                }
                return Err(XoFfiStatus::ErrIo);
            }
        };

        let snap = Arc::new(XoRuntimeSnapshot::new(
            initial_gen,
            effective_run_mode,
            rules,
            Arc::clone(&dns),
            Arc::new(XoDirectOutbound::new("DIRECT")),
            proxy_outbound,
            Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
        ));
        let snapshot = Arc::new(ArcSwap::from(snap));
        let xray = Arc::new(XoXRayRing::default());
        let stats = Arc::new(XoStatsAggregator::new());
        let watchdog = Arc::new(XoMemWatchdog::new(cfg.thresholds));
        let shutdown = CancellationToken::new();

        let (feeder, device) = XoFfiPacketDevice::new_pair(cfg.mtu, self.cbs);
        let tun_cfg = XoTunConfig {
            mtu: cfg.mtu,
            enable_ipv6: cfg.enable_ipv6,
            ..XoTunConfig::low_mem()
        };
        let pool = XoPacketPool::new(tun_cfg.mtu, tun_cfg.pool_max_buffers);
        let stack = match XoSmoltcpStack::new(tun_cfg.clone(), pool) {
            Ok(s) => s,
            Err(_) => {
                if let Ok(mut st) = self.state.lock() {
                    *st = LifecycleState::Stopped;
                }
                return Err(XoFfiStatus::ErrInvalidArg);
            }
        };

        let bridge = Arc::new(XoTunRouterBridge::new(
            Arc::clone(&snapshot),
            xray,
            Arc::clone(&stats),
            XoPlatform::Ios,
            Duration::from_secs(180),
            true,
        ));
        let mut runner = match XoTunRunner::new(tun_cfg, device, stack, bridge, shutdown.clone()) {
            Ok(r) => r,
            Err(_) => {
                if let Ok(mut st) = self.state.lock() {
                    *st = LifecycleState::Stopped;
                }
                return Err(XoFfiStatus::ErrInvalidArg);
            }
        };

        let boot_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1);

        let ctx = Arc::new(RunningContext {
            runtime: rt,
            shutdown: shutdown.clone(),
            feeder,
            snapshot,
            dns,
            stats,
            watchdog,
            shared_dir: cfg.shared_dir,
            socket_path,
            boot_id,
            batch_seq: AtomicU64::new(1),
            active_gen: AtomicU64::new(initial_gen),
        });

        // Spawn XoTunRunner data-plane task.
        ctx.runtime.spawn(async move {
            let _ = runner.run().await;
        });

        // Spawn Unix UDS xo.sock server on Apple/Unix hosts.
        #[cfg(unix)]
        {
            let sock_ctx = Arc::clone(&ctx);
            let sock_cbs = self.cbs;
            let sock_shut = shutdown.clone();
            ctx.runtime.spawn(async move {
                let _ = run_uds_server(sock_ctx, sock_cbs, sock_shut).await;
            });
        }

        if let Ok(mut g) = self.inner.lock() {
            *g = Some(ctx);
        }
        if let Ok(mut st) = self.state.lock() {
            *st = LifecycleState::Running;
        }
        info!(target: "xo::ffi", gen = initial_gen, workers = cfg.tokio_workers.clamp(1, 2), "xo-ffi runtime started");
        self.notify(XoFfiNotifyKind::StateChanged);
        Ok(())
    }

    /// Non-blocking uplink packet push from Swift `packetFlow.readPackets`.
    pub fn push_packets(&self, packets: Vec<xo_tun::XoPacketBuf>) -> Result<usize, XoFfiStatus> {
        let ctx = self.get_running()?;
        Ok(ctx.feeder.push_batch_nonblocking(packets))
    }

    /// Apply memory pressure sample/signal and execute active shedding actions.
    pub fn on_memory_pressure(
        &self,
        explicit_level: Option<XoFfiPressureLevel>,
        phys_footprint: u64,
        available_bytes: u64,
    ) -> Result<(), XoFfiStatus> {
        let ctx = self.get_running()?;
        let (level, _changed) = ctx
            .watchdog
            .update(explicit_level, phys_footprint, available_bytes);
        match level {
            XoFfiPressureLevel::Normal => {}
            XoFfiPressureLevel::Warn => {
                ctx.dns.cache().trim_to(128);
                let _ = flush_stats_for_ctx(&ctx);
                self.notify(XoFfiNotifyKind::StatsReady);
            }
            XoFfiPressureLevel::Critical => {
                ctx.dns.cache().flush();
                let _ = flush_stats_for_ctx(&ctx);
                let marker = XoCrashMarker {
                    ts_unix: now_unix_secs(),
                    reason: "mem_critical".to_owned(),
                    mem_bytes: phys_footprint,
                    active_conns: 0,
                };
                let _ = write_crash_marker(&ctx.shared_dir, &marker);
                self.notify(XoFfiNotifyKind::Warning);
            }
        }
        Ok(())
    }

    /// Handle lightweight `NEPacketTunnelProvider.handleAppMessage` (`postcard`, `<= 16 KiB`).
    pub fn handle_app_message(&self, req_bytes: &[u8]) -> Result<Vec<u8>, XoFfiStatus> {
        let ctx = self.get_running()?;
        let msg: XoIpcMessage =
            postcard::from_bytes(req_bytes).map_err(|_| XoFfiStatus::ErrInvalidArg)?;
        let resp = handle_control_message(&ctx, self.cbs, msg);
        let encoded = postcard::to_allocvec(&resp).map_err(|_| XoFfiStatus::ErrInternal)?;
        if encoded.len() > XO_APP_MESSAGE_MAX_RESP {
            return Err(XoFfiStatus::ErrInvalidArg);
        }
        Ok(encoded)
    }

    /// Handle network interface change hint (`Wi-Fi` / `Cellular` / `Offline`).
    pub fn on_network_change(&self, _net_kind: u8, _has_v4: bool, _has_v6: bool) -> Result<(), XoFfiStatus> {
        let ctx = self.get_running()?;
        ctx.dns.cache().flush();
        Ok(())
    }

    /// Flush stats delta batch immediately to `shared_dir/xo-stat-{boot}-{seq}.bin`.
    pub fn flush_stats(&self) -> Result<(), XoFfiStatus> {
        let ctx = self.get_running()?;
        flush_stats_for_ctx(&ctx).map_err(|_| XoFfiStatus::ErrIo)?;
        self.notify(XoFfiNotifyKind::StatsReady);
        Ok(())
    }

    /// Read current runtime counters and pressure level.
    pub fn get_stats(&self) -> Result<XoFfiRuntimeStats, XoFfiStatus> {
        let ctx = self.get_running()?;
        let c = ctx.feeder.counters();
        Ok(XoFfiRuntimeStats {
            active_gen: ctx.active_gen.load(Ordering::Relaxed),
            active_conns: 0,
            udp_sessions: 0,
            rx_packets: c.rx_packets.load(Ordering::Relaxed),
            tx_packets: c.tx_packets.load(Ordering::Relaxed),
            rx_dropped_backpressure: c.rx_dropped_backpressure.load(Ordering::Relaxed),
            tx_dropped_enobufs: c.tx_dropped_enobufs.load(Ordering::Relaxed),
            pressure_level: ctx.watchdog.level() as u32,
        })
    }

    /// Idempotent graceful stop: flushes stats, signals shutdown, removes `xo.sock`,
    /// and clears `xo-crash-marker.json`.
    pub fn stop(&self, _reason_code: u32, timeout_ms: u32) -> XoFfiStatus {
        let ctx_opt = {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return XoFfiStatus::ErrInternal,
            };
            if *st == LifecycleState::Stopped || *st == LifecycleState::Created {
                return XoFfiStatus::Ok;
            }
            *st = LifecycleState::Stopping;
            self.inner.lock().ok().and_then(|mut i| i.take())
        };

        if let Some(ctx) = ctx_opt {
            let _ = flush_stats_for_ctx(&ctx);
            ctx.shutdown.cancel();
            let _ = std::fs::remove_file(&ctx.socket_path);
            let _ = std::fs::remove_file(ctx.shared_dir.join(xo_ipc::XO_CRASH_MARKER_FILE));
            let wait = Duration::from_millis(u64::from(timeout_ms.clamp(100, 10_000)));
            if let Ok(rt) = Arc::try_unwrap(ctx) {
                rt.runtime.shutdown_timeout(wait);
            }
            self.notify(XoFfiNotifyKind::StatsReady);
        }

        set_crash_marker_dir(None);
        if let Ok(mut st) = self.state.lock() {
            *st = LifecycleState::Stopped;
        }
        self.notify(XoFfiNotifyKind::StateChanged);
        XoFfiStatus::Ok
    }

    fn get_running(&self) -> Result<Arc<RunningContext>, XoFfiStatus> {
        let g = self.inner.lock().map_err(|_| XoFfiStatus::ErrInternal)?;
        g.as_ref().cloned().ok_or(XoFfiStatus::ErrNotRunning)
    }

    fn notify(&self, kind: XoFfiNotifyKind) {
        if let Some(cb) = self.cbs.post_notify {
            cb(self.cbs.user_ctx, kind as u32);
        }
    }
}

fn handle_control_message(
    ctx: &RunningContext,
    cbs: XoFfiCallbacks,
    msg: XoIpcMessage,
) -> XoIpcMessage {
    match msg {
        XoIpcMessage::Hello { proto_ver, .. } => XoIpcMessage::HelloAck {
            proto_ver: XO_IPC_PROTOCOL_VERSION,
            compatible: proto_ver == XO_IPC_PROTOCOL_VERSION,
            boot_id: ctx.boot_id,
            state: daemon_state_of(ctx),
        },
        XoIpcMessage::GetState => XoIpcMessage::StateResponse(daemon_state_of(ctx)),
        XoIpcMessage::FlushStatsNow => match flush_stats_for_ctx(ctx) {
            Ok(files) => XoIpcMessage::FlushStatsAck {
                written_files: files,
            },
            Err(_) => XoIpcMessage::FlushStatsAck {
                written_files: Vec::new(),
            },
        },
        XoIpcMessage::ReloadConfig {
            target_gen,
            close_policy,
            ..
        } => {
            // Query fresh host memory before admitting reload.
            if let Some(q) = cbs.query_memory {
                let mut info = XoFfiMemInfo::default();
                if q(cbs.user_ctx, &mut info) {
                    let _ = ctx
                        .watchdog
                        .update(None, info.phys_footprint_bytes, info.available_bytes);
                }
            }
            let bin_path = ctx.shared_dir.join(format!("xo-runtime-{target_gen}.bin"));
            let est_bytes = std::fs::metadata(&bin_path).map(|m| m.len()).unwrap_or(0);
            if !ctx.watchdog.allow_reload(est_bytes) {
                warn!(target: "xo::ffi", target_gen, "rejecting reload due to low memory headroom");
                return XoIpcMessage::ReloadAck {
                    compile_gen: ctx.active_gen.load(Ordering::Relaxed),
                    ok: false,
                    error_code: Some("XO_MEM_BUDGET_LOW".to_owned()),
                    error_msg: Some("available memory below safe reload headroom".to_owned()),
                    warnings: Vec::new(),
                };
            }

            let cur_gen = ctx.active_gen.load(Ordering::Relaxed);
            if target_gen <= cur_gen {
                return XoIpcMessage::ReloadAck {
                    compile_gen: cur_gen,
                    ok: false,
                    error_code: Some("XO_RELOAD_REJECTED".to_owned()),
                    error_msg: Some("target_gen must be > active_gen".to_owned()),
                    warnings: Vec::new(),
                };
            }

            match XoCompiledRules::from_path(&bin_path) {
                Ok(rules) => {
                    let prev = ctx.snapshot.load_full();
                    let next = Arc::new(XoRuntimeSnapshot::new(
                        target_gen,
                        prev.run_mode,
                        Arc::new(rules),
                        Arc::clone(&prev.dns),
                        Arc::clone(&prev.direct),
                        Arc::clone(&prev.default_proxy),
                        Arc::clone(&prev.reject),
                    ));
                    let pol = match close_policy {
                        XoIpcReloadClosePolicy::KeepExisting => XoReloadClosePolicy::KeepExisting,
                        XoIpcReloadClosePolicy::CloseMatching => XoReloadClosePolicy::CloseMatching,
                    };
                    match reload_snapshot(&ctx.snapshot, next, pol) {
                        Ok(_) => {
                            ctx.active_gen.store(target_gen, Ordering::Relaxed);
                            // POSIX unlink keeps inode alive until old Arc drops its mmap.
                            #[cfg(unix)]
                            {
                                let old_bin = ctx.shared_dir.join(format!("xo-runtime-{cur_gen}.bin"));
                                let _ = std::fs::remove_file(old_bin);
                            }
                            if let Some(cb) = cbs.post_notify {
                                cb(cbs.user_ctx, XoFfiNotifyKind::ReloadDone as u32);
                            }
                            XoIpcMessage::ReloadAck {
                                compile_gen: target_gen,
                                ok: true,
                                error_code: None,
                                error_msg: None,
                                warnings: Vec::new(),
                            }
                        }
                        Err(e) => XoIpcMessage::ReloadAck {
                            compile_gen: cur_gen,
                            ok: false,
                            error_code: Some(e.code().to_owned()),
                            error_msg: Some(e.to_string()),
                            warnings: Vec::new(),
                        },
                    }
                }
                Err(e) => XoIpcMessage::ReloadAck {
                    compile_gen: cur_gen,
                    ok: false,
                    error_code: Some(e.code().to_owned()),
                    error_msg: Some(e.to_string()),
                    warnings: Vec::new(),
                },
            }
        }
        _ => XoIpcMessage::SimpleAck {
            ok: true,
            error_code: None,
            error_msg: None,
        },
    }
}

fn daemon_state_of(ctx: &RunningContext) -> XoDaemonStateSnapshot {
    XoDaemonStateSnapshot {
        running: true,
        connected_since_unix: Some(ctx.boot_id),
        run_mode: Some(ctx.snapshot.load().run_mode),
        active_gen: ctx.active_gen.load(Ordering::Relaxed),
        active_conns: 0,
        udp_sessions: 0,
        mem_bytes: ctx.watchdog.last_phys_footprint(),
        mem_available_bytes: Some(ctx.watchdog.last_available_bytes()),
        last_crash_marker: None,
    }
}

fn flush_stats_for_ctx(ctx: &RunningContext) -> Result<Vec<String>, XoError> {
    let drained = ctx.stats.drain_snapshot();
    let seq = ctx.batch_seq.fetch_add(1, Ordering::Relaxed);
    let rows = drained
        .into_iter()
        .filter_map(|s| {
            let k = s.key?;
            Some(xo_ipc::XoStatDeltaRow {
                hour_bucket: k.hour_bucket as i64,
                net_type: if k.net_type == "udp" { 2 } else { 1 },
                domain_key: k.domain,
                process_name: None, // Never populated on iOS.
                node_key: k.node,
                group_key: k.group,
                action: match k.action.as_str() {
                    "DIRECT" => 0,
                    "REJECT" => 2,
                    _ => 1,
                },
                bytes_up: s.bytes_up,
                bytes_down: s.bytes_down,
                conn_count: s.conn_count,
                blocked_count: s.blocked_count,
                rewritten_count: 0,
            })
        })
        .collect();
    let batch = XoStatBatch {
        boot_id: ctx.boot_id,
        batch_seq: seq,
        rows,
    };
    let bytes = batch.encode()?;
    let name = batch.filename();
    let _ = write_atomic_file(&ctx.shared_dir, &name, &bytes)?;
    Ok(vec![name])
}

fn resolve_initial_runtime_bin(shared_dir: &Path, manifest_path: &Path) -> Result<PathBuf, XoError> {
    if manifest_path.extension().and_then(|e| e.to_str()) == Some("bin") && manifest_path.exists() {
        return Ok(manifest_path.to_path_buf());
    }
    if manifest_path.exists()
        && let Ok(bytes) = std::fs::read(manifest_path)
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(g) = v.get("compile_gen").and_then(serde_json::Value::as_u64)
    {
        let p = shared_dir.join(format!("xo-runtime-{g}.bin"));
        if p.exists() {
            return Ok(p);
        }
    }
    let fallback = shared_dir.join("xo-runtime-1.bin");
    if fallback.exists() {
        return Ok(fallback);
    }
    Err(XoError::BinCorrupt("initial xo-runtime binary not found".into()))
}

#[cfg(unix)]
async fn run_uds_server(
    ctx: Arc<RunningContext>,
    cbs: XoFfiCallbacks,
    shutdown: CancellationToken,
) -> Result<(), XoError> {
    let listener = xo_ipc::uds::bind_uds_listener(&ctx.socket_path).await?;
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            res = listener.accept() => {
                let Ok((stream, _)) = res else { break; };
                let c = Arc::clone(&ctx);
                tokio::spawn(async move {
                    let (mut r, w) = tokio::io::split(stream);
                    let (writer, _wt) = xo_ipc::XoIpcWriter::spawn(w, 64, 64);
                    while let Ok(frame) = xo_ipc::read_frame(&mut r).await {
                        let Ok(msg) = XoIpcMessage::from_frame(&frame) else { break; };
                        let resp = handle_control_message(&c, cbs, msg);
                        if let Ok(rf) = resp.to_frame(frame.req_id)
                            && writer.send_control(rf).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
