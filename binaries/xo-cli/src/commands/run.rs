//! `xo-cli run <config> --socks <addr> --http <addr> [--mode rule|global|direct] ...`

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use xo_core::{
    TOKIO_WORKER_THREADS, XoBuiltinAction, XoError, XoRunMode, XoYamlLimits,
};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::{XoEngine, XoEngineConfig, XoReloadClosePolicy, XoRuntimeSnapshot};
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound};
use xo_router::XoCompiledRules;
use xo_sub::{XoCompileOptions, compile_runtime_artifacts, merge_overrides};

use super::load_profile_auto;

#[allow(clippy::too_many_arguments)]
pub fn run(
    config_path: &Path,
    socks_raw: &str,
    http_raw: &str,
    mode: XoRunMode,
    runtime_bin: Option<&Path>,
    low_mem: bool,
    stats_interval_secs: u64,
    _json_out: bool,
) -> Result<(), XoError> {
    let socks_addr: SocketAddr = socks_raw
        .parse()
        .map_err(|_| XoError::TransportError(format!("invalid --socks address: {socks_raw}")))?;
    let http_addr: SocketAddr = http_raw
        .parse()
        .map_err(|_| XoError::TransportError(format!("invalid --http address: {http_raw}")))?;

    let workers = if low_mem {
        1
    } else {
        TOKIO_WORKER_THREADS
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .map_err(|e| XoError::Io(format!("tokio runtime: {e}")))?;

    let limits = if low_mem || cfg!(feature = "ios-low-mem") {
        XoYamlLimits::low_mem()
    } else {
        XoYamlLimits::default()
    };

    let rules = match runtime_bin {
        Some(p) => Arc::new(XoCompiledRules::from_path(p)?),
        None => {
            let (profile, _, _, _) = load_profile_auto(config_path, &limits)?;
            let merged = merge_overrides(&profile, &[]);
            let artifacts = compile_runtime_artifacts(
                &merged,
                &XoCompileOptions {
                    compile_gen: 1,
                    low_mem,
                    lint_issues: vec![],
                },
            )?;
            Arc::new(XoCompiledRules::from_bytes_owned(artifacts.runtime_bytes)?)
        }
    };

    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default())?);
    let direct: Arc<dyn xo_proto::XoOutbound> = Arc::new(XoDirectOutbound::new("DIRECT"));
    let reject: Arc<dyn xo_proto::XoOutbound> =
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject));

    let initial = Arc::new(XoRuntimeSnapshot::new(
        rules.compile_gen(),
        mode,
        rules,
        dns,
        Arc::clone(&direct),
        Arc::clone(&direct),
        reject,
    ));

    let engine = Arc::new(XoEngine::new(
        XoEngineConfig {
            socks_listen: Some(socks_addr),
            http_listen: Some(http_addr),
            ..XoEngineConfig::default()
        },
        initial,
    ));

    rt.block_on(async move {
        let (socks_local, http_local) = engine.start_listeners().await?;
        eprintln!(
            "XO RUNNING gen={} mode={:?} socks={:?} http={:?} (commands: stats | xray | reload <dir> <gen> | quit)",
            engine.active_gen(),
            mode,
            socks_local,
            http_local
        );

        let stats_eng = Arc::clone(&engine);
        let stats_tok = engine.shutdown_token();
        let interval_task = if stats_interval_secs > 0 {
            Some(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(stats_interval_secs));
                loop {
                    tokio::select! {
                        () = stats_tok.cancelled() => break,
                        _ = tick.tick() => {
                            let snap = stats_eng.stats().snapshot();
                            if !snap.is_empty() {
                                eprintln!("STATS buckets={}", snap.len());
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        // Interactive stdin command loop (cross-platform reload/stats/xray/quit)
        let mut stdin = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = stdin.next_line().await {
            let trimmed = line.trim();
            if trimmed.eq_ignore_ascii_case("quit") || trimmed.eq_ignore_ascii_case("exit") {
                break;
            } else if trimmed.eq_ignore_ascii_case("stats") {
                if let Ok(s) = serde_json::to_string_pretty(&engine.stats().snapshot()) {
                    println!("{s}");
                }
            } else if trimmed.eq_ignore_ascii_case("xray") {
                if let Ok(s) = serde_json::to_string_pretty(&engine.xray().snapshot()) {
                    println!("{s}");
                }
            } else if let Some(rest) = trimmed.strip_prefix("reload ") {
                let mut parts = rest.split_whitespace();
                if let (Some(dir), Some(gen_str)) = (parts.next(), parts.next())
                    && let Ok(new_gen) = gen_str.parse::<u64>()
                {
                    let bin_path = Path::new(dir).join(format!("xo-runtime-{new_gen}.bin"));
                    match XoCompiledRules::from_path(&bin_path) {
                        Ok(new_rules) => {
                            let new_dns = match XoDnsResolver::new(XoDnsConfig::default()) {
                                Ok(d) => Arc::new(d),
                                Err(e) => {
                                    eprintln!("RELOAD ERR: {e}");
                                    continue;
                                }
                            };
                            let next_snap = Arc::new(XoRuntimeSnapshot::new(
                                new_gen,
                                mode,
                                Arc::new(new_rules),
                                new_dns,
                                Arc::new(XoDirectOutbound::new("DIRECT")),
                                Arc::new(XoDirectOutbound::new("DIRECT")),
                                Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
                            ));
                            match engine.reload(next_snap, XoReloadClosePolicy::KeepExisting) {
                                Ok(prev) => eprintln!("RELOAD OK {prev} -> {new_gen}"),
                                Err(e) => eprintln!("RELOAD REJECTED: {e}"),
                            }
                        }
                        Err(e) => eprintln!("RELOAD LOAD ERR: {e}"),
                    }
                }
            }
        }

        engine.shutdown();
        if let Some(t) = interval_task {
            t.abort();
        }
        Ok::<(), XoError>(())
    })
}
