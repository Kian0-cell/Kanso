//! `xo-helper.exe` — Windows privileged background service (`XoHelperService`).
//!
//! Modes:
//! - `--install`: register `XoHelperService` with Windows SCM
//! - `--uninstall`: stop & unregister `XoHelperService`
//! - `--service`: SCM service dispatcher entrypoint
//! - `--console`: foreground debug loop (Ctrl-C to exit)

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use xo_helper::config::XoHelperConfig;
use xo_helper::{daemon, service};

#[derive(Debug, Parser)]
#[command(name = "xo-helper", version, about = "Kanso XoHelperService background daemon")]
struct Cli {
    #[arg(long)]
    install: bool,
    #[arg(long)]
    uninstall: bool,
    #[arg(long)]
    service: bool,
    #[arg(long)]
    console: bool,
    #[arg(long)]
    pipe: Option<String>,
    #[arg(long)]
    shared_dir: Option<PathBuf>,
    #[arg(long)]
    helper_dir: Option<PathBuf>,
    #[arg(long)]
    wintun_dll: Option<PathBuf>,
    #[arg(long)]
    tun_autostart: bool,
    #[arg(long, default_value = "global")]
    mode: String,
}

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_env("XO_LOG").unwrap_or_else(|_| EnvFilter::new("xo::helper=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();

    let cli = Cli::parse();
    let res = if cli.install {
        service::install_service()
    } else if cli.uninstall {
        service::uninstall_service()
    } else if cli.service {
        service::run_service_dispatcher()
    } else if cli.console {
        let initial_mode = match cli.mode.trim().to_ascii_lowercase().as_str() {
            "direct" => xo_core::XoRunMode::Direct,
            "rule" => xo_core::XoRunMode::Rule,
            _ => xo_core::XoRunMode::Global,
        };
        let mut cfg = XoHelperConfig {
            console_mode: true,
            tun_autostart: cli.tun_autostart,
            initial_mode,
            ..XoHelperConfig::default()
        };
        if let Some(p) = cli.pipe {
            cfg.pipe_name = p;
        }
        if let Some(d) = cli.shared_dir {
            cfg.shared_dir = d;
        }
        if let Some(d) = cli.helper_dir {
            cfg.helper_data_dir = d;
        }
        if let Some(dll) = cli.wintun_dll {
            cfg.wintun_dll_path = Some(dll);
        }
        let shutdown = CancellationToken::new();
        let shut_sig = shutdown.clone();
        match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(async move {
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    info!(target: "xo::helper", "Ctrl-C received; shutting down");
                    shut_sig.cancel();
                });
                daemon::run_daemon_loop(cfg, shutdown).await
            }),
            Err(e) => Err(xo_core::XoError::Io(format!("build runtime: {e}"))),
        }
    } else {
        eprintln!("Specify one of: --install | --uninstall | --service | --console");
        return ExitCode::FAILURE;
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!(target: "xo::helper", code = e.code(), "{e}");
            ExitCode::FAILURE
        }
    }
}
