//! Standalone `xo-echod` binary entrypoint with zero IP logging and Unix `SIGHUP` hot-reload.

use std::sync::Arc;

use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use xo_echod::config::{XoEchodCli, XoEchodConfig};
use xo_echod::{load_tls_acceptor, start_echod_server};

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_env("XO_LOG").unwrap_or_else(|_| EnvFilter::new("xo::echod=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let cli = XoEchodCli::parse();
    let cfg = match XoEchodConfig::from_cli(cli) {
        Ok(c) => c,
        Err(e) => {
            error!(target: "xo::echod", code = e.code(), "invalid config: {e}");
            std::process::exit(2);
        }
    };

    let acceptor = match load_tls_acceptor(&cfg.cert_path, &cfg.key_path) {
        Ok(a) => a,
        Err(e) => {
            error!(target: "xo::echod", code = e.code(), "failed to load TLS cert/key: {e}");
            std::process::exit(2);
        }
    };

    let shutdown = CancellationToken::new();
    let server = match start_echod_server(cfg.clone(), acceptor, shutdown.clone()).await {
        Ok(s) => s,
        Err(e) => {
            error!(target: "xo::echod", code = e.code(), "failed to start xo-echod: {e}");
            std::process::exit(1);
        }
    };

    #[cfg(unix)]
    {
        let cert_path = cfg.cert_path.clone();
        let key_path = cfg.key_path.clone();
        let acc = Arc::clone(&server.acceptor);
        let shut = shutdown.clone();
        tokio::spawn(async move {
            let Ok(mut hup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            loop {
                tokio::select! {
                    () = shut.cancelled() => break,
                    Some(()) = hup.recv() => {
                        match load_tls_acceptor(&cert_path, &key_path) {
                            Ok(new_acc) => {
                                acc.store(Arc::new(new_acc));
                                info!(target: "xo::echod", "reloaded TLS cert/key on SIGHUP");
                            }
                            Err(e) => {
                                error!(target: "xo::echod", code = e.code(), "SIGHUP reload failed: {e}");
                            }
                        }
                    }
                }
            }
        });
    }

    let _ = Arc::clone(&server.auth);
    let _ = tokio::signal::ctrl_c().await;
    info!(target: "xo::echod", "shutting down xo-echod");
    shutdown.cancel();
}
