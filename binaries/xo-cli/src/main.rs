//! `xo-cli` — Phase 1 diagnostic, validation, compiler, simulator, diff, and DNS tool for **Xo**.

mod commands;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tracing::error;
use tracing_subscriber::EnvFilter;
use xo_core::{XoPlatform, XoRulePreset, XoRunMode};

#[derive(Debug, Parser)]
#[command(name = "xo-cli", version, about = "Xo kernel Phase 1 CLI (Kanso)")]
struct Cli {
    /// Emit machine-readable JSON output on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PresetArg {
    BypassCn,
    Allowlist,
    Upstream,
    PurifyOnly,
}

impl From<PresetArg> for XoRulePreset {
    fn from(value: PresetArg) -> Self {
        match value {
            PresetArg::BypassCn => Self::BypassCn,
            PresetArg::Allowlist => Self::Allowlist,
            PresetArg::Upstream => Self::Upstream,
            PresetArg::PurifyOnly => Self::PurifyOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PlatformArg {
    Ios,
    Windows,
    Other,
}

impl From<PlatformArg> for XoPlatform {
    fn from(value: PlatformArg) -> Self {
        match value {
            PlatformArg::Ios => Self::Ios,
            PlatformArg::Windows => Self::Windows,
            PlatformArg::Other => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DnsModeArg {
    Skip,
    Cache,
    Live,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RunModeArg {
    Rule,
    Global,
    Direct,
}

impl From<RunModeArg> for XoRunMode {
    fn from(value: RunModeArg) -> Self {
        match value {
            RunModeArg::Rule => Self::Rule,
            RunModeArg::Global => Self::Global,
            RunModeArg::Direct => Self::Direct,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a YAML, URI list, or Base64 subscription file and emit lint diagnostics.
    Check {
        /// Path to configuration or subscription file.
        config_path: PathBuf,
    },
    /// Compile a configuration file into `xo-runtime-{gen}.bin`, `xo-manifest-{gen}.json`, and `xo-meta.db`.
    Compile {
        /// Path to input configuration file.
        config_path: PathBuf,
        /// Output directory for atomic artifacts.
        #[arg(long)]
        out: PathBuf,
        /// Monotonic generation ID.
        #[arg(long = "gen")]
        compile_gen: u64,
        /// Optional JSON file containing an array of `XoOverrideOp` operations.
        #[arg(long = "override")]
        override_file: Option<PathBuf>,
        /// Rule preset ladder.
        #[arg(long, value_enum, default_value = "bypass-cn")]
        preset: PresetArg,
        /// Compile with tightened `ios-low-mem` budgets and flag.
        #[arg(long)]
        low_mem: bool,
    },
    /// Simulate routing a single packet through `xo-router::evaluate()`.
    Sim {
        /// Path to `xo-runtime-{gen}.bin`.
        runtime_bin: PathBuf,
        /// Optional path to `xo-meta.db` for target/rule reverse lookup.
        #[arg(long)]
        meta_db: Option<PathBuf>,
        /// Request hostname/SNI.
        #[arg(long)]
        host: String,
        /// Optional pre-resolved destination IP.
        #[arg(long)]
        ip: Option<String>,
        /// Destination port.
        #[arg(long, default_value_t = 443)]
        port: u16,
        /// Transport network (`tcp` or `udp`).
        #[arg(long, default_value = "tcp")]
        proto: String,
        /// Simulated platform.
        #[arg(long, value_enum, default_value = "windows")]
        platform: PlatformArg,
        /// Optional desktop process name.
        #[arg(long)]
        process: Option<String>,
        /// Optional HTTP User-Agent.
        #[arg(long)]
        ua: Option<String>,
        /// Optional HTTP URL.
        #[arg(long)]
        url: Option<String>,
        /// DNS oracle mode.
        #[arg(long, value_enum, default_value = "skip")]
        dns: DnsModeArg,
        /// Optional draft What-If overlay rule(s).
        #[arg(long = "overlay-rule")]
        overlay_rules: Vec<String>,
    },
    /// Compute semantic diff between two configuration files.
    Diff {
        /// Old configuration path.
        old_config: PathBuf,
        /// New configuration path.
        new_config: PathBuf,
    },
    /// Resolve a domain via `xo-dns` or allocate a Fake-IP.
    DnsTest {
        /// Optional upstream server (`ip:port`, `tls://...`, `https://...`).
        #[arg(long)]
        server: Option<String>,
        /// Test Fake-IP allocation instead of upstream query.
        #[arg(long)]
        fake_ip: bool,
        /// Target domain name.
        domain: String,
    },
    /// Run loopback TLS ClientHello capture and JA4/JA4_r self-check.
    Ja4Check {
        /// Browser profile (`chrome_latest`, `safari`, `firefox`).
        #[arg(long, default_value = "chrome_latest")]
        profile: String,
    },
    /// Probe a running `xo-echod` diagnostic server (`/v1/fp` and optional STUN).
    EchoDiag {
        /// Target `xo-echod` HTTPS `host:port`.
        endpoint: String,
        /// TLS SNI server name.
        #[arg(long, default_value = "localhost")]
        sni: String,
        /// Optional STUN server `ip:port` to probe.
        #[arg(long)]
        stun: Option<String>,
        /// Allow self-signed TLS certs during local loopback diagnostics.
        #[arg(long, default_value_t = false)]
        insecure_skip_verify: bool,
    },
    /// Run the live pure-Rust Xo proxy engine with SOCKS5 & HTTP inbounds.
    Run {
        /// Configuration file path (used if `--runtime-bin` is omitted).
        config: PathBuf,
        /// SOCKS5 inbound listen address.
        #[arg(long, default_value = "127.0.0.1:1080")]
        socks: String,
        /// HTTP proxy inbound listen address.
        #[arg(long, default_value = "127.0.0.1:1081")]
        http: String,
        /// Top-level routing mode.
        #[arg(long, value_enum, default_value = "rule")]
        mode: RunModeArg,
        /// Optional pre-compiled `xo-runtime-{gen}.bin`.
        #[arg(long)]
        runtime_bin: Option<PathBuf>,
        /// Enable low-memory quotas and 1 Tokio worker thread.
        #[arg(long)]
        low_mem: bool,
        /// Periodic stats summary interval in seconds (`0` disables).
        #[arg(long, default_value_t = 5)]
        stats_interval: u64,
    },
}

fn init_tracing() {
    let filter = std::env::var("XO_LOG")
        .ok()
        .and_then(|s| EnvFilter::try_new(s).ok())
        .unwrap_or_else(|| EnvFilter::new("xo=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(true)
        .try_init();
}

fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Check { config_path } => commands::check::run(&config_path, cli.json),
        Commands::Compile {
            config_path,
            out,
            compile_gen,
            override_file,
            preset,
            low_mem,
        } => commands::compile::run(
            &config_path,
            &out,
            compile_gen,
            override_file.as_deref(),
            preset.into(),
            low_mem,
            cli.json,
        ),
        Commands::Sim {
            runtime_bin,
            meta_db,
            host,
            ip,
            port,
            proto,
            platform,
            process,
            ua,
            url,
            dns,
            overlay_rules,
        } => commands::sim::run(
            commands::sim::SimArgs {
                runtime_bin,
                meta_db,
                host,
                ip,
                port,
                proto,
                platform: platform.into(),
                process,
                ua,
                url,
                dns_mode: match dns {
                    DnsModeArg::Skip => commands::sim::DnsMode::Skip,
                    DnsModeArg::Cache => commands::sim::DnsMode::Cache,
                    DnsModeArg::Live => commands::sim::DnsMode::Live,
                },
                overlay_rules,
            },
            cli.json,
        ),
        Commands::Diff {
            old_config,
            new_config,
        } => commands::diff::run(&old_config, &new_config, cli.json),
        Commands::DnsTest {
            server,
            fake_ip,
            domain,
        } => commands::dns_test::run(server.as_deref(), fake_ip, &domain, cli.json),
        Commands::Ja4Check { profile } => commands::ja4_check::run(&profile, cli.json),
        Commands::EchoDiag {
            endpoint,
            sni,
            stun,
            insecure_skip_verify,
        } => commands::echo_diag::run(&endpoint, &sni, stun.as_deref(), insecure_skip_verify, cli.json),
        Commands::Run {
            config,
            socks,
            http,
            mode,
            runtime_bin,
            low_mem,
            stats_interval,
        } => commands::run::run(
            &config,
            &socks,
            &http,
            mode.into(),
            runtime_bin.as_deref(),
            low_mem,
            stats_interval,
            cli.json,
        ),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(target: "xo::cli", code = err.code(), "{err}");
            if cli.json {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": err.code(),
                    "error": err.to_string(),
                });
                if let Ok(s) = serde_json::to_string_pretty(&payload) {
                    println!("{s}");
                }
            } else {
                eprintln!("[{}] {err}", err.code());
            }
            ExitCode::FAILURE
        }
    }
}
