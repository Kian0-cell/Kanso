//! Configuration for the standalone `xo-echod` diagnostic server.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use xo_core::XoError;

/// HAProxy PROXY protocol expectation mode (strictly per listener; never mixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum XoProxyProtocolMode {
    /// Expect raw TLS directly from client.
    Off,
    /// Require HAProxy PROXY protocol v1 text header before TLS.
    V1,
    /// Require HAProxy PROXY protocol v2 binary header before TLS.
    V2,
}

/// RFC 5780 STUN deployment mode (honest capability reporting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum XoStunMode {
    /// Single IP, two ports (`OTHER-ADDRESS` omitted; never claims Full-Cone).
    SingleIpPartial,
    /// Two local IP addresses bound on one host (true RFC 5780 matrix).
    DualIpLocal,
    /// Two collaborating VPS nodes connected via HMAC-authenticated control channel (no IP spoofing).
    TwoNodePeer,
    /// Disable STUN UDP listeners.
    Off,
}

/// CLI / environment configuration for `xo-echod`.
#[derive(Debug, Clone, Parser)]
#[command(name = "xo-echod", about = "Minimal privacy-first diagnostic server for Kanso/Xo")]
pub struct XoEchodCli {
    /// Main HTTPS/TLS listen address.
    #[arg(long, env = "XO_ECHOD_LISTEN", default_value = "0.0.0.0:8443")]
    pub listen: SocketAddr,

    /// PEM TLS certificate chain path.
    #[arg(long, env = "XO_ECHOD_CERT")]
    pub cert: PathBuf,

    /// PEM TLS private key path.
    #[arg(long, env = "XO_ECHOD_KEY")]
    pub key: PathBuf,

    /// Shared HMAC secret for `X-Xo-Token` (minimum 16 bytes unless `--allow-insecure-no-auth`).
    #[arg(long, env = "XO_SECRET")]
    pub secret: Option<String>,

    /// Disable `X-Xo-Token` enforcement (local testing ONLY; logs prominent warning).
    #[arg(long, default_value_t = false)]
    pub allow_insecure_no_auth: bool,

    /// Dedicated HAProxy PROXY protocol mode on the main listener.
    #[arg(long, env = "XO_ECHOD_PROXY_PROTOCOL", value_enum, default_value = "off")]
    pub proxy_protocol: XoProxyProtocolMode,

    /// Default IP echo policy for `/v1/fp` (privacy-first default: `false`).
    #[arg(long, env = "XO_ECHOD_ECHO_IP_DEFAULT", default_value_t = false)]
    pub echo_ip_default: bool,

    /// Maximum bytes allowed per `/v1/down` request (default 100 MiB).
    #[arg(long, env = "XO_ECHOD_MAX_DOWN_BYTES", default_value_t = 104_857_600)]
    pub max_down_bytes: u64,

    /// Maximum bytes accepted per `/v1/up` request (default 100 MiB).
    #[arg(long, env = "XO_ECHOD_MAX_UP_BYTES", default_value_t = 104_857_600)]
    pub max_up_bytes: u64,

    /// Maximum concurrent `/v1/down` or `/v1/up` transfers.
    #[arg(long, env = "XO_ECHOD_MAX_CONCURRENT_SPEED", default_value_t = 4)]
    pub max_concurrent_speed: usize,

    /// STUN deployment mode.
    #[arg(long, env = "XO_ECHOD_STUN_MODE", value_enum, default_value = "single-ip-partial")]
    pub stun_mode: XoStunMode,

    /// Primary STUN IP/port.
    #[arg(long, env = "XO_ECHOD_STUN_PRIMARY", default_value = "0.0.0.0:3478")]
    pub stun_primary: SocketAddr,

    /// Secondary STUN port (on primary IP for `single-ip-partial`).
    #[arg(long, env = "XO_ECHOD_STUN_ALT_PORT", default_value_t = 3479)]
    pub stun_alt_port: u16,

    /// Secondary IP address required for `dual-ip-local`.
    #[arg(long, env = "XO_ECHOD_STUN_SECONDARY_IP")]
    pub stun_secondary_ip: Option<IpAddr>,

    /// Collaborating peer control socket (`two-node-peer` mode).
    #[arg(long, env = "XO_ECHOD_STUN_PEER_CTRL")]
    pub stun_peer_ctrl: Option<SocketAddr>,

    /// Collaborating peer advertised `OTHER-ADDRESS` (`two-node-peer` mode).
    #[arg(long, env = "XO_ECHOD_STUN_PEER_OTHER")]
    pub stun_peer_other: Option<SocketAddr>,

    /// Local control listener for incoming peer HMAC probes (`two-node-peer` mode).
    #[arg(long, env = "XO_ECHOD_STUN_CTRL_LISTEN")]
    pub stun_ctrl_listen: Option<SocketAddr>,
}

/// Validated runtime configuration object passed to listeners.
#[derive(Debug, Clone)]
pub struct XoEchodConfig {
    /// Main HTTPS/TLS listen address.
    pub listen: SocketAddr,
    /// PEM TLS certificate chain path.
    pub cert_path: PathBuf,
    /// PEM TLS private key path.
    pub key_path: PathBuf,
    /// Raw HMAC secret bytes (empty only when `allow_insecure_no_auth` is `true`).
    pub secret: Vec<u8>,
    /// Allow unauthenticated speed requests (local testing only).
    pub allow_insecure_no_auth: bool,
    /// PROXY protocol mode on main listener.
    pub proxy_protocol: XoProxyProtocolMode,
    /// Default `/v1/fp` echo IP behavior (`false` by default).
    pub echo_ip_default: bool,
    /// Hard cap per `/v1/down` response.
    pub max_down_bytes: u64,
    /// Hard cap per `/v1/up` upload.
    pub max_up_bytes: u64,
    /// Global concurrent speed-test limit.
    pub max_concurrent_speed: usize,
    /// STUN mode.
    pub stun_mode: XoStunMode,
    /// Primary STUN bind address.
    pub stun_primary: SocketAddr,
    /// Alternate STUN port.
    pub stun_alt_port: u16,
    /// Secondary IP for `dual-ip-local`.
    pub stun_secondary_ip: Option<IpAddr>,
    /// Peer control address for `two-node-peer`.
    pub stun_peer_ctrl: Option<SocketAddr>,
    /// Peer advertised `OTHER-ADDRESS`.
    pub stun_peer_other: Option<SocketAddr>,
    /// Local control listen address for incoming peer STUN requests.
    pub stun_ctrl_listen: Option<SocketAddr>,
    /// Global anonymous token-bucket refill rate (requests per second).
    pub global_rate_limit_rps: u64,
    /// Maximum STUN keepalive probe interval in seconds (hard cap `180s`).
    pub max_keepalive_secs: u64,
}

impl XoEchodConfig {
    /// Convert and validate parsed CLI options.
    pub fn from_cli(cli: XoEchodCli) -> Result<Self, XoError> {
        let secret = cli.secret.unwrap_or_default().into_bytes();
        if !cli.allow_insecure_no_auth && secret.len() < 16 {
            return Err(XoError::EchodAuth(
                "XO_SECRET must be >= 16 bytes (or pass --allow-insecure-no-auth for local tests)"
                    .into(),
            ));
        }
        if cli.stun_mode == XoStunMode::DualIpLocal && cli.stun_secondary_ip.is_none() {
            return Err(XoError::StunProtocol(
                "dual-ip-local requires --stun-secondary-ip".into(),
            ));
        }
        if cli.stun_mode == XoStunMode::TwoNodePeer
            && (cli.stun_peer_ctrl.is_none() || cli.stun_peer_other.is_none())
        {
            return Err(XoError::StunProtocol(
                "two-node-peer requires --stun-peer-ctrl and --stun-peer-other".into(),
            ));
        }
        Ok(Self {
            listen: cli.listen,
            cert_path: cli.cert,
            key_path: cli.key,
            secret,
            allow_insecure_no_auth: cli.allow_insecure_no_auth,
            proxy_protocol: cli.proxy_protocol,
            echo_ip_default: cli.echo_ip_default,
            max_down_bytes: cli.max_down_bytes.max(1),
            max_up_bytes: cli.max_up_bytes.max(1),
            max_concurrent_speed: cli.max_concurrent_speed.max(1),
            stun_mode: cli.stun_mode,
            stun_primary: cli.stun_primary,
            stun_alt_port: cli.stun_alt_port,
            stun_secondary_ip: cli.stun_secondary_ip,
            stun_peer_ctrl: cli.stun_peer_ctrl,
            stun_peer_other: cli.stun_peer_other,
            stun_ctrl_listen: cli.stun_ctrl_listen,
            global_rate_limit_rps: 64,
            max_keepalive_secs: 180,
        })
    }
}
