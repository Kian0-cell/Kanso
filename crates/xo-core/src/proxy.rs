//! Three-layer orthogonal proxy specification (`Protocol` × `Security` × `Transport`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Complete orthogonal proxy specification decoupled from display names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoProxySpec {
    /// Application/proxy protocol layer.
    pub protocol: XoProtocolSpec,
    /// Outer security/encryption envelope layer.
    pub security: XoSecuritySpec,
    /// Carrier transport framing layer.
    pub transport: XoTransportSpec,
}

/// Optional SIP003 plugin configuration for Shadowsocks.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct XoSsPlugin {
    /// Plugin name (e.g. `obfs-local`, `v2ray-plugin`, `shadow-tls`).
    pub name: String,
    /// Plugin option key/value pairs sorted deterministically.
    pub opts: BTreeMap<String, String>,
}

/// Optional Hysteria2 obfuscation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct XoHy2Obfs {
    /// Obfuscation mode (e.g. `salamander`).
    pub kind: String,
    /// Obfuscation password.
    pub password: String,
}

/// Proxy protocol specification (Layer 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum XoProtocolSpec {
    /// Direct outbound connection.
    Direct,
    /// Reject outbound connection.
    Reject {
        /// Silently drop without sending RST/error reply.
        drop: bool,
    },
    /// SOCKS5 outbound.
    Socks5 {
        /// Optional username.
        username: Option<String>,
        /// Optional password.
        password: Option<String>,
        /// Enable UDP associate.
        udp: bool,
    },
    /// HTTP/HTTPS proxy outbound.
    Http {
        /// Optional username.
        username: Option<String>,
        /// Optional password.
        password: Option<String>,
    },
    /// Shadowsocks (AEAD & SS-2022) outbound.
    Shadowsocks {
        /// Cipher method identifier (e.g. `aes-256-gcm`, `2022-blake3-aes-128-gcm`).
        cipher: String,
        /// Password or Base64 PSK.
        password: String,
        /// Optional SIP003 plugin.
        plugin: Option<XoSsPlugin>,
        /// Enable UDP relay.
        udp: bool,
        /// Enable UDP-over-TCP (UoT).
        uot: bool,
    },
    /// Trojan outbound.
    Trojan {
        /// Shared password.
        password: String,
        /// Enable UDP relay.
        udp: bool,
    },
    /// VLESS outbound (with optional XTLS Vision flow & MLKEM-768 encryption).
    Vless {
        /// User UUID string (normalized lowercase).
        uuid: String,
        /// Encryption string (usually `"none"`).
        encryption: String,
        /// Optional flow control (e.g. `"xtls-rprx-vision"`).
        flow: Option<String>,
        /// Optional packet encoding (e.g. `"xudp"`).
        packet_encoding: Option<String>,
        /// Enable UDP relay.
        udp: bool,
    },
    /// VMess outbound.
    Vmess {
        /// User UUID string (normalized lowercase).
        uuid: String,
        /// Alter ID (0 for AEAD).
        alter_id: u16,
        /// Cipher security (e.g. `"auto"`, `"aes-128-gcm"`, `"chacha20-poly1305"`).
        security_cipher: String,
        /// Optional packet encoding.
        packet_encoding: Option<String>,
        /// Enable UDP relay.
        udp: bool,
    },
    /// Hysteria2 QUIC outbound.
    Hysteria2 {
        /// Authentication password/token.
        auth: String,
        /// Optional obfuscation (e.g. Salamander).
        obfs: Option<XoHy2Obfs>,
        /// Optional uplink bandwidth cap in Mbps.
        up_mbps: Option<u32>,
        /// Optional downlink bandwidth cap in Mbps.
        down_mbps: Option<u32>,
        /// Optional port hopping specification (e.g. `"20000-40000"`).
        ports: Option<String>,
        /// Optional port hopping interval in seconds.
        hop_interval_secs: Option<u64>,
        /// Enable UDP relay.
        udp: bool,
    },
    /// TUIC v5 outbound.
    Tuic {
        /// User UUID string.
        uuid: String,
        /// Password string.
        password: String,
        /// Congestion control algorithm (e.g. `"bbr"`, `"cubic"`).
        congestion_controller: Option<String>,
        /// UDP relay mode (`"native"` or `"quic"`).
        udp_relay_mode: Option<String>,
        /// Enable 0-RTT handshake reduction.
        reduce_rtt: bool,
        /// Enable UDP relay.
        udp: bool,
    },
    /// AnyTLS outbound.
    AnyTls {
        /// Authentication password.
        password: String,
        /// Idle session check interval in seconds.
        idle_session_check_interval_secs: Option<u64>,
        /// Idle session timeout in seconds.
        idle_session_timeout_secs: Option<u64>,
        /// Minimum warm idle sessions.
        min_idle_session: Option<u32>,
    },
    /// WireGuard outbound.
    WireGuard {
        /// Client private key (Base64).
        private_key: String,
        /// Peer public key (Base64).
        peer_public_key: String,
        /// Optional pre-shared key (Base64).
        pre_shared_key: Option<String>,
        /// Local tunnel interface addresses (CIDR strings).
        local_addresses: Vec<String>,
        /// Optional MTU.
        mtu: Option<u16>,
        /// Optional 3-byte reserved client ID field.
        reserved: Option<[u8; 3]>,
    },
}

impl XoProtocolSpec {
    /// Returns a stable canonical protocol identifier tag.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject { .. } => "reject",
            Self::Socks5 { .. } => "socks5",
            Self::Http { .. } => "http",
            Self::Shadowsocks { .. } => "ss",
            Self::Trojan { .. } => "trojan",
            Self::Vless { .. } => "vless",
            Self::Vmess { .. } => "vmess",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Tuic { .. } => "tuic",
            Self::AnyTls { .. } => "anytls",
            Self::WireGuard { .. } => "wireguard",
        }
    }
}

/// Security / TLS / REALITY envelope specification (Layer 2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum XoSecuritySpec {
    /// Plaintext outer carrier.
    #[default]
    None,
    /// Standard TLS with data-driven fingerprint profile.
    Tls {
        /// Server Name Indication override.
        sni: Option<String>,
        /// ALPN protocol preference list.
        alpn: Vec<String>,
        /// TLS ClientHello fingerprint profile name (e.g. `chrome`, `safari`, `firefox`).
        fingerprint: Option<String>,
        /// Disable certificate verification (explicit opt-in).
        skip_cert_verify: bool,
        /// Optional Base64 ECH config list.
        ech_config: Option<String>,
        /// Optional SHA-256 certificate pin (e.g. Hysteria2 `pinSHA256`).
        pin_sha256: Option<String>,
    },
    /// XTLS-REALITY envelope.
    Reality {
        /// Target camouflage SNI.
        sni: String,
        /// ClientHello fingerprint profile name.
        fingerprint: Option<String>,
        /// Server X25519 public key (Base64url).
        public_key: String,
        /// Hex short ID (must preserve leading zeroes!).
        short_id: String,
        /// Optional crawler path.
        spider_x: Option<String>,
        /// Enable hybrid post-quantum `X25519MLKEM768` key share.
        support_x25519_mlkem768: bool,
    },
    /// Noise protocol envelope (e.g. WireGuard).
    Noise,
}

impl XoSecuritySpec {
    /// Returns a stable canonical security tag.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls { .. } => "tls",
            Self::Reality { .. } => "reality",
            Self::Noise => "noise",
        }
    }
}

/// XHTTP operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoXHttpMode {
    /// Automatic selection.
    #[default]
    Auto,
    /// Uplink via discrete HTTP POST packets.
    PacketUp,
    /// Uplink via single streaming HTTP request.
    StreamUp,
    /// Bidirectional single HTTP stream.
    StreamOne,
}

/// XHTTP XMUX tuning knobs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoXHttpXMux {
    /// Maximum concurrency range string or value.
    pub max_concurrency: Option<String>,
    /// Maximum connections range string or value.
    pub max_connections: Option<String>,
    /// Connection reuse count limit.
    pub c_max_reuse_times: Option<String>,
    /// Maximum request lifetime.
    pub h_max_request_times: Option<String>,
    /// Maximum reusable age in seconds.
    pub h_max_reusable_secs: Option<String>,
    /// H2 keep-alive period in seconds.
    pub h_keep_alive_period: Option<i64>,
}

/// Extended XHTTP transport options including recursive `download_settings`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoXHttpExtra {
    /// Extra HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Padding length range (e.g. `"100-1000"`).
    pub x_padding_bytes: Option<String>,
    /// Optional XMUX pooling parameters.
    pub xmux: Option<XoXHttpXMux>,
    /// Optional separated downlink specification.
    pub download_settings: Option<Box<XoProxySpec>>,
}

/// Carrier transport framing specification (Layer 3).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum XoTransportSpec {
    /// Raw TCP stream.
    #[default]
    Tcp,
    /// Raw UDP datagrams.
    Udp,
    /// WebSocket framing.
    WebSocket {
        /// Request path.
        path: String,
        /// Extra HTTP headers (including `Host`).
        headers: BTreeMap<String, String>,
        /// Optional 0-RTT early data size.
        max_early_data: Option<u32>,
        /// Optional early data header name.
        early_data_header_name: Option<String>,
    },
    /// gRPC framing.
    Grpc {
        /// gRPC service name.
        service_name: String,
        /// Optional `:authority` override.
        authority: Option<String>,
        /// Enable multi-mode streaming.
        multi_mode: bool,
    },
    /// HTTPUpgrade framing.
    HttpUpgrade {
        /// Request path.
        path: String,
        /// Optional Host header override.
        host: Option<String>,
        /// Extra HTTP headers.
        headers: BTreeMap<String, String>,
    },
    /// XHTTP / SplitHTTP framing.
    XHttp {
        /// Operating mode.
        mode: XoXHttpMode,
        /// Request path.
        path: String,
        /// Optional Host header override.
        host: Option<String>,
        /// Extended options and optional downlink separation.
        extra: Option<XoXHttpExtra>,
    },
    /// QUIC carrier (Hysteria2 / TUIC).
    Quic,
}

impl XoTransportSpec {
    /// Returns a stable canonical transport tag.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::WebSocket { .. } => "ws",
            Self::Grpc { .. } => "grpc",
            Self::HttpUpgrade { .. } => "httpupgrade",
            Self::XHttp { .. } => "xhttp",
            Self::Quic => "quic",
        }
    }
}
