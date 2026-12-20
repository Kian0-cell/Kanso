//! Unified error catalog and stable machine-readable error codes for `Xo`.

use thiserror::Error;

/// Unified error type returned across Phase 1 `Xo` crates.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum XoError {
    /// YAML document exceeded a configured resource budget (anti-DoS).
    #[error("yaml budget exceeded: {0}")]
    YamlBudget(String),

    /// YAML syntax or schema deserialization failure.
    #[error("yaml syntax error: {0}")]
    YamlSyntax(String),

    /// Proxy URI parsing or validation failure (must be redacted before returning).
    #[error("invalid proxy uri: {0}")]
    UriInvalid(String),

    /// Rule line syntax or semantic parse error.
    #[error("invalid rule: {0}")]
    RuleParse(String),

    /// Cyclic or overly deep `SUB-RULE` call graph detected.
    #[error("sub-rule cycle or depth exceeded: {0}")]
    RuleCycle(String),

    /// RuleSet payload is empty (0 bytes or 0 parsed entries).
    #[error("ruleset is empty: {0}")]
    RuleSetEmpty(String),

    /// RuleSet entry count dropped sharply compared to previous version.
    #[error("ruleset shrunk from {previous} to {current} entries ({source_name})")]
    RuleSetShrunk {
        /// RuleSet identifier.
        source_name: String,
        /// Previous entry count.
        previous: usize,
        /// New entry count.
        current: usize,
    },

    /// External format is recognized but intentionally deferred to a later phase.
    #[error("format deferred: {0}")]
    FormatDeferred(String),

    /// Invalid `XORULE` binary magic bytes.
    #[error("invalid runtime binary magic")]
    BinMagic,

    /// Unsupported `XORULE` binary format version.
    #[error("unsupported runtime binary version: {0}")]
    BinVersion(u16),

    /// `XORULE` payload SHA-256 verification failed.
    #[error("runtime binary sha256 mismatch")]
    BinChecksum,

    /// `XORULE` section offset, length, alignment, or overlap check failed.
    #[error("runtime binary bounds error: {0}")]
    BinBounds(String),

    /// `XORULE` section payload is structurally corrupt.
    #[error("runtime binary corrupt: {0}")]
    BinCorrupt(String),

    /// Invalid or conflicting override operation.
    #[error("invalid override operation: {0}")]
    OverrideInvalid(String),

    /// SQLite metadata database error.
    #[error("meta db error: {0}")]
    MetaDb(String),

    /// File system or network I/O error.
    #[error("io error: {0}")]
    Io(String),

    /// Bootstrap DNS upstream was given a domain instead of a raw IP literal.
    #[error("bootstrap dns server must be an ip address, got: {0}")]
    DnsBootstrapDomain(String),

    /// DNS query timed out.
    #[error("dns query timed out: {0}")]
    DnsTimeout(String),

    /// Malformed or unexpected DNS wire/HTTP/TLS response.
    #[error("dns protocol error: {0}")]
    DnsProtocol(String),

    /// DNS query succeeded with no usable A/AAAA record.
    #[error("dns returned no matching record for: {0}")]
    DnsNoRecord(String),

    /// TLS configuration or handshake error in `xo-dns`.
    #[error("dns tls error: {0}")]
    DnsTls(String),

    /// Invalid Fake-IP pool CIDR or exhausted configuration.
    #[error("fake-ip config error: {0}")]
    FakeIpConfig(String),

    /// Tier 2 protocol recognized in IR but deferred to a later phase.
    #[error("protocol deferred: {0}")]
    ProtocolDeferred(String),

    /// Sub-feature recognized in config but deferred to a later phase.
    #[error("feature deferred: {0}")]
    FeatureDeferred(String),

    /// Malformed, truncated, or oversized TLS record.
    #[error("malformed tls record: {0}")]
    TlsMalformedRecord(String),

    /// REALITY server silently fell back to real camouflage target.
    #[error("reality fallback detected for sni='{sni}' (missing_mlkem768={missing_mlkem768})")]
    RealityFallbackDetected {
        /// Configured camouflage SNI.
        sni: String,
        /// Whether client lacked `X25519MLKEM768` hybrid share.
        missing_mlkem768: bool,
    },

    /// Hysteria2 QUIC datagram payload limit is too small for the UDP header.
    #[error("hy2 datagram max payload ({max_payload}) <= header size ({header_size})")]
    Hy2DatagramTooSmall {
        /// Reported max datagram payload size.
        max_payload: usize,
        /// Encoded UDP header size.
        header_size: usize,
    },

    /// Unsupported external SIP003 plugin.
    #[error("unsupported plugin: {0}")]
    UnsupportedPlugin(String),

    /// Upstream proxy authentication failed (never includes raw secrets).
    #[error("proxy authentication failed: {0}")]
    ProxyAuthFailed(String),

    /// Timestamp skew or salt/nonce replay detected.
    #[error("replay or clock skew detected: {0}")]
    ReplayDetected(String),

    /// Refused plaintext outbound to non-private/non-loopback target.
    #[error("insecure plaintext outbound refused: {0}")]
    InsecurePlaintext(String),

    /// Generic transport or framing error.
    #[error("transport error: {0}")]
    TransportError(String),

    /// Atomic hot reload rejected; previous snapshot preserved.
    #[error("reload rejected: {0}")]
    ReloadRejected(String),

    /// Malformed or unsupported L3/L4 packet encountered in `xo-tun`.
    #[error("malformed packet: {0}")]
    TunMalformedPacket(String),

    /// Invalid TUN configuration or Wintun ring buffer parameter.
    #[error("invalid tun config: {0}")]
    TunConfig(String),

    /// TUN stack or UDP NAT table is experiencing backpressure / capacity limit.
    #[error("tun backpressure: {0}")]
    TunBackpressure(String),

    /// Diagnostic server authentication failed or replay detected.
    #[error("echod auth failed: {0}")]
    EchodAuth(String),

    /// Malformed HAProxy PROXY protocol header.
    #[error("invalid proxy protocol header: {0}")]
    ProxyProtocol(String),

    /// Malformed HTTP/2 frame or flow-control violation.
    #[error("http2 protocol error: {0}")]
    Http2Protocol(String),

    /// Malformed STUN packet or unsupported attribute.
    #[error("stun protocol error: {0}")]
    StunProtocol(String),

    /// IPC frame exceeded maximum permitted control-frame byte cap.
    #[error("ipc frame too large: {size} bytes (max {max})")]
    IpcFrameTooLarge {
        /// Actual frame payload/total byte size.
        size: usize,
        /// Configured hard limit.
        max: usize,
    },

    /// IPC protocol version mismatch during `Hello` handshake.
    #[error("ipc protocol version mismatch: peer={peer}, expected={expected}")]
    IpcVersionMismatch {
        /// Peer advertised version.
        peer: u16,
        /// Local supported version.
        expected: u16,
    },

    /// IPC wire/framing or postcard decode failure.
    #[error("ipc protocol error: {0}")]
    IpcProtocol(String),

    /// Unix domain socket path exceeds Darwin `sun_path` safe limit (103 bytes).
    #[error("ipc socket path too long: {len} bytes (max {max})")]
    IpcSocketPathTooLong {
        /// Actual byte length.
        len: usize,
        /// Maximum safe byte length.
        max: usize,
    },

    /// IPC peer disconnected cleanly or unexpectedly.
    #[error("ipc disconnected: {0}")]
    IpcDisconnected(String),

    /// Refused to open SQLite inside a shared/App Group exchange directory.
    #[error("shared sqlite forbidden: {0}")]
    SharedSqliteForbidden(String),

    /// Statistics SQLite database error (`xo-stats.db`).
    #[error("stats db error: {0}")]
    StatsDb(String),

    /// Windows SCM helper service error.
    #[error("helper service error: {0}")]
    HelperService(String),

    /// Wintun adapter/session/driver error.
    #[error("wintun error: {0}")]
    Wintun(String),

    /// System network policy (NRPT/SMHNR/WFP/SysProxy) error.
    #[error("system policy error: {0}")]
    SystemPolicy(String),

    /// Third-party MITM module parse or template error.
    #[error("module parse error: {0}")]
    ModuleParse(String),

    /// Third-party module contained a forbidden/dangerous directive (e.g. `ca-p12`).
    #[error("module security rejected: {0}")]
    ModuleSecurityRejected(String),

    /// Compiled QuickJS bytecode ABI/version mismatch with runtime engine.
    #[error("module bytecode version mismatch: expected {expected}, got {actual}")]
    ModuleBytecodeMismatch {
        /// Runtime engine fingerprint.
        expected: String,
        /// Artifact fingerprint.
        actual: String,
    },

    /// HTTP request/response or decompressed body exceeded MITM buffering cap.
    #[error("mitm body exceeded limit {limit} bytes (actual={actual:?})")]
    MitmBodyTooLarge {
        /// Hard byte limit.
        limit: usize,
        /// Observed byte count when known.
        actual: Option<usize>,
    },

    /// Rejected invalid HTTP header name/value (e.g. CRLF injection attempt).
    #[error("mitm invalid header: {0}")]
    MitmHeaderInvalid(String),

    /// `Xo Root CA` or dynamic leaf certificate error.
    #[error("mitm ca error: {0}")]
    MitmCaError(String),

    /// `jaq` filter compilation, JSON validation, or timeout error.
    #[error("mitm jq error: {0}")]
    MitmJqError(String),

    /// `QuickJS-NG` sandbox execution, memory, stack, or interrupt error.
    #[error("mitm js sandbox error: {0}")]
    MitmJsError(String),

    /// Outbound script HTTP request blocked by SSRF / anti-recursion policy.
    #[error("mitm ssrf blocked: {0}")]
    MitmSsrfBlocked(String),

    /// Platform certificate trust store error.
    #[error("mitm trust store error: {0}")]
    MitmTrustError(String),

    /// Sensitive proxy group refused to fall back (`StickyFailClosed`).
    #[error("group fail-closed: {0}")]
    GroupFailClosed(String),

    /// Invalid configuration or unsupported legacy parameter (e.g. VMess `alterId > 0`).
    #[error("invalid config: {0}")]
    InvalidConfig(String),

    /// E2EE sync cryptographic error (wrong passphrase, tampered ciphertext/AAD, KDF bounds).
    #[error("sync crypto error: {0}")]
    SyncCrypto(String),

    /// Unresolvable sync conflict requiring user selection.
    #[error("sync conflict: {0}")]
    SyncConflict(String),

    /// Self-hosted sync backend transport or ETag conflict error.
    #[error("sync backend error: {0}")]
    SyncBackend(String),

    /// Redacted diagnostic bundle / pcapng export error.
    #[error("diagnostic export error: {0}")]
    DiagError(String),
}

impl XoError {
    /// Returns the stable machine-readable error code for logs, CLI JSON, and UI.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::YamlBudget(_) => "XO_YAML_BUDGET",
            Self::YamlSyntax(_) => "XO_YAML_SYNTAX",
            Self::UriInvalid(_) => "XO_URI_INVALID",
            Self::RuleParse(_) => "XO_RULE_PARSE",
            Self::RuleCycle(_) => "XO_RULE_CYCLE",
            Self::RuleSetEmpty(_) => "XO_RULESET_EMPTY",
            Self::RuleSetShrunk { .. } => "XO_RULESET_SHRUNK",
            Self::FormatDeferred(_) => "XO_FORMAT_DEFERRED",
            Self::BinMagic => "XO_BIN_MAGIC",
            Self::BinVersion(_) => "XO_BIN_VERSION",
            Self::BinChecksum => "XO_BIN_CHECKSUM",
            Self::BinBounds(_) => "XO_BIN_BOUNDS",
            Self::BinCorrupt(_) => "XO_BIN_CORRUPT",
            Self::OverrideInvalid(_) => "XO_OVERRIDE_INVALID",
            Self::MetaDb(_) => "XO_META_DB",
            Self::Io(_) => "XO_IO",
            Self::DnsBootstrapDomain(_) => "XO_DNS_BOOTSTRAP_DOMAIN",
            Self::DnsTimeout(_) => "XO_DNS_TIMEOUT",
            Self::DnsProtocol(_) => "XO_DNS_PROTOCOL",
            Self::DnsNoRecord(_) => "XO_DNS_NO_RECORD",
            Self::DnsTls(_) => "XO_DNS_TLS",
            Self::FakeIpConfig(_) => "XO_FAKE_IP_CONFIG",
            Self::ProtocolDeferred(_) => "XO_PROTOCOL_DEFERRED",
            Self::FeatureDeferred(_) => "XO_FEATURE_DEFERRED",
            Self::TlsMalformedRecord(_) => "XO_TLS_MALFORMED_RECORD",
            Self::RealityFallbackDetected { .. } => "XO_REALITY_FALLBACK",
            Self::Hy2DatagramTooSmall { .. } => "XO_HY2_DGRAM_TOO_SMALL",
            Self::UnsupportedPlugin(_) => "XO_UNSUPPORTED_PLUGIN",
            Self::ProxyAuthFailed(_) => "XO_PROXY_AUTH_FAILED",
            Self::ReplayDetected(_) => "XO_REPLAY_DETECTED",
            Self::InsecurePlaintext(_) => "XO_INSECURE_PLAINTEXT",
            Self::TransportError(_) => "XO_TRANSPORT_ERROR",
            Self::ReloadRejected(_) => "XO_RELOAD_REJECTED",
            Self::TunMalformedPacket(_) => "XO_TUN_MALFORMED_PACKET",
            Self::TunConfig(_) => "XO_TUN_CONFIG",
            Self::TunBackpressure(_) => "XO_TUN_BACKPRESSURE",
            Self::EchodAuth(_) => "XO_ECHOD_AUTH",
            Self::ProxyProtocol(_) => "XO_PROXY_PROTOCOL",
            Self::Http2Protocol(_) => "XO_HTTP2_PROTOCOL",
            Self::StunProtocol(_) => "XO_STUN_PROTOCOL",
            Self::IpcFrameTooLarge { .. } => "XO_IPC_FRAME_TOO_LARGE",
            Self::IpcVersionMismatch { .. } => "XO_IPC_VERSION_MISMATCH",
            Self::IpcProtocol(_) => "XO_IPC_PROTOCOL",
            Self::IpcSocketPathTooLong { .. } => "XO_IPC_SOCKET_PATH_TOO_LONG",
            Self::IpcDisconnected(_) => "XO_IPC_DISCONNECTED",
            Self::SharedSqliteForbidden(_) => "XO_SHARED_SQLITE_FORBIDDEN",
            Self::StatsDb(_) => "XO_STATS_DB",
            Self::HelperService(_) => "XO_HELPER_SERVICE",
            Self::Wintun(_) => "XO_WINTUN",
            Self::SystemPolicy(_) => "XO_SYSTEM_POLICY",
            Self::ModuleParse(_) => "XO_MODULE_PARSE",
            Self::ModuleSecurityRejected(_) => "XO_MODULE_SECURITY_REJECTED",
            Self::ModuleBytecodeMismatch { .. } => "XO_MODULE_BYTECODE_MISMATCH",
            Self::MitmBodyTooLarge { .. } => "XO_MITM_BODY_TOO_LARGE",
            Self::MitmHeaderInvalid(_) => "XO_MITM_HEADER_INVALID",
            Self::MitmCaError(_) => "XO_MITM_CA_ERROR",
            Self::MitmJqError(_) => "XO_MITM_JQ_ERROR",
            Self::MitmJsError(_) => "XO_MITM_JS_ERROR",
            Self::MitmSsrfBlocked(_) => "XO_MITM_SSRF_BLOCKED",
            Self::MitmTrustError(_) => "XO_MITM_TRUST_ERROR",
            Self::GroupFailClosed(_) => "XO_GROUP_FAIL_CLOSED",
            Self::InvalidConfig(_) => "XO_INVALID_CONFIG",
            Self::SyncCrypto(_) => "XO_SYNC_CRYPTO",
            Self::SyncConflict(_) => "XO_SYNC_CONFLICT",
            Self::SyncBackend(_) => "XO_SYNC_BACKEND",
            Self::DiagError(_) => "XO_DIAG_ERROR",
        }
    }
}

impl From<std::io::Error> for XoError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}
