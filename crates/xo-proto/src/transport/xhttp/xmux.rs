//! XHTTP XMUX pooling configuration and `downloadSettings` uplink/downlink separation.

use xo_core::{ENGINE_CONN_POOL_SIZE, XoProxySpec};

/// XMUX connection lifecycle configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoXMuxConfig {
    /// Maximum concurrent streams per connection.
    pub max_concurrency: u32,
    /// Maximum underlying connections.
    pub max_connections: u32,
    /// Maximum reuse count per connection before draining.
    pub max_reuse_times: u64,
    /// Maximum reusable age in seconds.
    pub max_reusable_secs: u64,
}

impl Default for XoXMuxConfig {
    fn default() -> Self {
        let (max_conn, max_conc) = if ENGINE_CONN_POOL_SIZE == 0 {
            (1, 16)
        } else {
            (8, 32)
        };
        Self {
            max_concurrency: max_conc,
            max_connections: max_conn,
            max_reuse_times: 0,
            max_reusable_secs: 1800,
        }
    }
}

/// Paired uplink and optional separated downlink specification for XHTTP `downloadSettings`.
#[derive(Debug, Clone)]
pub struct XoXHttpSplitEndpoint {
    /// Uplink host:port.
    pub uplink_host: String,
    /// Uplink port.
    pub uplink_port: u16,
    /// Optional separated downlink specification (`xhttp_settings.extra.download_settings`).
    pub download_settings: Option<Box<XoProxySpec>>,
    /// XMUX pooling limits.
    pub xmux: XoXMuxConfig,
}
