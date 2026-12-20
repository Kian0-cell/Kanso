//! Standard and `ios-low-mem` quota configuration for `xo-mitm`.

/// Runtime configuration enforcing the 4 mandatory safety and memory gates.
#[derive(Debug, Clone)]
pub struct XoMitmConfig {
    pub enabled: bool,
    /// Hard response-body buffering cap before seamless passthrough (Gate #2).
    pub max_response_body_bytes: usize,
    /// Hard request-body buffering cap before skip/passthrough (Gate #2).
    pub max_request_body_bytes: usize,
    /// Bounded dynamic leaf certificate LRU capacity.
    pub leaf_cache_capacity: usize,
    /// QuickJS-NG memory cap enforced via `Runtime::set_memory_limit`.
    pub js_mem_limit_bytes: usize,
    /// QuickJS-NG call stack cap enforced via `Runtime::set_max_stack_size`.
    pub js_stack_limit_bytes: usize,
    /// Hard per-script execution timeout in milliseconds.
    pub js_timeout_ms: u64,
    /// Maximum idle QuickJS VMs kept warm.
    pub js_max_idle_vms: usize,
    /// Idle TTL before destroying warm QuickJS VMs.
    pub js_idle_ttl_secs: u64,
    /// Per-`jaq` filter execution timeout in milliseconds.
    pub jq_timeout_ms: u64,
    /// Maximum JSON bracket/brace nesting depth allowed for `jaq`.
    pub jq_max_nesting: usize,
    /// Maximum concurrent `jaq` worker slots.
    pub jq_max_workers: usize,
    /// Default capture auto-off deadline (Gate #4: 15 minutes = 900s).
    pub capture_auto_off_secs: u64,
    /// Maximum retained in-memory capture diff records.
    pub capture_max_entries: usize,
    /// Maximum preview bytes per redacted diff entry.
    pub capture_max_preview_bytes: usize,
    /// Maximum outbound `$httpClient` / `$task.fetch` response size.
    pub subreq_max_bytes: usize,
    /// Maximum outbound subrequests per script execution.
    pub subreq_max_concurrent: usize,
    /// Subrequest timeout in milliseconds.
    pub subreq_timeout_ms: u64,
    /// Allow private/loopback subrequests (default `false` — SSRF protection).
    pub subreq_allow_private: bool,
    /// Enable built-in Certificate Pinning bypass list (Gate #1).
    pub pinning_bypass_enabled: bool,
}

impl Default for XoMitmConfig {
    fn default() -> Self {
        if cfg!(feature = "ios-low-mem") {
            Self::ios_low_mem()
        } else {
            Self::desktop()
        }
    }
}

impl XoMitmConfig {
    /// Desktop defaults balanced for speed and low risk.
    #[must_use]
    pub const fn desktop() -> Self {
        Self {
            enabled: false,
            max_response_body_bytes: 10 * 1024 * 1024,
            max_request_body_bytes: 8 * 1024 * 1024,
            leaf_cache_capacity: 256,
            js_mem_limit_bytes: 8 * 1024 * 1024,
            js_stack_limit_bytes: 256 * 1024,
            js_timeout_ms: 1500,
            js_max_idle_vms: 2,
            js_idle_ttl_secs: 30,
            jq_timeout_ms: 250,
            jq_max_nesting: 64,
            jq_max_workers: 2,
            capture_auto_off_secs: 900,
            capture_max_entries: 50,
            capture_max_preview_bytes: 16 * 1024,
            subreq_max_bytes: 512 * 1024,
            subreq_max_concurrent: 2,
            subreq_timeout_ms: 5000,
            subreq_allow_private: false,
            pinning_bypass_enabled: true,
        }
    }

    /// Tightened `ios-low-mem` defaults aligned with the ~50 MiB Jetsam ceiling.
    #[must_use]
    pub const fn ios_low_mem() -> Self {
        Self {
            enabled: false,
            max_response_body_bytes: 1536 * 1024, // 1.5 MiB
            max_request_body_bytes: 1024 * 1024,  // 1 MiB
            leaf_cache_capacity: 64,
            js_mem_limit_bytes: 3 * 1024 * 1024,
            js_stack_limit_bytes: 128 * 1024,
            js_timeout_ms: 1000,
            js_max_idle_vms: 1,
            js_idle_ttl_secs: 10,
            jq_timeout_ms: 150,
            jq_max_nesting: 48,
            jq_max_workers: 1,
            capture_auto_off_secs: 900,
            capture_max_entries: 16,
            capture_max_preview_bytes: 16 * 1024,
            subreq_max_bytes: 512 * 1024,
            subreq_max_concurrent: 2,
            subreq_timeout_ms: 5000,
            subreq_allow_private: false,
            pinning_bypass_enabled: true,
        }
    }
}
