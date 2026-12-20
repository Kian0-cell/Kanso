//! Resource limits applied to every QuickJS-NG sandbox VM.

/// Hard execution quotas enforced on a single sandbox VM instance.
#[derive(Debug, Clone, Copy)]
pub struct XoJsLimits {
    pub memory_limit_bytes: usize,
    pub stack_limit_bytes: usize,
    pub timeout_ms: u64,
    pub max_idle_vms: usize,
    pub idle_ttl_secs: u64,
}

impl XoJsLimits {
    #[must_use]
    pub const fn desktop() -> Self {
        Self {
            memory_limit_bytes: 8 * 1024 * 1024,
            stack_limit_bytes: 256 * 1024,
            timeout_ms: 1500,
            max_idle_vms: 2,
            idle_ttl_secs: 30,
        }
    }

    #[must_use]
    pub const fn ios_low_mem() -> Self {
        Self {
            memory_limit_bytes: 3 * 1024 * 1024,
            stack_limit_bytes: 128 * 1024,
            timeout_ms: 1000,
            max_idle_vms: 1,
            idle_ttl_secs: 10,
        }
    }
}
