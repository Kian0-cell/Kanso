//! Tiered memory-pressure state machine (`Normal` / `Warn` / `Critical`) with
//! hysteresis and reload headroom gate protecting iOS ~50 MiB Jetsam budgets.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::abi::XoFfiPressureLevel;

/// Memory pressure thresholds configured at `xo_ffi_start`.
#[derive(Debug, Clone, Copy)]
pub struct XoMemThresholds {
    pub warn_mem_bytes: u64,
    pub critical_mem_bytes: u64,
    pub min_reload_headroom_bytes: u64,
}

impl Default for XoMemThresholds {
    fn default() -> Self {
        Self {
            warn_mem_bytes: 34 * 1024 * 1024,
            critical_mem_bytes: 39 * 1024 * 1024,
            min_reload_headroom_bytes: 10 * 1024 * 1024,
        }
    }
}

/// Thread-safe pressure evaluator with hysteresis to prevent rapid threshold flapping.
pub struct XoMemWatchdog {
    thresholds: XoMemThresholds,
    level: AtomicU32,
    last_phys: AtomicU64,
    last_avail: AtomicU64,
}

impl XoMemWatchdog {
    /// Construct a new watchdog initialized in `Normal` state.
    #[must_use]
    pub fn new(thresholds: XoMemThresholds) -> Self {
        Self {
            thresholds,
            level: AtomicU32::new(XoFfiPressureLevel::Normal as u32),
            last_phys: AtomicU64::new(0),
            last_avail: AtomicU64::new(u64::MAX),
        }
    }

    /// Update state from fresh `(phys_footprint, available_bytes)` telemetry or an
    /// explicit OS pressure notification level.
    ///
    /// Returns `(new_level, transitioned)`.
    pub fn update(
        &self,
        explicit_level: Option<XoFfiPressureLevel>,
        phys_footprint: u64,
        available_bytes: u64,
    ) -> (XoFfiPressureLevel, bool) {
        self.last_phys.store(phys_footprint, Ordering::Relaxed);
        self.last_avail.store(available_bytes, Ordering::Relaxed);

        let cur = self.level();
        let mut next = if phys_footprint >= self.thresholds.critical_mem_bytes
            || available_bytes < self.thresholds.min_reload_headroom_bytes
        {
            XoFfiPressureLevel::Critical
        } else if phys_footprint >= self.thresholds.warn_mem_bytes
            || available_bytes < self.thresholds.min_reload_headroom_bytes.saturating_add(6 * 1024 * 1024)
        {
            XoFfiPressureLevel::Warn
        } else {
            // Apply 2 MiB hysteresis before stepping down from Warn/Critical to Normal.
            let recover_below = self.thresholds.warn_mem_bytes.saturating_sub(2 * 1024 * 1024);
            if cur != XoFfiPressureLevel::Normal && phys_footprint > recover_below {
                XoFfiPressureLevel::Warn
            } else {
                XoFfiPressureLevel::Normal
            }
        };

        if let Some(exp) = explicit_level
            && (exp as u32) > (next as u32)
        {
            next = exp;
        }

        let prev_u32 = self.level.swap(next as u32, Ordering::Relaxed);
        (next, prev_u32 != next as u32)
    }

    /// Check whether loading `estimated_extra_bytes` during hot-reload stays safely
    /// within the Jetsam headroom budget.
    #[must_use]
    pub fn allow_reload(&self, estimated_extra_bytes: u64) -> bool {
        if self.level() == XoFfiPressureLevel::Critical {
            return false;
        }
        let avail = self.last_avail.load(Ordering::Relaxed);
        let needed = self
            .thresholds
            .min_reload_headroom_bytes
            .saturating_add(estimated_extra_bytes);
        avail >= needed
    }

    /// Current pressure level.
    #[must_use]
    pub fn level(&self) -> XoFfiPressureLevel {
        match self.level.load(Ordering::Relaxed) {
            1 => XoFfiPressureLevel::Warn,
            2 => XoFfiPressureLevel::Critical,
            _ => XoFfiPressureLevel::Normal,
        }
    }

    /// Last observed `phys_footprint_bytes`.
    #[must_use]
    pub fn last_phys_footprint(&self) -> u64 {
        self.last_phys.load(Ordering::Relaxed)
    }

    /// Last observed `available_bytes`.
    #[must_use]
    pub fn last_available_bytes(&self) -> u64 {
        self.last_avail.load(Ordering::Relaxed)
    }
}
