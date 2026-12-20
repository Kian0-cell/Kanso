//! Lazy-created, idle-evicting QuickJS-NG VM pool (`Zero idle VM when unused`).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use xo_core::XoError;

use crate::js_sandbox::limits::XoJsLimits;
use crate::js_sandbox::persist::XoScriptStore;
use crate::js_sandbox::runtime::{XoJsScriptInput, XoJsScriptOutput, XoJsVm};
use crate::store::XoStoredDialect;

struct IdleSlot {
    vm: XoJsVm,
    last_used: Instant,
}

/// Bounded lazy VM pool supporting instant `trim_and_evict_vms()` under memory pressure.
pub struct XoJsVmPool {
    limits: XoJsLimits,
    idle: Mutex<Vec<IdleSlot>>,
}

impl XoJsVmPool {
    /// Create an empty pool (zero VMs allocated until a script actually matches).
    #[must_use]
    pub fn new(limits: XoJsLimits) -> Self {
        Self {
            limits,
            idle: Mutex::new(Vec::new()),
        }
    }

    /// Number of currently parked idle VMs.
    #[must_use]
    pub fn idle_count(&self) -> usize {
        self.idle.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Destroy all idle VMs immediately (called by `xo-ffi` Watchdog on `Warn`/`Critical`).
    pub fn trim_and_evict_vms(&self) {
        if let Ok(mut g) = self.idle.lock() {
            g.clear();
        }
    }

    /// Evict idle VMs older than `idle_ttl_secs`.
    pub fn reap_expired(&self) {
        let ttl = Duration::from_secs(self.limits.idle_ttl_secs);
        let now = Instant::now();
        if let Ok(mut g) = self.idle.lock() {
            g.retain(|slot| now.duration_since(slot.last_used) < ttl);
        }
    }

    /// Borrow or lazily create a VM, run `source`, then park (up to `max_idle_vms`) or drop.
    pub fn execute_source(
        &self,
        dialect: XoStoredDialect,
        namespace: &str,
        source: &str,
        input: &XoJsScriptInput,
        store: &dyn XoScriptStore,
    ) -> Result<XoJsScriptOutput, XoError> {
        let vm = {
            let popped = self.idle.lock().ok().and_then(|mut g| g.pop());
            match popped {
                Some(slot) => slot.vm,
                None => XoJsVm::new(self.limits)?,
            }
        };

        let res = vm.execute_source(dialect, namespace, source, input, store);
        if res.is_ok()
            && self.limits.max_idle_vms > 0
            && let Ok(mut g) = self.idle.lock()
            && g.len() < self.limits.max_idle_vms
        {
            g.push(IdleSlot {
                vm,
                last_used: Instant::now(),
            });
        }
        res
    }
}
