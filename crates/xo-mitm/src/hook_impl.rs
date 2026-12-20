//! `xo-proto::XoHttpHook` adapter integrating `xo-mitm` with `XoEngine` and `xo-ffi` Watchdog.

use std::sync::{Arc, RwLock};

use xo_proto::XoHttpHook;

use crate::capture::XoCaptureController;
use crate::config::XoMitmConfig;
use crate::js_sandbox::{XoJsLimits, XoJsVmPool, XoMemoryScriptStore};
use crate::leaf_cache::XoLeafCertCache;
use crate::pinning::matches_mitm_host;
use crate::store::XoModuleStore;

/// Shared MITM hook implementing `xo_proto::XoHttpHook` with atomic module reload
/// and memory-pressure eviction (`trim_and_evict_vms()`).
pub struct XoMitmHttpHook {
    cfg: RwLock<XoMitmConfig>,
    store: RwLock<Option<Arc<XoModuleStore>>>,
    leaf_cache: RwLock<Option<Arc<XoLeafCertCache>>>,
    js_pool: Arc<XoJsVmPool>,
    script_store: Arc<XoMemoryScriptStore>,
    capture: Arc<XoCaptureController>,
}

impl XoMitmHttpHook {
    /// Construct a new hook (disabled until `XoModuleStore` + `XoRootCa` are mounted).
    #[must_use]
    pub fn new(cfg: XoMitmConfig) -> Self {
        let js_limits = if cfg!(feature = "ios-low-mem") {
            XoJsLimits::ios_low_mem()
        } else {
            XoJsLimits::desktop()
        };
        let capture = Arc::new(XoCaptureController::new(
            cfg.capture_auto_off_secs,
            cfg.capture_max_entries,
            cfg.capture_max_preview_bytes,
        ));
        Self {
            cfg: RwLock::new(cfg),
            store: RwLock::new(None),
            leaf_cache: RwLock::new(None),
            js_pool: Arc::new(XoJsVmPool::new(js_limits)),
            script_store: Arc::new(XoMemoryScriptStore::default()),
            capture,
        }
    }

    /// Atomically install a newly verified `XOMOD1` bundle and drop idle JS VMs.
    pub fn swap_module_store(&self, next: Option<Arc<XoModuleStore>>) {
        if let Ok(mut g) = self.store.write() {
            *g = next;
        }
        self.js_pool.trim_and_evict_vms();
    }

    /// Mount or replace the dynamic leaf certificate cache.
    pub fn set_leaf_cache(&self, cache: Option<Arc<XoLeafCertCache>>) {
        if let Ok(mut g) = self.leaf_cache.write() {
            *g = cache;
        }
    }

    /// Enable or disable selective MITM interception.
    pub fn set_enabled(&self, enabled: bool) {
        if let Ok(mut g) = self.cfg.write() {
            g.enabled = enabled;
        }
    }

    /// Memory-pressure callback invoked by `xo-ffi` Watchdog on `Warn` / `Critical`.
    pub fn trim_and_evict_vms(&self) {
        self.js_pool.trim_and_evict_vms();
        if let Ok(g) = self.leaf_cache.read()
            && let Some(ref cache) = *g
        {
            cache.evict_pressure();
        }
    }

    /// Access the default-off 15-minute capture controller.
    #[must_use]
    pub fn capture(&self) -> &Arc<XoCaptureController> {
        &self.capture
    }

    /// Access the lazy QuickJS VM pool.
    #[must_use]
    pub fn js_pool(&self) -> &Arc<XoJsVmPool> {
        &self.js_pool
    }

    /// Access the bounded in-memory script KV store.
    #[must_use]
    pub fn script_store(&self) -> &Arc<XoMemoryScriptStore> {
        &self.script_store
    }

    /// Snapshot current MITM configuration.
    #[must_use]
    pub fn config_snapshot(&self) -> XoMitmConfig {
        self.cfg.read().map(|g| g.clone()).unwrap_or_default()
    }
}

impl XoHttpHook for XoMitmHttpHook {
    fn should_intercept(&self, host: &str, _port: u16) -> bool {
        let Ok(cfg) = self.cfg.read() else {
            return false;
        };
        if !cfg.enabled {
            return false;
        }
        let has_ca = self
            .leaf_cache
            .read()
            .ok()
            .is_some_and(|g| g.is_some());
        if !has_ca {
            return false;
        }
        let Ok(store_guard) = self.store.read() else {
            return false;
        };
        let Some(ref store) = *store_guard else {
            return false;
        };
        matches_mitm_host(
            host,
            &store.hosts.includes,
            &store.hosts.excludes,
            cfg.pinning_bypass_enabled,
        )
    }
}
