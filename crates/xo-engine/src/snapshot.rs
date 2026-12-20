//! Immutable runtime snapshot swapped atomically via `arc_swap::ArcSwap`.

use std::sync::Arc;

use rustc_hash::FxHashMap;
use tokio_util::sync::CancellationToken;
use xo_core::{XoBuiltinAction, XoRunMode};
use xo_dns::XoDnsResolver;
use xo_proto::{XoHttpHook, XoNoopHttpHook, XoOutbound};
use xo_router::XoCompiledRules;

use crate::group::XoGroupState;

/// Complete immutable snapshot bound to a single `compile_gen`.
///
/// Every new inbound connection calls `ArcSwap::load_full()` **once** so the
/// entire request lifecycle (route, dial, relay, X-Ray event) belongs strictly
/// to one consistent `compile_gen`.
pub struct XoRuntimeSnapshot {
    /// Monotonic compile generation number.
    pub compile_gen: u64,
    /// Active top-level routing mode (`Rule` / `Global` / `Direct`).
    pub run_mode: XoRunMode,
    /// Immutable validated `XORULE` compiled rule table.
    pub rules: Arc<XoCompiledRules>,
    /// Shared DNS & Fake-IP resolver.
    pub dns: Arc<XoDnsResolver>,
    /// Built-in action outbounds (`PROXY` default, `DIRECT`, `REJECT*`).
    pub direct: Arc<dyn XoOutbound>,
    /// Default proxy outbound used in `Global` mode or unmapped `PROXY` rules.
    pub default_proxy: Arc<dyn XoOutbound>,
    /// Reject outbound template.
    pub reject: Arc<dyn XoOutbound>,
    /// Target table index (`target_id`) -> concrete outbound connector.
    pub targets: FxHashMap<u32, Arc<dyn XoOutbound>>,
    /// Proxy group runtime state keyed by group name.
    pub groups: FxHashMap<String, XoGroupState>,
    /// Optional MITM/HTTP hook (Phase 7 extension point).
    pub http_hook: Arc<dyn XoHttpHook>,
    /// Cancellation token fired if `XoReloadClosePolicy::CloseMatching` invalidates this generation.
    pub generation_cancel: CancellationToken,
    /// Optional deferred-GC drop guard (e.g. Windows `retired_files`).
    ///
    /// **DROP ORDER INVARIANT**: MUST remain declared **after** `rules` so the
    /// underlying `Mmap` (`UnmapViewOfFile`) is always released strictly before
    /// the retired file path is queued for deletion — even when in-flight
    /// connections hold cloned `Arc<XoRuntimeSnapshot>` handles.
    pub retired_guard: Option<Box<dyn Send + Sync>>,
}

impl XoRuntimeSnapshot {
    /// Construct a minimal snapshot with default `XoNoopHttpHook`.
    #[must_use]
    pub fn new(
        compile_gen: u64,
        run_mode: XoRunMode,
        rules: Arc<XoCompiledRules>,
        dns: Arc<XoDnsResolver>,
        direct: Arc<dyn XoOutbound>,
        default_proxy: Arc<dyn XoOutbound>,
        reject: Arc<dyn XoOutbound>,
    ) -> Self {
        Self {
            compile_gen,
            run_mode,
            rules,
            dns,
            direct,
            default_proxy,
            reject,
            targets: FxHashMap::default(),
            groups: FxHashMap::default(),
            http_hook: Arc::new(XoNoopHttpHook),
            generation_cancel: CancellationToken::new(),
            retired_guard: None,
        }
    }

    /// Resolve a `XoBuiltinAction` to its concrete outbound.
    #[must_use]
    pub fn builtin_outbound(&self, action: XoBuiltinAction) -> Arc<dyn XoOutbound> {
        match action {
            XoBuiltinAction::Direct => Arc::clone(&self.direct),
            XoBuiltinAction::Proxy => Arc::clone(&self.default_proxy),
            XoBuiltinAction::Reject
            | XoBuiltinAction::RejectDrop
            | XoBuiltinAction::Reject200
            | XoBuiltinAction::RejectImg
            | XoBuiltinAction::RejectDict
            | XoBuiltinAction::RejectArray => Arc::clone(&self.reject),
        }
    }
}
