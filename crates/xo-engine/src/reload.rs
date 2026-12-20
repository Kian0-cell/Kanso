//! Lock-free atomic snapshot hot-reload via `ArcSwap` with `KeepExisting` / `CloseMatching`.

use std::sync::Arc;

use arc_swap::ArcSwap;
use xo_core::XoError;

use crate::snapshot::XoRuntimeSnapshot;

/// Policy controlling in-flight connections during atomic hot-reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XoReloadClosePolicy {
    /// Default: existing connections continue on their old `Arc<XoRuntimeSnapshot>` until EOF.
    #[default]
    KeepExisting,
    /// Cancel active connections belonging to the superseded generation immediately.
    CloseMatching,
}

/// Validate strictly monotonic `compile_gen` and atomically swap `ArcSwap<XoRuntimeSnapshot>`.
///
/// On rejection, returns `Err(XoError::ReloadRejected)` leaving the active snapshot untouched.
pub fn reload_snapshot(
    slot: &ArcSwap<XoRuntimeSnapshot>,
    next: Arc<XoRuntimeSnapshot>,
    close_policy: XoReloadClosePolicy,
) -> Result<Arc<XoRuntimeSnapshot>, XoError> {
    let current = slot.load_full();
    if next.compile_gen <= current.compile_gen {
        return Err(XoError::ReloadRejected(format!(
            "new compile_gen {} must be greater than active {}",
            next.compile_gen, current.compile_gen
        )));
    }
    if next.rules.compile_gen() != next.compile_gen {
        return Err(XoError::ReloadRejected(format!(
            "snapshot compile_gen {} mismatches XORULE header {}",
            next.compile_gen,
            next.rules.compile_gen()
        )));
    }

    let previous = slot.swap(next);
    if close_policy == XoReloadClosePolicy::CloseMatching {
        previous.generation_cancel.cancel();
    }
    Ok(previous)
}
