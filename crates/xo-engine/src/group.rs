//! Proxy group selector supporting `Select`, `UrlTest`, `Fallback`, and `StickyFailClosed`.

use xo_core::{XoError, XoGroupOverrideStrategy, XoProxyGroupKind};

/// Runtime selection state for a single proxy group.
#[derive(Debug, Clone)]
pub struct XoGroupState {
    /// Group name.
    pub name: String,
    /// Selection strategy.
    pub kind: XoProxyGroupKind,
    /// Ordered candidate member labels.
    pub members: Vec<String>,
    /// Currently selected/pinned member label.
    pub selected: Option<String>,
    /// Failure handling strategy (`StickyFailClosed` refuses fallback on pin loss).
    pub override_strategy: XoGroupOverrideStrategy,
}

/// Pure selector picking the active outbound label for a group.
pub struct XoGroupSelector;

impl XoGroupSelector {
    /// Choose the effective member name from `state`.
    /// Returns `None` when `StickyFailClosed` is active and the pinned member disappeared.
    #[must_use]
    pub fn pick(state: &XoGroupState) -> Option<&str> {
        if let Some(sel) = state.selected.as_deref() {
            if state.members.iter().any(|m| m == sel) {
                return Some(sel);
            }
            if state.override_strategy == XoGroupOverrideStrategy::StickyFailClosed {
                return None;
            }
        }
        state.members.first().map(String::as_str)
    }

    /// Strict selector honoring `StickyFailClosed` against live health state:
    /// refuses to fall back to `DIRECT` or unselected members when pinned node is down.
    pub fn pick_strict(
        state: &XoGroupState,
        is_healthy: impl Fn(&str) -> bool,
    ) -> Result<&str, XoError> {
        if state.override_strategy == XoGroupOverrideStrategy::StickyFailClosed {
            if let Some(sel) = state.selected.as_deref()
                && state.members.iter().any(|m| m == sel)
                && is_healthy(sel)
            {
                return Ok(sel);
            }
            return Err(XoError::GroupFailClosed(format!(
                "sticky group '{}' pinned member unavailable (never falls back to DIRECT)",
                state.name
            )));
        }
        if let Some(sel) = state.selected.as_deref()
            && state.members.iter().any(|m| m == sel)
            && is_healthy(sel)
        {
            return Ok(sel);
        }
        state
            .members
            .iter()
            .map(String::as_str)
            .find(|m| is_healthy(m))
            .ok_or_else(|| {
                XoError::GroupFailClosed(format!("group '{}' has no healthy members", state.name))
            })
    }
}
