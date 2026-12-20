//! Direct in-process rule simulator calling `xo_router::evaluate()` and What-If
//! draft overlay comparison without starting a VPN tunnel.

use std::path::Path;

use xo_core::XoError;
use xo_router::{
    XoCompiledRules, XoNoopTraceSink, XoOverlayRule, XoPacketContext, XoSkipDnsOracle,
    XoWhatIfResult, evaluate_with_overlay,
};

/// Simulate routing `ctx` against `runtime_bin` with optional draft overlay rules.
pub fn simulate_with_overlay(
    runtime_bin: &Path,
    ctx: &XoPacketContext,
    overlays: &[XoOverlayRule],
) -> Result<XoWhatIfResult, XoError> {
    let rules = XoCompiledRules::from_path(runtime_bin)?;
    let mut dns = XoSkipDnsOracle::default();
    let mut trace = XoNoopTraceSink;
    Ok(evaluate_with_overlay(&rules, overlays, ctx, &mut dns, &mut trace))
}
