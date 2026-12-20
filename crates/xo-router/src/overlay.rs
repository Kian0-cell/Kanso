//! Draft What-If overlay trial evaluator that never mutates the underlying `mmap`.

use serde::{Deserialize, Serialize};
use xo_core::{XoBuiltinAction, XoRuleMatcher};

use crate::context::{XoEvalDecision, XoPacketContext, XoRuleTargetResolved};
use crate::evaluator::evaluate;
use crate::mmap_store::XoCompiledRules;
use crate::oracle::XoDnsOracle;
use crate::trace::XoTraceSink;

/// Lightweight draft rule prepended during What-If simulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoOverlayRule {
    /// Normalized matcher AST.
    pub matcher: XoRuleMatcher,
    /// Target action label (builtin mapped directly; custom mapped to `NamedTarget`).
    pub target_label: String,
    /// Optional `no-resolve` flag.
    pub no_resolve: bool,
}

/// Comparison output of a What-If simulation (`Before -> After`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoWhatIfResult {
    /// Decision produced strictly by the unmodified `mmap` rules.
    pub before: XoEvalDecision,
    /// Decision after applying draft overlay rules on top.
    pub after: XoEvalDecision,
    /// Whether the target decision changed.
    pub changed: bool,
}

/// Run `evaluate()` before and after testing `overlays` without touching `rules`.
pub fn evaluate_with_overlay<D: XoDnsOracle, T: XoTraceSink>(
    rules: &XoCompiledRules,
    overlays: &[XoOverlayRule],
    ctx: &XoPacketContext,
    dns: &mut D,
    trace: &mut T,
) -> XoWhatIfResult {
    let before = evaluate(rules, ctx, dns, trace);

    let mut overlay_hit: Option<XoRuleTargetResolved> = None;
    for ov in overlays {
        if matches_overlay_rule(&ov.matcher, ctx) {
            let resolved = match XoBuiltinAction::parse_action(&ov.target_label) {
                Some(action) => XoRuleTargetResolved::Builtin {
                    target_id: u32::MAX - 1,
                    action,
                },
                None => XoRuleTargetResolved::NamedTarget {
                    target_id: u32::MAX - 1,
                    label_hash: [0u8; 8],
                },
            };
            overlay_hit = Some(resolved);
            break;
        }
    }

    let after = match overlay_hit {
        Some(target) => XoEvalDecision {
            compile_gen: before.compile_gen,
            matched_rule_id: None,
            target,
            dns_resolved_ips: before.dns_resolved_ips.clone(),
            dns_queries: before.dns_queries,
            skipped_reasons: before.skipped_reasons.clone(),
            from_overlay: true,
        },
        None => before.clone(),
    };

    let changed = before.target != after.target || before.from_overlay != after.from_overlay;
    XoWhatIfResult {
        before,
        after,
        changed,
    }
}

fn matches_overlay_rule(matcher: &XoRuleMatcher, ctx: &XoPacketContext) -> bool {
    match matcher {
        XoRuleMatcher::Domain { value } => ctx
            .host
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(value)),
        XoRuleMatcher::DomainSuffix { value } => ctx.host.as_deref().is_some_and(|h| {
            let hl = h.to_ascii_lowercase();
            let vl = value.to_ascii_lowercase();
            hl == vl || hl.ends_with(&format!(".{vl}"))
        }),
        XoRuleMatcher::DomainKeyword { value } => ctx.host.as_deref().is_some_and(|h| {
            h.to_ascii_lowercase()
                .contains(&value.to_ascii_lowercase())
        }),
        XoRuleMatcher::IpCidr { net } => ctx.dst_ip.is_some_and(|ip| net.contains(&ip)),
        XoRuleMatcher::DstPort { ports } => {
            ports.iter().any(|&(s, e)| ctx.dst_port >= s && ctx.dst_port <= e)
        }
        XoRuleMatcher::Network { network } => ctx.network.eq_ignore_ascii_case(network),
        XoRuleMatcher::Final => true,
        _ => false,
    }
}
