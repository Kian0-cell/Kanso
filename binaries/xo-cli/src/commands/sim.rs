//! `xo-cli sim <runtime-bin> ...`

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use xo_core::{XoError, XoPlatform};
use xo_dns::{XoDnsConfig, XoDnsResolver, XoLiveDnsOracle};
use xo_router::{
    XoCacheDnsOracle, XoCompiledRules, XoEvalDecision, XoOverlayRule, XoPacketContext,
    XoRecordingTraceSink, XoRuleTargetResolved, XoSkipDnsOracle, XoWhatIfResult, evaluate,
    evaluate_with_overlay,
};
use xo_sub::{XoMetaDb, parse_rule_line};

#[derive(Debug, Clone, Copy)]
pub enum DnsMode {
    Skip,
    Cache,
    Live,
}

#[derive(Debug)]
pub struct SimArgs {
    pub runtime_bin: PathBuf,
    pub meta_db: Option<PathBuf>,
    pub host: String,
    pub ip: Option<String>,
    pub port: u16,
    pub proto: String,
    pub platform: XoPlatform,
    pub process: Option<String>,
    pub ua: Option<String>,
    pub url: Option<String>,
    pub dns_mode: DnsMode,
    pub overlay_rules: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SimOutput {
    ok: bool,
    decision: XoEvalDecision,
    resolved_target_label: Option<String>,
    matched_rule_raw: Option<String>,
    what_if: Option<XoWhatIfResult>,
    skipped_events: usize,
    trace_event_count: usize,
}

pub fn run(args: SimArgs, json_out: bool) -> Result<(), XoError> {
    let rules = XoCompiledRules::from_path(&args.runtime_bin)?;
    let dst_ip = match args.ip {
        Some(raw) => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| XoError::RuleParse(format!("invalid --ip: {raw}")))?,
        ),
        None => None,
    };
    let ctx = XoPacketContext {
        host: Some(args.host.trim().trim_end_matches('.').to_ascii_lowercase()),
        dst_ip,
        dst_port: args.port,
        src_ip: None,
        src_port: None,
        network: args.proto,
        protocol: None,
        platform: args.platform,
        process_name: args.process,
        process_path: None,
        user_agent: args.ua,
        url: args.url,
    };

    let mut overlays = Vec::with_capacity(args.overlay_rules.len());
    for line in &args.overlay_rules {
        let parsed = parse_rule_line(line)?;
        overlays.push(XoOverlayRule {
            matcher: parsed.matcher,
            target_label: parsed.target,
            no_resolve: parsed.modifiers.no_resolve,
        });
    }

    let mut trace = XoRecordingTraceSink::default();
    let (decision, what_if) = match args.dns_mode {
        DnsMode::Skip => {
            let mut oracle = XoSkipDnsOracle::default();
            run_eval(&rules, &overlays, &ctx, &mut oracle, &mut trace)
        }
        DnsMode::Cache => {
            let mut oracle = XoCacheDnsOracle::default();
            run_eval(&rules, &overlays, &ctx, &mut oracle, &mut trace)
        }
        DnsMode::Live => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| XoError::Io(format!("tokio runtime: {e}")))?;
            let resolver = Arc::new(XoDnsResolver::new(XoDnsConfig::default())?);
            let mut oracle = XoLiveDnsOracle::new(resolver, rt.handle().clone());
            run_eval(&rules, &overlays, &ctx, &mut oracle, &mut trace)
        }
    };

    let mut resolved_target_label = match decision.target {
        XoRuleTargetResolved::Builtin { action, .. } => Some(action.as_label().to_owned()),
        XoRuleTargetResolved::NamedTarget { .. } => None,
    };
    let mut matched_rule_raw = None;

    if let Some(meta_path) = &args.meta_db {
        let db = XoMetaDb::open(meta_path)?;
        let tid = match decision.target {
            XoRuleTargetResolved::Builtin { target_id, .. }
            | XoRuleTargetResolved::NamedTarget { target_id, .. } => target_id,
        };
        if let Some(lbl) = db.lookup_target_label(decision.compile_gen, tid)? {
            resolved_target_label = Some(lbl);
        }
        if let Some(rid) = decision.matched_rule_id
            && let Some(row) = db.lookup_rule(decision.compile_gen, rid)?
        {
            matched_rule_raw = Some(row.raw_text);
        }
    }

    let out = SimOutput {
        ok: true,
        decision,
        resolved_target_label,
        matched_rule_raw,
        what_if,
        skipped_events: trace.skipped_total,
        trace_event_count: trace.events.len(),
    };

    if json_out {
        let s = serde_json::to_string_pretty(&out)
            .map_err(|e| XoError::Io(format!("json encode: {e}")))?;
        println!("{s}");
    } else {
        println!(
            "SIM gen={} rule_id={:?} target={} dns_queries={} skipped={:?}",
            out.decision.compile_gen,
            out.decision.matched_rule_id,
            out.resolved_target_label.as_deref().unwrap_or("<named>"),
            out.decision.dns_queries,
            out.decision.skipped_reasons
        );
        if let Some(raw) = &out.matched_rule_raw {
            println!("  rule: {raw}");
        }
        if let Some(wf) = &out.what_if {
            println!("  what-if changed={} from_overlay={}", wf.changed, wf.after.from_overlay);
        }
    }
    Ok(())
}

fn run_eval<D: xo_router::XoDnsOracle>(
    rules: &XoCompiledRules,
    overlays: &[XoOverlayRule],
    ctx: &XoPacketContext,
    oracle: &mut D,
    trace: &mut XoRecordingTraceSink,
) -> (XoEvalDecision, Option<XoWhatIfResult>) {
    if overlays.is_empty() {
        (evaluate(rules, ctx, oracle, trace), None)
    } else {
        let wf = evaluate_with_overlay(rules, overlays, ctx, oracle, trace);
        (wf.after.clone(), Some(wf))
    }
}
