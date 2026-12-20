//! The single canonical pure rule evaluator (`evaluate()`).
//!
//! Guarantees:
//! - Pure domain segments never invoke DNS.
//! - `no-resolve` IP segments never invoke DNS.
//! - Non-`no-resolve` IP segments trigger DNS at most **once** per request and reuse the result.
//! - Platform (`DesktopOnly`) and HTTP (`MitmOrPlainHttp`) visibility checks emit explicit skip reasons.
//! - Runtime `SUB-RULE` recursion is strictly capped by `SUB_RULE_MAX_DEPTH`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use regex_lite::Regex;
use xo_core::{SUB_RULE_MAX_DEPTH, XoBuiltinAction, XoPlatform, XoVisibilityScope};

use crate::buckets::match_port_ranges;
use crate::context::{XoEvalDecision, XoPacketContext, XoRuleTargetResolved, XoSkipReason};
use crate::mmap_store::{CompiledSegmentData, XoCompiledRules};
use crate::oracle::XoDnsOracle;
use crate::trace::{XoTraceEvent, XoTraceSink};

struct EvalState<'a, D, T> {
    rules: &'a XoCompiledRules,
    ctx: &'a XoPacketContext,
    dns: &'a mut D,
    trace: &'a mut T,
    resolved_ips: Option<Result<Vec<IpAddr>, ()>>,
    dns_queries: usize,
    skipped_reasons: Vec<XoSkipReason>,
}

impl<'a, D: XoDnsOracle, T: XoTraceSink> EvalState<'a, D, T> {
    fn push_skip(&mut self, seg_idx: u32, reason: XoSkipReason, depth: u8) {
        if !self.skipped_reasons.contains(&reason) {
            self.skipped_reasons.push(reason);
        }
        self.trace.record(XoTraceEvent::Skipped {
            seg_idx,
            reason,
            depth,
        });
    }

    fn candidate_ips(&mut self, no_resolve: bool, seg_idx: u32, depth: u8) -> Option<Vec<IpAddr>> {
        if let Some(ip) = self.ctx.dst_ip {
            return Some(vec![ip]);
        }
        if no_resolve {
            self.push_skip(seg_idx, XoSkipReason::NoResolveSkipped, depth);
            return None;
        }
        if let Some(cached) = &self.resolved_ips {
            return match cached {
                Ok(ips) => Some(ips.clone()),
                Err(()) => {
                    self.push_skip(seg_idx, XoSkipReason::DnsFailed, depth);
                    None
                }
            };
        }
        let host = self.ctx.host.as_deref()?;
        // Avoid calling DNS when host is already an IP literal.
        if let Ok(ip) = host.parse::<IpAddr>() {
            let ips = vec![ip];
            self.resolved_ips = Some(Ok(ips.clone()));
            return Some(ips);
        }

        self.dns_queries = self.dns_queries.saturating_add(1);
        match self.dns.resolve_ips(host) {
            Ok(ips) => {
                self.trace.record(XoTraceEvent::DnsLookup {
                    resolved_count: ips.len(),
                    depth,
                });
                self.resolved_ips = Some(Ok(ips.clone()));
                Some(ips)
            }
            Err(_) => {
                self.resolved_ips = Some(Err(()));
                self.push_skip(seg_idx, XoSkipReason::DnsFailed, depth);
                None
            }
        }
    }

    fn check_visibility(&mut self, seg_idx: u32, vis: XoVisibilityScope, depth: u8) -> bool {
        match vis {
            XoVisibilityScope::Always => true,
            XoVisibilityScope::DesktopOnly => {
                if self.ctx.platform == XoPlatform::Ios
                    || (self.ctx.process_name.is_none() && self.ctx.process_path.is_none())
                {
                    self.push_skip(seg_idx, XoSkipReason::UnsupportedPlatform, depth);
                    false
                } else {
                    true
                }
            }
            XoVisibilityScope::MitmOrPlainHttp => {
                if self.ctx.user_agent.is_none() && self.ctx.url.is_none() {
                    self.push_skip(seg_idx, XoSkipReason::RequiresHttpOrMitm, depth);
                    false
                } else {
                    true
                }
            }
        }
    }

    fn eval_range(&mut self, start: usize, count: usize, depth: u8) -> Option<(u32, u32)> {
        let end = start.saturating_add(count);
        for seg_idx in start..end {
            let Some(seg) = self.rules.segment(seg_idx) else {
                break;
            };
            let seg_idx_u32 = seg_idx as u32;
            self.trace.record(XoTraceEvent::SegmentEntered {
                seg_idx: seg_idx_u32,
                seg_kind: seg.seg_kind,
                depth,
            });

            if !self.check_visibility(seg_idx_u32, seg.visibility, depth) {
                continue;
            }

            match &seg.data {
                CompiledSegmentData::Fst(bucket) => {
                    if let Some(host) = self.ctx.host.as_deref()
                        && let Some(rid) = bucket.lookup(host)
                    {
                        self.trace.record(XoTraceEvent::Matched {
                            rule_id: rid,
                            target_id: seg.target_id,
                            depth,
                        });
                        return Some((rid, seg.target_id));
                    }
                }
                CompiledSegmentData::Keyword(bucket) => {
                    if let Some(host) = self.ctx.host.as_deref()
                        && let Some(rid) = bucket.lookup(host)
                    {
                        self.trace.record(XoTraceEvent::Matched {
                            rule_id: rid,
                            target_id: seg.target_id,
                            depth,
                        });
                        return Some((rid, seg.target_id));
                    }
                }
                CompiledSegmentData::Cidr(bucket) => {
                    let Some(ips) = self.candidate_ips(seg.no_resolve, seg_idx_u32, depth) else {
                        continue;
                    };
                    let mut best: Option<u32> = None;
                    for ip in ips {
                        if let Some(rid) = bucket.lookup(ip) {
                            best = Some(match best {
                                Some(cur) => cur.min(rid),
                                None => rid,
                            });
                        }
                    }
                    if let Some(rid) = best {
                        self.trace.record(XoTraceEvent::Matched {
                            rule_id: rid,
                            target_id: seg.target_id,
                            depth,
                        });
                        return Some((rid, seg.target_id));
                    }
                }
                CompiledSegmentData::Regex(bucket) => {
                    if let Some(host) = self.ctx.host.as_deref() {
                        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
                        if bucket.is_match(&norm) {
                            self.trace.record(XoTraceEvent::Matched {
                                rule_id: seg.min_rule_id,
                                target_id: seg.target_id,
                                depth,
                            });
                            return Some((seg.min_rule_id, seg.target_id));
                        }
                    }
                }
                CompiledSegmentData::Ast { root_idx } => {
                    if let Some(node) = self.rules.flat_ast().get(*root_idx) {
                        // SUB-RULE call delegates directly into the target block.
                        if node.opcode == 18 {
                            let sr_id = node.a;
                            if (depth as usize) >= SUB_RULE_MAX_DEPTH {
                                self.trace.record(XoTraceEvent::SubRuleDepthLimit {
                                    sub_rule_id: sr_id,
                                    depth,
                                });
                                continue;
                            }
                            if let Some((sr_start, sr_count)) = self.rules.sub_rule_range(sr_id) {
                                self.trace.record(XoTraceEvent::SubRuleEnter {
                                    sub_rule_id: sr_id,
                                    depth: depth.saturating_add(1),
                                });
                                if let Some(hit) =
                                    self.eval_range(sr_start, sr_count, depth.saturating_add(1))
                                {
                                    return Some(hit);
                                }
                            }
                            continue;
                        }
                    }

                    if self.eval_ast(*root_idx, seg.no_resolve, seg_idx_u32, depth) {
                        self.trace.record(XoTraceEvent::Matched {
                            rule_id: seg.min_rule_id,
                            target_id: seg.target_id,
                            depth,
                        });
                        return Some((seg.min_rule_id, seg.target_id));
                    }
                }
            }
        }
        None
    }

    fn eval_ast(&mut self, node_idx: u32, no_resolve: bool, seg_idx: u32, depth: u8) -> bool {
        let Some(node) = self.rules.flat_ast().get(node_idx) else {
            return false;
        };
        let pool = self.rules.pattern_pool();
        let slice_str = |off: u32, len: u32| -> Option<&str> {
            let s = off as usize;
            let e = s.checked_add(len as usize)?;
            let b = pool.get(s..e)?;
            std::str::from_utf8(b).ok()
        };

        match node.opcode {
            // DomainWildcard / DomainSetWildcard / DomainRegex
            1..=3 => {
                let (Some(host), Some(pat)) =
                    (self.ctx.host.as_deref(), slice_str(node.a, node.b))
                else {
                    return false;
                };
                Regex::new(pat).is_ok_and(|re| re.is_match(host))
            }
            // GeoIp
            4 => {
                if !self.rules.geo().has_geoip() {
                    self.push_skip(seg_idx, XoSkipReason::GeoDbNotLoaded, depth);
                    return false;
                }
                let Some(country) = slice_str(node.a, node.b) else {
                    return false;
                };
                let Some(ips) = self.candidate_ips(no_resolve, seg_idx, depth) else {
                    return false;
                };
                ips.into_iter().any(|ip| {
                    self.rules
                        .geo()
                        .lookup_country(ip)
                        .is_some_and(|c| c.eq_ignore_ascii_case(country))
                })
            }
            // IpAsn
            5 => {
                if !self.rules.geo().has_asn() {
                    self.push_skip(seg_idx, XoSkipReason::GeoDbNotLoaded, depth);
                    return false;
                }
                let Some(ips) = self.candidate_ips(no_resolve, seg_idx, depth) else {
                    return false;
                };
                ips.into_iter()
                    .any(|ip| self.rules.geo().lookup_asn(ip) == Some(node.a))
            }
            // DstPort
            6 => match_port_ranges(pool, node.a, node.b, self.ctx.dst_port),
            // SrcPort
            7 => self
                .ctx
                .src_port
                .is_some_and(|sp| match_port_ranges(pool, node.a, node.b, sp)),
            // SrcIpCidr
            8 => {
                let Some(src_ip) = self.ctx.src_ip else {
                    return false;
                };
                match_encoded_cidr(pool, node.a, node.flags, src_ip)
            }
            // Network
            9 => match node.a {
                1 => self.ctx.network.eq_ignore_ascii_case("tcp"),
                2 => self.ctx.network.eq_ignore_ascii_case("udp"),
                _ => false,
            },
            // Protocol
            10 => slice_str(node.a, node.b).is_some_and(|p| {
                self.ctx
                    .protocol
                    .as_deref()
                    .is_some_and(|cp| cp.eq_ignore_ascii_case(p))
            }),
            // ProcessName
            11 => slice_str(node.a, node.b).is_some_and(|name| {
                self.ctx
                    .process_name
                    .as_deref()
                    .is_some_and(|cp| cp.eq_ignore_ascii_case(name))
            }),
            // ProcessPath
            12 => slice_str(node.a, node.b).is_some_and(|path| {
                self.ctx
                    .process_path
                    .as_deref()
                    .is_some_and(|cp| cp.eq_ignore_ascii_case(path))
            }),
            // UserAgent
            13 => slice_str(node.a, node.b).is_some_and(|pat| {
                self.ctx.user_agent.as_deref().is_some_and(|ua| {
                    ua.to_ascii_lowercase().contains(&pat.to_ascii_lowercase())
                })
            }),
            // UrlRegex
            14 => {
                let (Some(url), Some(pat)) = (self.ctx.url.as_deref(), slice_str(node.a, node.b))
                else {
                    return false;
                };
                Regex::new(pat).is_ok_and(|re| re.is_match(url))
            }
            // AND
            15 => {
                let base = node.a as usize;
                for i in 0..(node.b as usize) {
                    let Some(off) = i.checked_mul(4).and_then(|d| base.checked_add(d)) else {
                        return false;
                    };
                    let Some(cid) = crate::format::read_u32_le(pool, off) else {
                        return false;
                    };
                    if !self.eval_ast(cid, no_resolve, seg_idx, depth) {
                        return false;
                    }
                }
                true
            }
            // OR
            16 => {
                let base = node.a as usize;
                for i in 0..(node.b as usize) {
                    let Some(off) = i.checked_mul(4).and_then(|d| base.checked_add(d)) else {
                        return false;
                    };
                    let Some(cid) = crate::format::read_u32_le(pool, off) else {
                        return false;
                    };
                    if self.eval_ast(cid, no_resolve, seg_idx, depth) {
                        return true;
                    }
                }
                false
            }
            // NOT
            17 => !self.eval_ast(node.a, no_resolve, seg_idx, depth),
            // FINAL
            19 => true,
            // Inline Domain / DomainSuffix / DomainKeyword / IpCidr inside logical expressions
            20 => slice_str(node.a, node.b).is_some_and(|d| {
                self.ctx
                    .host
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(d))
            }),
            21 => slice_str(node.a, node.b).is_some_and(|suf| {
                self.ctx.host.as_deref().is_some_and(|h| {
                    let hl = h.to_ascii_lowercase();
                    hl == suf || hl.ends_with(&format!(".{suf}"))
                })
            }),
            22 => slice_str(node.a, node.b).is_some_and(|kw| {
                self.ctx
                    .host
                    .as_deref()
                    .is_some_and(|h| h.to_ascii_lowercase().contains(kw))
            }),
            23 => {
                let Some(ips) = self.candidate_ips(no_resolve, seg_idx, depth) else {
                    return false;
                };
                ips.into_iter()
                    .any(|ip| match_encoded_cidr(pool, node.a, node.flags, ip))
            }
            _ => false,
        }
    }
}

fn match_encoded_cidr(pool: &[u8], off: u32, is_v6: u8, ip: IpAddr) -> bool {
    let base = off as usize;
    match (is_v6, ip) {
        (0, IpAddr::V4(v4)) => {
            let Some(end) = base.checked_add(5) else {
                return false;
            };
            let Some(slice) = pool.get(base..end) else {
                return false;
            };
            let net_addr = Ipv4Addr::new(
                slice.first().copied().unwrap_or(0),
                slice.get(1).copied().unwrap_or(0),
                slice.get(2).copied().unwrap_or(0),
                slice.get(3).copied().unwrap_or(0),
            );
            let plen = slice.get(4).copied().unwrap_or(32);
            Ipv4Net::new(net_addr, plen).is_ok_and(|n| n.contains(&v4))
        }
        (1, IpAddr::V6(v6)) => {
            let Some(end) = base.checked_add(17) else {
                return false;
            };
            let Some(slice) = pool.get(base..end) else {
                return false;
            };
            let Some(addr_bytes) = slice.get(..16) else {
                return false;
            };
            let mut arr = [0u8; 16];
            arr.copy_from_slice(addr_bytes);
            let plen = slice.get(16).copied().unwrap_or(128);
            Ipv6Net::new(Ipv6Addr::from(arr), plen).is_ok_and(|n| n.contains(&v6))
        }
        _ => false,
    }
}

/// Evaluate `ctx` against immutable `rules` using `dns` lazily and emitting trace events to `trace`.
///
/// This is the **single canonical rule evaluator** shared by traffic forwarding and `xo-cli sim`.
pub fn evaluate<D: XoDnsOracle, T: XoTraceSink>(
    rules: &XoCompiledRules,
    ctx: &XoPacketContext,
    dns: &mut D,
    trace: &mut T,
) -> XoEvalDecision {
    let mut state = EvalState {
        rules,
        ctx,
        dns,
        trace,
        resolved_ips: None,
        dns_queries: 0,
        skipped_reasons: Vec::new(),
    };

    let (start, count) = rules.top_level_range();
    let hit = state.eval_range(start, count, 0);
    let dns_resolved_ips = state
        .resolved_ips
        .and_then(Result::ok)
        .unwrap_or_default();

    match hit {
        Some((rule_id, target_id)) => {
            let target = rules.target(target_id).unwrap_or(XoRuleTargetResolved::Builtin {
                target_id,
                action: XoBuiltinAction::Direct,
            });
            XoEvalDecision {
                compile_gen: rules.compile_gen(),
                matched_rule_id: Some(rule_id),
                target,
                dns_resolved_ips,
                dns_queries: state.dns_queries,
                skipped_reasons: state.skipped_reasons,
                from_overlay: false,
            }
        }
        None => XoEvalDecision {
            compile_gen: rules.compile_gen(),
            matched_rule_id: None,
            target: XoRuleTargetResolved::Builtin {
                target_id: u32::MAX,
                action: XoBuiltinAction::Direct,
            },
            dns_resolved_ips,
            dns_queries: state.dns_queries,
            skipped_reasons: state.skipped_reasons,
            from_overlay: false,
        },
    }
}
