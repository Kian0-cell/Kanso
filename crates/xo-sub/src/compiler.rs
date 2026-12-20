//! Dual-artifact atomic compiler producing `xo-runtime-{gen}.bin` (`XORULE`),
//! `xo-manifest-{gen}.json`, and metadata rows for `xo-meta.db`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use daachorse::DoubleArrayAhoCorasick;
use fst::MapBuilder;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::PrefixMap;
use sha2::{Digest, Sha256};
use xo_core::bin_format::{
    XO_RUNTIME_FORMAT_VERSION, XO_RUNTIME_HEADER_LEN, XO_RUNTIME_MAGIC,
    XO_RUNTIME_SECTION_ENTRY_LEN, XoRuntimeFlags, XoSectionEntry, XoSectionKind, align_up_8,
};
use xo_core::key::{canonicalize_ipnet, canonicalize_ports, normalize_domain};
use xo_core::{
    XoBuiltinAction, XoCompileReport, XoError, XoLintIssue, XoRuleIR, XoRuleMatcher,
    XoVisibilityScope,
};

use crate::domain_set::{compile_domain_set_wildcard_to_regex, compile_wildcard_to_regex};
use crate::merge::XoMergeResult;
use crate::meta_db::XoRuleMetaRow;

/// Segment kind tags written into `SegmentsTable`.
pub const XO_SEG_FST_DOMAIN: u8 = 1;
/// Daachorse keyword automaton segment.
pub const XO_SEG_DAACHORSE_KEYWORD: u8 = 2;
/// IPv4 CIDR segment (canonical sorted + downward min `rule_id`).
pub const XO_SEG_CIDR_V4: u8 = 3;
/// IPv6 CIDR segment (canonical sorted + downward min `rule_id`).
pub const XO_SEG_CIDR_V6: u8 = 4;
/// Anchored regex segment (`regex-lite`).
pub const XO_SEG_REGEX: u8 = 5;
/// Flat `u32`-indexed AST segment.
pub const XO_SEG_FLAT_AST: u8 = 6;

/// Flat AST node opcodes shared between `xo-sub` and `xo-router`.
pub const XO_AST_DOMAIN_WILDCARD: u8 = 1;
pub const XO_AST_DOMAIN_SET_WILDCARD: u8 = 2;
pub const XO_AST_DOMAIN_REGEX: u8 = 3;
pub const XO_AST_GEOIP: u8 = 4;
pub const XO_AST_IP_ASN: u8 = 5;
pub const XO_AST_DST_PORT: u8 = 6;
pub const XO_AST_SRC_PORT: u8 = 7;
pub const XO_AST_SRC_IP_CIDR: u8 = 8;
pub const XO_AST_NETWORK: u8 = 9;
pub const XO_AST_PROTOCOL: u8 = 10;
pub const XO_AST_PROCESS_NAME: u8 = 11;
pub const XO_AST_PROCESS_PATH: u8 = 12;
pub const XO_AST_USER_AGENT: u8 = 13;
pub const XO_AST_URL_REGEX: u8 = 14;
pub const XO_AST_AND: u8 = 15;
pub const XO_AST_OR: u8 = 16;
pub const XO_AST_NOT: u8 = 17;
pub const XO_AST_SUB_RULE_CALL: u8 = 18;
pub const XO_AST_FINAL: u8 = 19;
pub const XO_AST_DOMAIN: u8 = 20;
pub const XO_AST_DOMAIN_SUFFIX: u8 = 21;
pub const XO_AST_DOMAIN_KEYWORD: u8 = 22;
pub const XO_AST_IP_CIDR: u8 = 23;

/// Fixed byte width of one `FlatAstPool` node.
pub const XO_AST_NODE_LEN: usize = 20;
/// Fixed byte width of one `SegmentsTable` entry.
pub const XO_SEGMENT_ENTRY_LEN: usize = 24;
/// Fixed byte width of one `TargetsTable` entry.
pub const XO_TARGET_ENTRY_LEN: usize = 12;

/// Compilation parameters.
#[derive(Debug, Clone)]
pub struct XoCompileOptions {
    /// Monotonic generation number embedded in filename and header.
    pub compile_gen: u64,
    /// Tag binary with `LOW_MEM` flag.
    pub low_mem: bool,
    /// Lint issues to include in the manifest report.
    pub lint_issues: Vec<XoLintIssue>,
}

/// In-memory compiled artifacts ready for atomic persistence or direct testing.
#[derive(Debug, Clone)]
pub struct XoCompiledArtifacts {
    /// Generation identifier.
    pub compile_gen: u64,
    /// Complete `XORULE` binary bytes.
    pub runtime_bytes: Vec<u8>,
    /// JSON manifest report.
    pub report: XoCompileReport,
    /// Target ID → human label table for `xo-meta.db`.
    pub target_labels: Vec<(u32, String)>,
    /// Per-rule reverse lookup metadata rows for `xo-meta.db`.
    pub rule_meta: Vec<XoRuleMetaRow>,
}

/// Paths created on disk by `write_artifacts_atomic`.
#[derive(Debug, Clone)]
pub struct XoWrittenArtifacts {
    /// Path to `xo-runtime-{gen}.bin`.
    pub runtime_path: PathBuf,
    /// Path to `xo-manifest-{gen}.json`.
    pub manifest_path: PathBuf,
}

/// Encode a domain in DNS-label-reversed order with an explicit boundary tag byte
/// (`\x01` = exact match, `\x02` = suffix match) so `google.com` suffix never
/// matches `notgoogle.com`.
#[must_use]
pub fn encode_reversed_domain_key(domain: &str, is_suffix: bool) -> Vec<u8> {
    let norm = normalize_domain(domain);
    let mut out = Vec::with_capacity(norm.len() + 2);
    for (i, label) in norm.rsplit('.').enumerate() {
        if i > 0 {
            out.push(b'.');
        }
        out.extend_from_slice(label.as_bytes());
    }
    out.push(b'.');
    out.push(if is_suffix { 0x02 } else { 0x01 });
    out
}

#[derive(Default)]
struct Pools {
    targets: Vec<(u8, u8, [u8; 8])>,
    target_map: BTreeMap<String, u32>,
    target_labels: Vec<(u32, String)>,
    fst_blob: Vec<u8>,
    daachorse_blob: Vec<u8>,
    cidr_pool: Vec<u8>,
    pattern_pool: Vec<u8>,
    flat_ast: Vec<u8>,
    segments: Vec<[u8; XO_SEGMENT_ENTRY_LEN]>,
    sub_rules: Vec<(u32, u32)>,
    sub_rule_ids: BTreeMap<String, u32>,
    fake_ip_filter: Vec<String>,
}

impl Pools {
    fn intern_target(&mut self, label: &str) -> u32 {
        if let Some(&id) = self.target_map.get(label) {
            return id;
        }
        let id = self.targets.len() as u32;
        let builtin = XoBuiltinAction::parse_action(label);
        let kind = match builtin {
            Some(XoBuiltinAction::Proxy) => 0,
            Some(XoBuiltinAction::Direct) => 1,
            Some(XoBuiltinAction::Reject) => 2,
            Some(XoBuiltinAction::RejectDrop) => 3,
            Some(XoBuiltinAction::Reject200) => 4,
            Some(XoBuiltinAction::RejectImg) => 5,
            Some(XoBuiltinAction::RejectDict) => 6,
            Some(XoBuiltinAction::RejectArray) => 7,
            None => 8,
        };
        let hash = Sha256::digest(label.as_bytes());
        let mut short_hash = [0u8; 8];
        if let Some(prefix) = hash.as_slice().get(..8) {
            short_hash.copy_from_slice(prefix);
        }
        self.targets.push((kind, 0, short_hash));
        self.target_map.insert(label.to_owned(), id);
        self.target_labels.push((id, label.to_owned()));
        id
    }

    fn push_pattern_bytes(&mut self, data: &[u8]) -> (u32, u32) {
        let off = self.pattern_pool.len() as u32;
        self.pattern_pool.extend_from_slice(data);
        (off, data.len() as u32)
    }

    fn push_ast_node(&mut self, opcode: u8, flags: u8, a: u32, b: u32, c: u32, d: u32) -> u32 {
        let idx = (self.flat_ast.len() / XO_AST_NODE_LEN) as u32;
        self.flat_ast.push(opcode);
        self.flat_ast.push(flags);
        self.flat_ast.extend_from_slice(&0u16.to_le_bytes());
        self.flat_ast.extend_from_slice(&a.to_le_bytes());
        self.flat_ast.extend_from_slice(&b.to_le_bytes());
        self.flat_ast.extend_from_slice(&c.to_le_bytes());
        self.flat_ast.extend_from_slice(&d.to_le_bytes());
        idx
    }

    #[allow(clippy::too_many_arguments)]
    fn push_segment(
        &mut self,
        seg_kind: u8,
        no_resolve: bool,
        visibility: XoVisibilityScope,
        target_id: u32,
        min_rule_id: u32,
        blob_offset: u32,
        blob_len: u32,
        aux: u32,
    ) {
        let mut entry = [0u8; XO_SEGMENT_ENTRY_LEN];
        entry[0] = seg_kind;
        entry[1] = u8::from(no_resolve);
        entry[2] = match visibility {
            XoVisibilityScope::Always => 0,
            XoVisibilityScope::DesktopOnly => 1,
            XoVisibilityScope::MitmOrPlainHttp => 2,
        };
        entry[3] = 0;
        entry[4..8].copy_from_slice(&target_id.to_le_bytes());
        entry[8..12].copy_from_slice(&min_rule_id.to_le_bytes());
        entry[12..16].copy_from_slice(&blob_offset.to_le_bytes());
        entry[16..20].copy_from_slice(&blob_len.to_le_bytes());
        entry[20..24].copy_from_slice(&aux.to_le_bytes());
        self.segments.push(entry);
    }

    fn compile_matcher_ast(&mut self, matcher: &XoRuleMatcher) -> Result<u32, XoError> {
        match matcher {
            XoRuleMatcher::Domain { value } => {
                let (off, len) = self.push_pattern_bytes(normalize_domain(value).as_bytes());
                Ok(self.push_ast_node(XO_AST_DOMAIN, 0, off, len, 0, 0))
            }
            XoRuleMatcher::DomainSuffix { value } => {
                let (off, len) = self.push_pattern_bytes(normalize_domain(value).as_bytes());
                Ok(self.push_ast_node(XO_AST_DOMAIN_SUFFIX, 0, off, len, 0, 0))
            }
            XoRuleMatcher::DomainKeyword { value } => {
                let (off, len) = self.push_pattern_bytes(normalize_domain(value).as_bytes());
                Ok(self.push_ast_node(XO_AST_DOMAIN_KEYWORD, 0, off, len, 0, 0))
            }
            XoRuleMatcher::DomainWildcard { pattern } => {
                let re_str = compile_wildcard_to_regex(pattern);
                let (off, len) = self.push_pattern_bytes(re_str.as_bytes());
                Ok(self.push_ast_node(XO_AST_DOMAIN_WILDCARD, 0, off, len, 0, 0))
            }
            XoRuleMatcher::DomainSetWildcard { pattern } => {
                let re_str = compile_domain_set_wildcard_to_regex(pattern);
                let (off, len) = self.push_pattern_bytes(re_str.as_bytes());
                Ok(self.push_ast_node(XO_AST_DOMAIN_SET_WILDCARD, 0, off, len, 0, 0))
            }
            XoRuleMatcher::DomainRegex { pattern } => {
                // Validate regex at compile time.
                regex_lite::Regex::new(pattern)
                    .map_err(|e| XoError::RuleParse(format!("invalid DOMAIN-REGEX: {e}")))?;
                let (off, len) = self.push_pattern_bytes(pattern.as_bytes());
                Ok(self.push_ast_node(XO_AST_DOMAIN_REGEX, 0, off, len, 0, 0))
            }
            XoRuleMatcher::IpCidr { net } => {
                let (off, is_v6) = encode_single_cidr(*net, self);
                Ok(self.push_ast_node(XO_AST_IP_CIDR, is_v6, off, 0, 0, 0))
            }
            XoRuleMatcher::SrcIpCidr { net } => {
                let (off, is_v6) = encode_single_cidr(*net, self);
                Ok(self.push_ast_node(XO_AST_SRC_IP_CIDR, is_v6, off, 0, 0, 0))
            }
            XoRuleMatcher::GeoIp { country } => {
                let (off, len) = self.push_pattern_bytes(country.to_ascii_uppercase().as_bytes());
                Ok(self.push_ast_node(XO_AST_GEOIP, 0, off, len, 0, 0))
            }
            XoRuleMatcher::IpAsn { asn } => Ok(self.push_ast_node(XO_AST_IP_ASN, 0, *asn, 0, 0, 0)),
            XoRuleMatcher::DstPort { ports } => {
                let norm = canonicalize_ports(ports.clone());
                let (off, cnt) = encode_port_ranges(&norm, self);
                Ok(self.push_ast_node(XO_AST_DST_PORT, 0, off, cnt, 0, 0))
            }
            XoRuleMatcher::SrcPort { ports } => {
                let norm = canonicalize_ports(ports.clone());
                let (off, cnt) = encode_port_ranges(&norm, self);
                Ok(self.push_ast_node(XO_AST_SRC_PORT, 0, off, cnt, 0, 0))
            }
            XoRuleMatcher::Network { network } => {
                let code = match network.to_ascii_lowercase().as_str() {
                    "tcp" => 1,
                    "udp" => 2,
                    _ => 0,
                };
                Ok(self.push_ast_node(XO_AST_NETWORK, 0, code, 0, 0, 0))
            }
            XoRuleMatcher::Protocol { protocol } => {
                let (off, len) = self.push_pattern_bytes(protocol.to_ascii_lowercase().as_bytes());
                Ok(self.push_ast_node(XO_AST_PROTOCOL, 0, off, len, 0, 0))
            }
            XoRuleMatcher::ProcessName { name } => {
                let (off, len) = self.push_pattern_bytes(name.as_bytes());
                Ok(self.push_ast_node(XO_AST_PROCESS_NAME, 0, off, len, 0, 0))
            }
            XoRuleMatcher::ProcessPath { path } => {
                let (off, len) = self.push_pattern_bytes(path.as_bytes());
                Ok(self.push_ast_node(XO_AST_PROCESS_PATH, 0, off, len, 0, 0))
            }
            XoRuleMatcher::UserAgent { pattern } => {
                let (off, len) = self.push_pattern_bytes(pattern.as_bytes());
                Ok(self.push_ast_node(XO_AST_USER_AGENT, 0, off, len, 0, 0))
            }
            XoRuleMatcher::UrlRegex { pattern } => {
                regex_lite::Regex::new(pattern)
                    .map_err(|e| XoError::RuleParse(format!("invalid URL-REGEX: {e}")))?;
                let (off, len) = self.push_pattern_bytes(pattern.as_bytes());
                Ok(self.push_ast_node(XO_AST_URL_REGEX, 0, off, len, 0, 0))
            }
            XoRuleMatcher::And { items } => {
                let mut child_ids = Vec::with_capacity(items.len());
                for item in items {
                    child_ids.push(self.compile_matcher_ast(item)?);
                }
                let mut buf = Vec::with_capacity(child_ids.len() * 4);
                for cid in &child_ids {
                    buf.extend_from_slice(&cid.to_le_bytes());
                }
                let (off, _) = self.push_pattern_bytes(&buf);
                Ok(self.push_ast_node(XO_AST_AND, 0, off, child_ids.len() as u32, 0, 0))
            }
            XoRuleMatcher::Or { items } => {
                let mut child_ids = Vec::with_capacity(items.len());
                for item in items {
                    child_ids.push(self.compile_matcher_ast(item)?);
                }
                let mut buf = Vec::with_capacity(child_ids.len() * 4);
                for cid in &child_ids {
                    buf.extend_from_slice(&cid.to_le_bytes());
                }
                let (off, _) = self.push_pattern_bytes(&buf);
                Ok(self.push_ast_node(XO_AST_OR, 0, off, child_ids.len() as u32, 0, 0))
            }
            XoRuleMatcher::Not { item } => {
                let child_id = self.compile_matcher_ast(item)?;
                Ok(self.push_ast_node(XO_AST_NOT, 0, child_id, 0, 0, 0))
            }
            XoRuleMatcher::SubRuleCall { name } => {
                let sr_id = self.sub_rule_ids.get(name).copied().unwrap_or(u32::MAX);
                Ok(self.push_ast_node(XO_AST_SUB_RULE_CALL, 0, sr_id, 0, 0, 0))
            }
            XoRuleMatcher::Final => Ok(self.push_ast_node(XO_AST_FINAL, 0, 0, 0, 0, 0)),
        }
    }
}

fn encode_single_cidr(net: IpNet, pools: &mut Pools) -> (u32, u8) {
    let c = canonicalize_ipnet(net);
    let mut buf = Vec::with_capacity(17);
    let is_v6 = match c {
        IpNet::V4(v4) => {
            buf.extend_from_slice(&v4.network().octets());
            buf.push(v4.prefix_len());
            0
        }
        IpNet::V6(v6) => {
            buf.extend_from_slice(&v6.network().octets());
            buf.push(v6.prefix_len());
            1
        }
    };
    let (off, _) = pools.push_pattern_bytes(&buf);
    (off, is_v6)
}

fn encode_port_ranges(ranges: &[(u16, u16)], pools: &mut Pools) -> (u32, u32) {
    let mut buf = Vec::with_capacity(ranges.len() * 4);
    for (s, e) in ranges {
        buf.extend_from_slice(&s.to_le_bytes());
        buf.extend_from_slice(&e.to_le_bytes());
    }
    let (off, _) = pools.push_pattern_bytes(&buf);
    (off, ranges.len() as u32)
}

/// Compile a merged profile into `XORULE` binary + manifest + `xo-meta.db` rows.
pub fn compile_runtime_artifacts(
    merged: &XoMergeResult,
    opts: &XoCompileOptions,
) -> Result<XoCompiledArtifacts, XoError> {
    let mut pools = Pools {
        fake_ip_filter: merged.profile.dns.fake_ip_filter.clone(),
        ..Pools::default()
    };

    // Pre-assign stable `sub_rule_id`s so forward references compile cleanly.
    for (idx, name) in merged.profile.sub_rules.keys().enumerate() {
        pools.sub_rule_ids.insert(name.clone(), idx as u32);
        pools.sub_rules.push((0, 0));
    }

    // Build metadata rows for `xo-meta.db`.
    let mut rule_meta = Vec::with_capacity(merged.merged_rules.len());
    for mr in &merged.merged_rules {
        rule_meta.push(XoRuleMetaRow {
            compile_gen: opts.compile_gen,
            rule_id: mr.rule_id,
            rule_key_hex: mr.rule.key.to_hex(),
            lane: format!("{:?}", mr.lane),
            matcher_type: mr.rule.matcher.type_name().to_owned(),
            target_label: mr.rule.target.clone(),
            no_resolve: mr.rule.modifiers.no_resolve,
            raw_text: mr.rule.raw_text.clone().unwrap_or_default(),
            note: mr.rule.note.clone(),
        });
    }

    // Compile top-level rules via `RuleBucketCoalescing`.
    let top_rules: Vec<(u32, &XoRuleIR)> = merged
        .merged_rules
        .iter()
        .map(|m| (m.rule_id, &m.rule))
        .collect();
    compile_rule_slice(&top_rules, &mut pools)?;
    let top_level_seg_count = pools.segments.len() as u32;

    // Compile each SUB-RULE block into contiguous segments after top-level.
    let sub_rule_names: Vec<String> = merged.profile.sub_rules.keys().cloned().collect();
    for (idx, name) in sub_rule_names.iter().enumerate() {
        if let Some(block) = merged.profile.sub_rules.get(name) {
            let start = pools.segments.len() as u32;
            let indexed: Vec<(u32, &XoRuleIR)> = block
                .rules
                .iter()
                .enumerate()
                .map(|(ri, r)| (ri as u32, r))
                .collect();
            compile_rule_slice(&indexed, &mut pools)?;
            let count = (pools.segments.len() as u32).saturating_sub(start);
            if let Some(slot) = pools.sub_rules.get_mut(idx) {
                *slot = (start, count);
            }
        }
    }

    // Assemble the 9 section payloads.
    let targets_bytes = encode_targets_section(&pools.targets);
    let segments_bytes = encode_segments_section(top_level_seg_count, &pools.segments);
    let sub_rules_bytes = encode_sub_rules_section(&pools.sub_rules);
    let fake_ip_bytes = encode_string_list_section(&pools.fake_ip_filter);

    let ordered_sections: [(XoSectionKind, &[u8]); 9] = [
        (XoSectionKind::TargetsTable, &targets_bytes),
        (XoSectionKind::SegmentsTable, &segments_bytes),
        (XoSectionKind::FstBlobPool, &pools.fst_blob),
        (XoSectionKind::DaachorseBlobPool, &pools.daachorse_blob),
        (XoSectionKind::CidrTablePool, &pools.cidr_pool),
        (XoSectionKind::PatternPool, &pools.pattern_pool),
        (XoSectionKind::FlatAstPool, &pools.flat_ast),
        (XoSectionKind::SubRuleTable, &sub_rules_bytes),
        (XoSectionKind::FakeIpFilterTable, &fake_ip_bytes),
    ];

    let section_count = ordered_sections.len() as u32;
    let dir_bytes_len = (section_count as usize)
        .checked_mul(XO_RUNTIME_SECTION_ENTRY_LEN)
        .ok_or_else(|| XoError::BinBounds("section directory size overflow".into()))?;
    let mut cursor = align_up_8((XO_RUNTIME_HEADER_LEN + dir_bytes_len) as u64)
        .ok_or_else(|| XoError::BinBounds("section offset overflow".into()))?;

    let mut entries = Vec::with_capacity(ordered_sections.len());
    let mut section_payload_buf = Vec::new();
    let payload_start = cursor;

    // Reserve directory padding between header+dir and first section if needed.
    let dir_end = (XO_RUNTIME_HEADER_LEN + dir_bytes_len) as u64;
    let pre_pad = (payload_start - dir_end) as usize;

    for (kind, data) in ordered_sections {
        let off = align_up_8(cursor)
            .ok_or_else(|| XoError::BinBounds("section offset alignment overflow".into()))?;
        let pad = (off - cursor) as usize;
        section_payload_buf.resize(section_payload_buf.len() + pad, 0u8);
        section_payload_buf.extend_from_slice(data);
        let len = data.len() as u64;
        entries.push(XoSectionEntry {
            kind,
            flags: 0,
            offset: off,
            len,
        });
        cursor = off
            .checked_add(len)
            .ok_or_else(|| XoError::BinBounds("section end overflow".into()))?;
    }

    let total_len = cursor;

    // Build payload bytes (0x40..total_len) so SHA-256 covers directory + padding + sections.
    let mut payload = Vec::with_capacity((total_len as usize).saturating_sub(XO_RUNTIME_HEADER_LEN));
    for e in &entries {
        payload.extend_from_slice(&(e.kind as u32).to_le_bytes());
        payload.extend_from_slice(&e.flags.to_le_bytes());
        payload.extend_from_slice(&e.offset.to_le_bytes());
        payload.extend_from_slice(&e.len.to_le_bytes());
    }
    payload.resize(payload.len() + pre_pad, 0u8);
    payload.extend_from_slice(&section_payload_buf);

    let digest = Sha256::digest(&payload);
    let mut sha = [0u8; 32];
    sha.copy_from_slice(digest.as_slice());

    let mut flags = XoRuntimeFlags::NONE;
    if opts.low_mem {
        flags |= XoRuntimeFlags::LOW_MEM;
    }
    if !pools.fake_ip_filter.is_empty() {
        flags |= XoRuntimeFlags::HAS_FAKE_IP_FILTER;
    }

    let mut runtime_bytes = Vec::with_capacity(total_len as usize);
    runtime_bytes.extend_from_slice(&XO_RUNTIME_MAGIC);
    runtime_bytes.extend_from_slice(&XO_RUNTIME_FORMAT_VERSION.to_le_bytes());
    runtime_bytes.extend_from_slice(&flags.to_le_bytes());
    runtime_bytes.extend_from_slice(&section_count.to_le_bytes());
    runtime_bytes.extend_from_slice(&opts.compile_gen.to_le_bytes());
    runtime_bytes.extend_from_slice(&total_len.to_le_bytes());
    runtime_bytes.extend_from_slice(&sha);
    debug_assert_eq!(runtime_bytes.len(), XO_RUNTIME_HEADER_LEN);
    runtime_bytes.extend_from_slice(&payload);

    let sha_hex = sha.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let report = XoCompileReport {
        compile_gen: opts.compile_gen,
        format_version: XO_RUNTIME_FORMAT_VERSION,
        payload_sha256: sha_hex,
        binary_bytes: total_len,
        low_mem: opts.low_mem,
        node_count: merged.profile.proxies.len(),
        group_count: merged.profile.proxy_groups.len(),
        rule_count: merged.merged_rules.len(),
        segment_count: pools.segments.len(),
        sub_rule_count: pools.sub_rules.len(),
        fake_ip_filter_count: pools.fake_ip_filter.len(),
        lint_issues: opts.lint_issues.clone(),
    };

    Ok(XoCompiledArtifacts {
        compile_gen: opts.compile_gen,
        runtime_bytes,
        report,
        target_labels: pools.target_labels,
        rule_meta,
    })
}

/// Atomically persist `xo-runtime-{gen}.bin` and `xo-manifest-{gen}.json`
/// via `tmp -> sync_all -> rename`.
pub fn write_artifacts_atomic(
    out_dir: &Path,
    artifacts: &XoCompiledArtifacts,
) -> Result<XoWrittenArtifacts, XoError> {
    fs::create_dir_all(out_dir)?;
    let runtime_path = out_dir.join(format!("xo-runtime-{}.bin", artifacts.compile_gen));
    let manifest_path = out_dir.join(format!("xo-manifest-{}.json", artifacts.compile_gen));

    write_file_atomic(&runtime_path, &artifacts.runtime_bytes)?;
    let manifest_json = serde_json::to_vec_pretty(&artifacts.report)
        .map_err(|e| XoError::Io(format!("manifest serialize error: {e}")))?;
    write_file_atomic(&manifest_path, &manifest_json)?;

    Ok(XoWrittenArtifacts {
        runtime_path,
        manifest_path,
    })
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), XoError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("xo-artifact"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    let mut f = File::create(&tmp_path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, target)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BucketKind {
    FstDomain,
    Keyword,
    CidrV4,
    CidrV6,
    Regex,
    Ast,
}

fn rule_bucket_kind(r: &XoRuleIR) -> BucketKind {
    match &r.matcher {
        XoRuleMatcher::Domain { .. } | XoRuleMatcher::DomainSuffix { .. } => BucketKind::FstDomain,
        XoRuleMatcher::DomainKeyword { .. } => BucketKind::Keyword,
        XoRuleMatcher::IpCidr { net } => match net {
            IpNet::V4(_) => BucketKind::CidrV4,
            IpNet::V6(_) => BucketKind::CidrV6,
        },
        XoRuleMatcher::DomainWildcard { .. }
        | XoRuleMatcher::DomainSetWildcard { .. }
        | XoRuleMatcher::DomainRegex { .. } => BucketKind::Regex,
        _ => BucketKind::Ast,
    }
}

/// Coalesce consecutive rules sharing `(BucketKind, target, no_resolve, visibility_scope)`.
fn compile_rule_slice(rules: &[(u32, &XoRuleIR)], pools: &mut Pools) -> Result<(), XoError> {
    let mut i = 0usize;
    while i < rules.len() {
        let Some(&(first_id, first_rule)) = rules.get(i) else {
            break;
        };
        let kind = rule_bucket_kind(first_rule);
        let target_id = pools.intern_target(&first_rule.target);
        let no_res = first_rule.modifiers.no_resolve;
        let vis = first_rule.visibility_scope;

        if matches!(kind, BucketKind::Ast | BucketKind::Regex) {
            // Single-rule segment preserves exact priority order and visibility.
            if kind == BucketKind::Regex {
                let re_str = match &first_rule.matcher {
                    XoRuleMatcher::DomainWildcard { pattern } => compile_wildcard_to_regex(pattern),
                    XoRuleMatcher::DomainSetWildcard { pattern } => {
                        compile_domain_set_wildcard_to_regex(pattern)
                    }
                    XoRuleMatcher::DomainRegex { pattern } => pattern.clone(),
                    _ => String::new(),
                };
                regex_lite::Regex::new(&re_str)
                    .map_err(|e| XoError::RuleParse(format!("invalid regex '{re_str}': {e}")))?;
                let (off, len) = pools.push_pattern_bytes(re_str.as_bytes());
                pools.push_segment(
                    XO_SEG_REGEX,
                    no_res,
                    vis,
                    target_id,
                    first_id,
                    off,
                    len,
                    0,
                );
            } else {
                let ast_idx = pools.compile_matcher_ast(&first_rule.matcher)?;
                pools.push_segment(
                    XO_SEG_FLAT_AST,
                    no_res,
                    vis,
                    target_id,
                    first_id,
                    ast_idx,
                    0,
                    0,
                );
            }
            i += 1;
            continue;
        }

        // Gather maximal consecutive run with identical (kind, target, no_resolve, vis).
        let start = i;
        i += 1;
        while let Some(&(_, next_rule)) = rules.get(i) {
            if rule_bucket_kind(next_rule) == kind
                && next_rule.target == first_rule.target
                && next_rule.modifiers.no_resolve == no_res
                && next_rule.visibility_scope == vis
            {
                i += 1;
            } else {
                break;
            }
        }
        let run = rules.get(start..i).unwrap_or(&[]);

        match kind {
            BucketKind::FstDomain => {
                // Deduplicate keeping minimum `rule_id`.
                let mut entries: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
                for &(rid, r) in run {
                    let key = match &r.matcher {
                        XoRuleMatcher::Domain { value } => encode_reversed_domain_key(value, false),
                        XoRuleMatcher::DomainSuffix { value } => {
                            encode_reversed_domain_key(value, true)
                        }
                        _ => continue,
                    };
                    entries
                        .entry(key)
                        .and_modify(|cur| {
                            if rid < *cur {
                                *cur = rid;
                            }
                        })
                        .or_insert(rid);
                }
                let mut builder = MapBuilder::memory();
                for (k, rid) in entries {
                    builder
                        .insert(k, u64::from(rid))
                        .map_err(|e| XoError::BinCorrupt(format!("fst build error: {e}")))?;
                }
                let blob = builder
                    .into_inner()
                    .map_err(|e| XoError::BinCorrupt(format!("fst finish error: {e}")))?;
                let off = pools.fst_blob.len() as u32;
                let len = blob.len() as u32;
                pools.fst_blob.extend_from_slice(&blob);
                pools.push_segment(
                    XO_SEG_FST_DOMAIN,
                    no_res,
                    vis,
                    target_id,
                    first_id,
                    off,
                    len,
                    0,
                );
            }
            BucketKind::Keyword => {
                let mut kw_map: BTreeMap<String, u32> = BTreeMap::new();
                for &(rid, r) in run {
                    if let XoRuleMatcher::DomainKeyword { value } = &r.matcher {
                        let k = normalize_domain(value);
                        if k.is_empty() {
                            continue;
                        }
                        kw_map
                            .entry(k)
                            .and_modify(|cur| {
                                if rid < *cur {
                                    *cur = rid;
                                }
                            })
                            .or_insert(rid);
                    }
                }
                let pairs: Vec<(&str, u32)> = kw_map.iter().map(|(k, &v)| (k.as_str(), v)).collect();
                let pma = DoubleArrayAhoCorasick::<u32>::with_values(pairs)
                    .map_err(|e| XoError::BinCorrupt(format!("daachorse build error: {e}")))?;
                let blob = pma.serialize();
                let off = pools.daachorse_blob.len() as u32;
                let len = blob.len() as u32;
                pools.daachorse_blob.extend_from_slice(&blob);
                pools.push_segment(
                    XO_SEG_DAACHORSE_KEYWORD,
                    no_res,
                    vis,
                    target_id,
                    first_id,
                    off,
                    len,
                    0,
                );
            }
            BucketKind::CidrV4 => {
                let mut raw_entries: Vec<(Ipv4Net, u32)> = Vec::with_capacity(run.len());
                for &(rid, r) in run {
                    if let XoRuleMatcher::IpCidr {
                        net: IpNet::V4(v4),
                    } = r.matcher
                    {
                        raw_entries.push((v4.trunc(), rid));
                    }
                }
                // Sort ascending by prefix_len so parent prefixes are processed first!
                raw_entries.sort_by_key(|(net, rid)| (net.prefix_len(), *rid));
                let mut trie: PrefixMap<Ipv4Net, u32> = PrefixMap::new();
                for (net, rid) in raw_entries {
                    // Downward min(rule_id) propagation: if an ancestor prefix exists
                    // with a smaller rule_id (higher priority), inherit it so LPM never
                    // masks a broader earlier rule in the same coalesced segment.
                    let effective = match trie.get_lpm(&net) {
                        Some((_, &parent_rid)) if parent_rid < rid => parent_rid,
                        _ => rid,
                    };
                    if let Some(existing) = trie.get_mut(&net) {
                        if effective < *existing {
                            *existing = effective;
                        }
                    } else {
                        trie.insert(net, effective);
                    }
                }
                let off = pools.cidr_pool.len() as u32;
                let mut count = 0u32;
                for (net, &rid) in trie.iter() {
                    pools.cidr_pool.extend_from_slice(&net.network().octets());
                    pools.cidr_pool.push(net.prefix_len());
                    pools.cidr_pool.extend_from_slice(&[0u8; 3]);
                    pools.cidr_pool.extend_from_slice(&rid.to_le_bytes());
                    count = count.saturating_add(1);
                }
                pools.push_segment(
                    XO_SEG_CIDR_V4,
                    no_res,
                    vis,
                    target_id,
                    first_id,
                    off,
                    count,
                    0,
                );
            }
            BucketKind::CidrV6 => {
                let mut raw_entries: Vec<(Ipv6Net, u32)> = Vec::with_capacity(run.len());
                for &(rid, r) in run {
                    if let XoRuleMatcher::IpCidr {
                        net: IpNet::V6(v6),
                    } = r.matcher
                    {
                        raw_entries.push((v6.trunc(), rid));
                    }
                }
                raw_entries.sort_by_key(|(net, rid)| (net.prefix_len(), *rid));
                let mut trie: PrefixMap<Ipv6Net, u32> = PrefixMap::new();
                for (net, rid) in raw_entries {
                    let effective = match trie.get_lpm(&net) {
                        Some((_, &parent_rid)) if parent_rid < rid => parent_rid,
                        _ => rid,
                    };
                    if let Some(existing) = trie.get_mut(&net) {
                        if effective < *existing {
                            *existing = effective;
                        }
                    } else {
                        trie.insert(net, effective);
                    }
                }
                let off = pools.cidr_pool.len() as u32;
                let mut count = 0u32;
                for (net, &rid) in trie.iter() {
                    pools.cidr_pool.extend_from_slice(&net.network().octets());
                    pools.cidr_pool.push(net.prefix_len());
                    pools.cidr_pool.extend_from_slice(&[0u8; 3]);
                    pools.cidr_pool.extend_from_slice(&rid.to_le_bytes());
                    count = count.saturating_add(1);
                }
                pools.push_segment(
                    XO_SEG_CIDR_V6,
                    no_res,
                    vis,
                    target_id,
                    first_id,
                    off,
                    count,
                    0,
                );
            }
            BucketKind::Regex | BucketKind::Ast => {}
        }
    }
    Ok(())
}

fn encode_targets_section(targets: &[(u8, u8, [u8; 8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + targets.len() * XO_TARGET_ENTRY_LEN);
    out.extend_from_slice(&(targets.len() as u32).to_le_bytes());
    for &(kind, flags, hash) in targets {
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&hash);
    }
    out
}

fn encode_segments_section(top_level_count: u32, segs: &[[u8; XO_SEGMENT_ENTRY_LEN]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + segs.len() * XO_SEGMENT_ENTRY_LEN);
    out.extend_from_slice(&top_level_count.to_le_bytes());
    out.extend_from_slice(&(segs.len() as u32).to_le_bytes());
    for s in segs {
        out.extend_from_slice(s);
    }
    out
}

fn encode_sub_rules_section(sub_rules: &[(u32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + sub_rules.len() * 8);
    out.extend_from_slice(&(sub_rules.len() as u32).to_le_bytes());
    for &(start, count) in sub_rules {
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
    }
    out
}

fn encode_string_list_section(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for s in items {
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out
}
