//! Read-only `mmap` loader and immutable compiled runtime snapshot (`XoCompiledRules`).

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use memmap2::Mmap;
use xo_core::bin_format::{XoRuntimeFlags, XoSectionKind};
use xo_core::{XoBuiltinAction, XoError, XoVisibilityScope};

use crate::buckets::{
    DaachorseKeywordBucket, FlatAst, FstDomainBucket, GeoBucket, PrefixTrieCidrBucket, RegexBucket,
};
use crate::context::XoRuleTargetResolved;
use crate::format::{parse_and_validate_header, read_u32_le, validate_sections};

/// Segment kind tags matching `xo-sub::compiler`.
pub const SEG_FST_DOMAIN: u8 = 1;
pub const SEG_DAACHORSE_KEYWORD: u8 = 2;
pub const SEG_CIDR_V4: u8 = 3;
pub const SEG_CIDR_V6: u8 = 4;
pub const SEG_REGEX: u8 = 5;
pub const SEG_FLAT_AST: u8 = 6;

/// Pre-validated evaluation segment holding its compact lookup structure.
pub enum CompiledSegmentData {
    Fst(FstDomainBucket),
    Keyword(DaachorseKeywordBucket),
    Cidr(Box<PrefixTrieCidrBucket>),
    Regex(RegexBucket),
    Ast { root_idx: u32 },
}

/// Runtime descriptor for a single evaluation segment (zero raw strings).
pub struct CompiledSegment {
    pub seg_kind: u8,
    pub no_resolve: bool,
    pub visibility: XoVisibilityScope,
    pub target_id: u32,
    pub min_rule_id: u32,
    pub data: CompiledSegmentData,
}

enum BackingStore {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl BackingStore {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Mmap(m) => m.as_ref(),
            Self::Owned(v) => v.as_slice(),
        }
    }
}

/// Immutable, validated compiled rule table ready for concurrent `evaluate()` calls.
///
/// Contains **zero** raw rule strings, YAML comments, override notes, or Chinese error messages.
pub struct XoCompiledRules {
    compile_gen: u64,
    flags: XoRuntimeFlags,
    backing: BackingStore,
    pattern_pool_range: (usize, usize),
    targets: Vec<XoRuleTargetResolved>,
    top_level_seg_count: usize,
    segments: Vec<CompiledSegment>,
    flat_ast: FlatAst,
    sub_rules: Vec<(usize, usize)>,
    fake_ip_filter: Vec<String>,
    geo: GeoBucket,
}

impl XoCompiledRules {
    /// Load and validate a `xo-runtime-{gen}.bin` file via read-only `mmap`.
    pub fn from_path(path: &Path) -> Result<Self, XoError> {
        let file = File::open(path)?;
        // SAFETY: The file is opened strictly read-only and immutable `xo-runtime-{gen}.bin`
        // artifacts are never modified in place (hot reloads write a new `{gen}` file and
        // atomically swap `Arc<XoCompiledRules>`). On Windows, retired files stay in a
        // deferred GC queue until all `Mmap` handles drop. Header length, alignment,
        // non-overlap, and `payload_sha256` are validated immediately below before parsing.
        #[allow(unsafe_code)]
        let mmap = unsafe { Mmap::map(&file) }
            .map_err(|e| XoError::Io(format!("mmap failed: {e}")))?;
        Self::from_backing(BackingStore::Mmap(mmap))
    }

    /// Load and validate `XORULE` bytes from an owned buffer (useful in unit tests).
    pub fn from_bytes_owned(bytes: Vec<u8>) -> Result<Self, XoError> {
        Self::from_backing(BackingStore::Owned(bytes))
    }

    /// Construct an empty, valid immutable rule table for cold-start tunnel boot
    /// when no compiled `xo-runtime-*.bin` file has been written yet.
    #[must_use]
    pub fn empty_default(compile_gen: u64) -> Self {
        Self {
            compile_gen: compile_gen.max(1),
            flags: XoRuntimeFlags(XoRuntimeFlags::NONE),
            backing: BackingStore::Owned(Vec::new()),
            pattern_pool_range: (0, 0),
            targets: Vec::new(),
            top_level_seg_count: 0,
            segments: Vec::new(),
            flat_ast: FlatAst::empty(),
            sub_rules: Vec::new(),
            fake_ip_filter: Vec::new(),
            geo: GeoBucket::empty(),
        }
    }

    fn from_backing(backing: BackingStore) -> Result<Self, XoError> {
        let bytes = backing.as_slice();
        let header = parse_and_validate_header(bytes)?;
        let entries = validate_sections(bytes, &header)?;

        let mut sec_map: BTreeMap<XoSectionKind, (usize, usize)> = BTreeMap::new();
        for e in entries {
            let start = usize::try_from(e.offset)
                .map_err(|_| XoError::BinBounds("section offset exceeds usize".into()))?;
            let len = usize::try_from(e.len)
                .map_err(|_| XoError::BinBounds("section len exceeds usize".into()))?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| XoError::BinBounds("section range overflow".into()))?;
            sec_map.insert(e.kind, (start, end));
        }

        let section_slice = |kind: XoSectionKind| -> Result<&[u8], XoError> {
            let &(s, e) = sec_map
                .get(&kind)
                .ok_or_else(|| XoError::BinCorrupt(format!("missing section {kind:?}")))?;
            bytes
                .get(s..e)
                .ok_or_else(|| XoError::BinBounds(format!("section {kind:?} slice out of bounds")))
        };

        // 1. TargetsTable
        let targets = decode_targets(section_slice(XoSectionKind::TargetsTable)?)?;

        // 2. Pools
        let fst_pool = section_slice(XoSectionKind::FstBlobPool)?;
        let daachorse_pool = section_slice(XoSectionKind::DaachorseBlobPool)?;
        let cidr_pool = section_slice(XoSectionKind::CidrTablePool)?;
        let pattern_pool_range = sec_map
            .get(&XoSectionKind::PatternPool)
            .copied()
            .ok_or_else(|| XoError::BinCorrupt("missing PatternPool".into()))?;
        let pattern_pool = section_slice(XoSectionKind::PatternPool)?;
        let flat_ast = FlatAst::from_bytes(section_slice(XoSectionKind::FlatAstPool)?)?;
        let sub_rules = decode_sub_rules(section_slice(XoSectionKind::SubRuleTable)?)?;
        let fake_ip_filter = decode_string_list(section_slice(XoSectionKind::FakeIpFilterTable)?)?;

        // 3. SegmentsTable
        let seg_bytes = section_slice(XoSectionKind::SegmentsTable)?;
        let top_level_seg_count = read_u32_le(seg_bytes, 0)
            .ok_or_else(|| XoError::BinBounds("missing top_level_seg_count".into()))?
            as usize;
        let total_seg_count = read_u32_le(seg_bytes, 4)
            .ok_or_else(|| XoError::BinBounds("missing total_seg_count".into()))?
            as usize;
        if top_level_seg_count > total_seg_count {
            return Err(XoError::BinCorrupt("top_level_seg_count > total_seg_count".into()));
        }

        let mut segments = Vec::with_capacity(total_seg_count);
        for i in 0..total_seg_count {
            let off = 8usize
                .checked_add(
                    i.checked_mul(24)
                        .ok_or_else(|| XoError::BinBounds("segment offset overflow".into()))?,
                )
                .ok_or_else(|| XoError::BinBounds("segment base overflow".into()))?;
            let seg_kind = *seg_bytes
                .get(off)
                .ok_or_else(|| XoError::BinBounds("truncated seg_kind".into()))?;
            let no_resolve = *seg_bytes
                .get(off + 1)
                .ok_or_else(|| XoError::BinBounds("truncated no_resolve".into()))?
                != 0;
            let vis_raw = *seg_bytes
                .get(off + 2)
                .ok_or_else(|| XoError::BinBounds("truncated visibility".into()))?;
            let visibility = match vis_raw {
                1 => XoVisibilityScope::DesktopOnly,
                2 => XoVisibilityScope::MitmOrPlainHttp,
                _ => XoVisibilityScope::Always,
            };
            let target_id = read_u32_le(seg_bytes, off + 4)
                .ok_or_else(|| XoError::BinBounds("truncated target_id".into()))?;
            if (target_id as usize) >= targets.len() {
                return Err(XoError::BinCorrupt(format!(
                    "target_id {target_id} out of range ({})",
                    targets.len()
                )));
            }
            let min_rule_id = read_u32_le(seg_bytes, off + 8)
                .ok_or_else(|| XoError::BinBounds("truncated min_rule_id".into()))?;
            let blob_off = read_u32_le(seg_bytes, off + 12)
                .ok_or_else(|| XoError::BinBounds("truncated blob_offset".into()))?
                as usize;
            let blob_len = read_u32_le(seg_bytes, off + 16)
                .ok_or_else(|| XoError::BinBounds("truncated blob_len".into()))?
                as usize;

            let data = match seg_kind {
                SEG_FST_DOMAIN => {
                    let end = blob_off
                        .checked_add(blob_len)
                        .ok_or_else(|| XoError::BinBounds("fst blob overflow".into()))?;
                    let slice = fst_pool
                        .get(blob_off..end)
                        .ok_or_else(|| XoError::BinBounds("fst blob out of bounds".into()))?;
                    CompiledSegmentData::Fst(FstDomainBucket::from_bytes(slice)?)
                }
                SEG_DAACHORSE_KEYWORD => {
                    let end = blob_off
                        .checked_add(blob_len)
                        .ok_or_else(|| XoError::BinBounds("daachorse blob overflow".into()))?;
                    let slice = daachorse_pool
                        .get(blob_off..end)
                        .ok_or_else(|| XoError::BinBounds("daachorse blob out of bounds".into()))?;
                    CompiledSegmentData::Keyword(DaachorseKeywordBucket::from_bytes(slice)?)
                }
                SEG_CIDR_V4 => CompiledSegmentData::Cidr(Box::new(PrefixTrieCidrBucket::from_v4_records(
                    cidr_pool, blob_off, blob_len,
                )?)),
                SEG_CIDR_V6 => CompiledSegmentData::Cidr(Box::new(PrefixTrieCidrBucket::from_v6_records(
                    cidr_pool, blob_off, blob_len,
                )?)),
                SEG_REGEX => {
                    let end = blob_off
                        .checked_add(blob_len)
                        .ok_or_else(|| XoError::BinBounds("regex blob overflow".into()))?;
                    let slice = pattern_pool
                        .get(blob_off..end)
                        .ok_or_else(|| XoError::BinBounds("regex blob out of bounds".into()))?;
                    CompiledSegmentData::Regex(RegexBucket::from_bytes(slice)?)
                }
                SEG_FLAT_AST => CompiledSegmentData::Ast {
                    root_idx: blob_off as u32,
                },
                other => {
                    return Err(XoError::BinCorrupt(format!("unknown segment kind {other}")));
                }
            };

            segments.push(CompiledSegment {
                seg_kind,
                no_resolve,
                visibility,
                target_id,
                min_rule_id,
                data,
            });
        }

        Ok(Self {
            compile_gen: header.compile_gen,
            flags: header.flags,
            backing,
            pattern_pool_range,
            targets,
            top_level_seg_count,
            segments,
            flat_ast,
            sub_rules,
            fake_ip_filter,
            geo: GeoBucket::empty(),
        })
    }

    /// Attach a GeoIP `.mmdb` / `.metadb` file via `mmap`.
    pub fn attach_geoip(&mut self, path: &Path) -> Result<(), XoError> {
        self.geo.load_geoip(path)
    }

    /// Attach an ASN `.mmdb` file via `mmap`.
    pub fn attach_asn(&mut self, path: &Path) -> Result<(), XoError> {
        self.geo.load_asn(path)
    }

    /// Compile generation embedded in this binary.
    #[must_use]
    pub const fn compile_gen(&self) -> u64 {
        self.compile_gen
    }

    /// Header flags bitmask.
    #[must_use]
    pub const fn flags(&self) -> XoRuntimeFlags {
        self.flags
    }

    /// Returns total segments including `SUB-RULE` blocks.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Returns extracted `fake-ip-filter` entries.
    #[must_use]
    pub fn fake_ip_filter(&self) -> &[String] {
        &self.fake_ip_filter
    }

    /// Resolve a `target_id` to its compact runtime descriptor.
    #[must_use]
    pub fn target(&self, target_id: u32) -> Option<XoRuleTargetResolved> {
        self.targets.get(target_id as usize).copied()
    }

    pub(crate) fn top_level_range(&self) -> (usize, usize) {
        (0, self.top_level_seg_count)
    }

    pub(crate) fn sub_rule_range(&self, sub_rule_id: u32) -> Option<(usize, usize)> {
        self.sub_rules.get(sub_rule_id as usize).copied()
    }

    pub(crate) fn segment(&self, idx: usize) -> Option<&CompiledSegment> {
        self.segments.get(idx)
    }

    pub(crate) fn flat_ast(&self) -> &FlatAst {
        &self.flat_ast
    }

    pub(crate) fn geo(&self) -> &GeoBucket {
        &self.geo
    }

    pub(crate) fn pattern_pool(&self) -> &[u8] {
        let (s, e) = self.pattern_pool_range;
        self.backing.as_slice().get(s..e).unwrap_or(&[])
    }
}

fn decode_targets(bytes: &[u8]) -> Result<Vec<XoRuleTargetResolved>, XoError> {
    let count = read_u32_le(bytes, 0)
        .ok_or_else(|| XoError::BinBounds("missing targets count".into()))? as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 4usize
            .checked_add(
                i.checked_mul(12)
                    .ok_or_else(|| XoError::BinBounds("target offset overflow".into()))?,
            )
            .ok_or_else(|| XoError::BinBounds("target base overflow".into()))?;
        let kind = *bytes
            .get(off)
            .ok_or_else(|| XoError::BinBounds("truncated target kind".into()))?;
        let hash_slice = bytes
            .get(off + 4..off + 12)
            .ok_or_else(|| XoError::BinBounds("truncated target hash".into()))?;
        let mut label_hash = [0u8; 8];
        label_hash.copy_from_slice(hash_slice);

        let tid = i as u32;
        let resolved = match kind {
            0 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::Proxy,
            },
            1 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::Direct,
            },
            2 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::Reject,
            },
            3 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::RejectDrop,
            },
            4 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::Reject200,
            },
            5 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::RejectImg,
            },
            6 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::RejectDict,
            },
            7 => XoRuleTargetResolved::Builtin {
                target_id: tid,
                action: XoBuiltinAction::RejectArray,
            },
            _ => XoRuleTargetResolved::NamedTarget {
                target_id: tid,
                label_hash,
            },
        };
        out.push(resolved);
    }
    Ok(out)
}

fn decode_sub_rules(bytes: &[u8]) -> Result<Vec<(usize, usize)>, XoError> {
    let count = read_u32_le(bytes, 0)
        .ok_or_else(|| XoError::BinBounds("missing sub_rule count".into()))? as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 4usize
            .checked_add(
                i.checked_mul(8)
                    .ok_or_else(|| XoError::BinBounds("sub_rule offset overflow".into()))?,
            )
            .ok_or_else(|| XoError::BinBounds("sub_rule base overflow".into()))?;
        let start = read_u32_le(bytes, off)
            .ok_or_else(|| XoError::BinBounds("truncated sub_rule start".into()))?
            as usize;
        let cnt = read_u32_le(bytes, off + 4)
            .ok_or_else(|| XoError::BinBounds("truncated sub_rule count".into()))?
            as usize;
        out.push((start, cnt));
    }
    Ok(out)
}

fn decode_string_list(bytes: &[u8]) -> Result<Vec<String>, XoError> {
    let count = read_u32_le(bytes, 0)
        .ok_or_else(|| XoError::BinBounds("missing string list count".into()))? as usize;
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = read_u32_le(bytes, off)
            .ok_or_else(|| XoError::BinBounds("truncated string len".into()))? as usize;
        off = off
            .checked_add(4)
            .ok_or_else(|| XoError::BinBounds("string len offset overflow".into()))?;
        let end = off
            .checked_add(len)
            .ok_or_else(|| XoError::BinBounds("string end overflow".into()))?;
        let slice = bytes
            .get(off..end)
            .ok_or_else(|| XoError::BinBounds("truncated string payload".into()))?;
        let s = std::str::from_utf8(slice)
            .map_err(|_| XoError::BinCorrupt("fake-ip-filter string not UTF-8".into()))?;
        out.push(s.to_owned());
        off = end;
    }
    Ok(out)
}
