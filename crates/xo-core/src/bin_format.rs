//! Shared `XORULE` binary layout constants for `xo-sub` and `xo-router`.
//!
//! Keeping header constants and section tags in `xo-core` ensures the crate DAG
//! stays strictly acyclic (`xo-sub` and `xo-router` both depend on `xo-core`).
//!
//! All multi-byte integers are little-endian and every section starts at an
//! 8-byte aligned offset `>= 0x40`.
//!
//! Header layout (64 bytes):
//! - `[0..6]`   `magic` (`b"XORULE"`)
//! - `[6..8]`   `format_version: u16` (currently `1`)
//! - `[8..12]`  `flags: u32`
//! - `[12..16]` `section_count: u32`
//! - `[16..24]` `compile_gen: u64`
//! - `[24..32]` `total_len: u64`
//! - `[32..64]` `payload_sha256: [u8; 32]` (covers bytes `0x40..total_len`)
//!
//! Section directory starts immediately at `0x40`, with `section_count`
//! entries of 24 bytes each:
//! - `[0..4]`   `kind: u32` (`XoSectionKind`)
//! - `[4..8]`   `flags: u32`
//! - `[8..16]`  `offset: u64` (8-byte aligned, `>= 0x40`)
//! - `[16..24]` `len: u64`

use serde::{Deserialize, Serialize};

/// 6-byte magic signature identifying a compiled `xo-runtime-{gen}.bin` artifact.
pub const XO_RUNTIME_MAGIC: [u8; 6] = *b"XORULE";

/// Current `XORULE` binary format version.
pub const XO_RUNTIME_FORMAT_VERSION: u16 = 1;

/// Fixed `XORULE` header byte length (`0x40`).
pub const XO_RUNTIME_HEADER_LEN: usize = 64;

/// Byte length of each section directory entry.
pub const XO_RUNTIME_SECTION_ENTRY_LEN: usize = 24;

/// Required byte alignment for every section offset.
pub const XO_RUNTIME_SECTION_ALIGN: u64 = 8;

/// Bit flags recorded in the `XORULE` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoRuntimeFlags(pub u32);

impl XoRuntimeFlags {
    /// No special flags.
    pub const NONE: u32 = 0;
    /// Compiled with tightened `ios-low-mem` budgets/thresholds.
    pub const LOW_MEM: u32 = 1 << 0;
    /// File contains a non-empty `FakeIpFilterTable` section.
    pub const HAS_FAKE_IP_FILTER: u32 = 1 << 1;

    /// Returns `true` if `flag` is set.
    #[must_use]
    pub const fn contains(self, flag: u32) -> bool {
        (self.0 & flag) == flag
    }
}

/// The 9 canonical section kinds inside `xo-runtime-{gen}.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u32)]
pub enum XoSectionKind {
    /// Compact array of resolved target descriptors (`XoRuleTargetResolved`).
    TargetsTable = 1,
    /// Ordered evaluation segments produced by `RuleBucketCoalescing`.
    SegmentsTable = 2,
    /// Concatenated serialized `fst::Map` blobs (label-reversed exact & suffix domains).
    FstBlobPool = 3,
    /// Concatenated serialized `daachorse::DoubleArrayAhoCorasick<u32>` blobs.
    DaachorseBlobPool = 4,
    /// Canonical sorted CIDR records with downward-propagated minimum `rule_id`.
    CidrTablePool = 5,
    /// Length-prefixed UTF-8 regex patterns (including escaped `DOMAIN-WILDCARD`).
    PatternPool = 6,
    /// Flat `u32`-indexed AST nodes for complex `AND`/`OR`/`NOT`/port/process/Geo/UA matchers.
    FlatAstPool = 7,
    /// `SUB-RULE` block table mapping `sub_rule_id -> (segment_start, segment_count)`.
    SubRuleTable = 8,
    /// Serialized `fake-ip-filter` entries (exact/suffix/wildcard/CIDR).
    FakeIpFilterTable = 9,
}

impl XoSectionKind {
    /// Convert a raw `u32` tag into a known section kind.
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::TargetsTable),
            2 => Some(Self::SegmentsTable),
            3 => Some(Self::FstBlobPool),
            4 => Some(Self::DaachorseBlobPool),
            5 => Some(Self::CidrTablePool),
            6 => Some(Self::PatternPool),
            7 => Some(Self::FlatAstPool),
            8 => Some(Self::SubRuleTable),
            9 => Some(Self::FakeIpFilterTable),
            _ => None,
        }
    }
}

/// Decoded section directory entry from `XORULE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoSectionEntry {
    /// Section kind.
    pub kind: XoSectionKind,
    /// Reserved per-section flags.
    pub flags: u32,
    /// Byte offset from start of file (`>= 0x40`, 8-byte aligned).
    pub offset: u64,
    /// Byte length of the section payload.
    pub len: u64,
}

/// Align `value` upward to the next multiple of `XO_RUNTIME_SECTION_ALIGN` using checked math.
#[must_use]
pub const fn align_up_8(value: u64) -> Option<u64> {
    let rem = value % XO_RUNTIME_SECTION_ALIGN;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(XO_RUNTIME_SECTION_ALIGN - rem)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn align_up_8_handles_boundaries_and_overflow() {
        assert_eq!(align_up_8(0), Some(0));
        assert_eq!(align_up_8(1), Some(8));
        assert_eq!(align_up_8(64), Some(64));
        assert_eq!(align_up_8(65), Some(72));
        assert_eq!(align_up_8(u64::MAX), None);
    }

    #[test]
    fn section_kind_roundtrip() {
        for v in 1..=9 {
            let k = XoSectionKind::from_u32(v).expect("valid kind");
            assert_eq!(k as u32, v);
        }
        assert_eq!(XoSectionKind::from_u32(0), None);
        assert_eq!(XoSectionKind::from_u32(10), None);
    }
}
