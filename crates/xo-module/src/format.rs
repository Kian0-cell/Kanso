//! Binary format constants for `xo-modules-{gen}.bin` (`XOMOD1`).
//!
//! Layout (Little-Endian, 8-byte aligned sections, 64-byte header):
//! - `0x00..0x06`: `magic = b"XOMOD1"`
//! - `0x06..0x08`: `format_version = 1u16`
//! - `0x08..0x10`: `compile_gen: u64`
//! - `0x10..0x14`: `flags: u32` (`bit0`: `low_mem_profile`)
//! - `0x14..0x18`: `section_count: u32`
//! - `0x18..0x20`: `total_len: u64`
//! - `0x20..0x40`: `payload_sha256: [u8; 32]` (covers `0x40..total_len`)

/// Fixed magic bytes identifying a compiled `Xo` module bundle.
pub const XO_MOD_MAGIC: [u8; 6] = *b"XOMOD1";

/// Current `XOMOD1` container format version.
pub const XO_MOD_FORMAT_VERSION: u16 = 1;

/// Fixed byte length of the `XOMOD1` header.
pub const XO_MOD_HEADER_LEN: usize = 64;

/// Fixed byte length of one section directory entry (`kind: u32, reserved: u32, offset: u64, len: u64`).
pub const XO_MOD_SECTION_ENTRY_LEN: usize = 24;

/// Header flag indicating the bundle was compiled with `ios-low-mem` limits.
pub const XO_MOD_FLAG_LOW_MEM: u32 = 1;

/// Engine ABI fingerprint pinned into `XOMOD1` so runtime refuses mismatched bytecode.
pub const XO_QUICKJS_ENGINE_FINGERPRINT: &str = "rquickjs-0.15.0:quickjs-ng:le:v1";

/// Known `XOMOD1` section kinds.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XoModSectionKind {
    MitmHostMatchers = 1,
    UrlRewrites = 2,
    HeaderRewrites = 3,
    BodyRegexRewrites = 4,
    JqFilters = 5,
    MapLocals = 6,
    ScriptTable = 7,
    BytecodeBlobPool = 8,
    EngineFingerprint = 9,
    DegradedSummary = 10,
}

impl XoModSectionKind {
    /// Decode a raw `u32` kind tag into a typed variant.
    #[must_use]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::MitmHostMatchers),
            2 => Some(Self::UrlRewrites),
            3 => Some(Self::HeaderRewrites),
            4 => Some(Self::BodyRegexRewrites),
            5 => Some(Self::JqFilters),
            6 => Some(Self::MapLocals),
            7 => Some(Self::ScriptTable),
            8 => Some(Self::BytecodeBlobPool),
            9 => Some(Self::EngineFingerprint),
            10 => Some(Self::DegradedSummary),
            _ => None,
        }
    }
}

/// Align `offset` upward to the next 8-byte boundary with overflow protection.
#[must_use]
pub const fn align_up_8(offset: usize) -> Option<usize> {
    match offset.checked_add(7) {
        Some(v) => Some(v & !7),
        None => None,
    }
}
