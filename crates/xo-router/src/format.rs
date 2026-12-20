//! Zero-tolerance `XORULE` header, section directory, alignment, overlap, and SHA-256 validator.

use sha2::{Digest, Sha256};
use xo_core::bin_format::{
    XO_RUNTIME_FORMAT_VERSION, XO_RUNTIME_HEADER_LEN, XO_RUNTIME_MAGIC,
    XO_RUNTIME_SECTION_ALIGN, XO_RUNTIME_SECTION_ENTRY_LEN, XoRuntimeFlags, XoSectionEntry,
    XoSectionKind,
};
use xo_core::XoError;

/// Validated 64-byte `XORULE` file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XoHeader {
    /// Format version (`1`).
    pub format_version: u16,
    /// Feature flags bitmask.
    pub flags: XoRuntimeFlags,
    /// Number of section entries in the directory.
    pub section_count: u32,
    /// Monotonic compile generation ID.
    pub compile_gen: u64,
    /// Total expected file byte length.
    pub total_len: u64,
    /// SHA-256 over bytes `0x40..total_len`.
    pub payload_sha256: [u8; 32],
}

/// Read little-endian `u16` safely without panicking or slicing unchecked.
#[must_use]
pub fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

/// Read little-endian `u32` safely without panicking or slicing unchecked.
#[must_use]
pub fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

/// Read little-endian `u64` safely without panicking or slicing unchecked.
#[must_use]
pub fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// Validate magic, version, `total_len == bytes.len()`, and `payload_sha256`.
pub fn parse_and_validate_header(bytes: &[u8]) -> Result<XoHeader, XoError> {
    if bytes.len() < XO_RUNTIME_HEADER_LEN {
        return Err(XoError::BinBounds("file shorter than 64-byte header".into()));
    }
    let magic = bytes
        .get(0..6)
        .ok_or_else(|| XoError::BinBounds("missing magic bytes".into()))?;
    if magic != XO_RUNTIME_MAGIC {
        return Err(XoError::BinMagic);
    }

    let format_version =
        read_u16_le(bytes, 6).ok_or_else(|| XoError::BinBounds("missing version".into()))?;
    if format_version != XO_RUNTIME_FORMAT_VERSION {
        return Err(XoError::BinVersion(format_version));
    }

    let flags = XoRuntimeFlags(
        read_u32_le(bytes, 8).ok_or_else(|| XoError::BinBounds("missing flags".into()))?,
    );
    let section_count = read_u32_le(bytes, 12)
        .ok_or_else(|| XoError::BinBounds("missing section_count".into()))?;
    let compile_gen =
        read_u64_le(bytes, 16).ok_or_else(|| XoError::BinBounds("missing compile_gen".into()))?;
    let total_len =
        read_u64_le(bytes, 24).ok_or_else(|| XoError::BinBounds("missing total_len".into()))?;

    let sha_slice = bytes
        .get(32..64)
        .ok_or_else(|| XoError::BinBounds("missing sha256".into()))?;
    let mut payload_sha256 = [0u8; 32];
    payload_sha256.copy_from_slice(sha_slice);

    if total_len != bytes.len() as u64 {
        return Err(XoError::BinBounds(format!(
            "total_len {total_len} != actual file len {}",
            bytes.len()
        )));
    }

    let payload = bytes
        .get(XO_RUNTIME_HEADER_LEN..)
        .ok_or_else(|| XoError::BinBounds("missing payload slice".into()))?;
    let actual_sha = Sha256::digest(payload);
    if actual_sha.as_slice() != payload_sha256 {
        return Err(XoError::BinChecksum);
    }

    Ok(XoHeader {
        format_version,
        flags,
        section_count,
        compile_gen,
        total_len,
        payload_sha256,
    })
}

/// Validate every section entry for known kind, `offset >= 0x40`, 8-byte alignment,
/// checked bounds within `total_len`, and zero overlaps (including with directory).
pub fn validate_sections(bytes: &[u8], header: &XoHeader) -> Result<Vec<XoSectionEntry>, XoError> {
    let dir_bytes = (header.section_count as usize)
        .checked_mul(XO_RUNTIME_SECTION_ENTRY_LEN)
        .ok_or_else(|| XoError::BinBounds("section directory size overflow".into()))?;
    let dir_end = XO_RUNTIME_HEADER_LEN
        .checked_add(dir_bytes)
        .ok_or_else(|| XoError::BinBounds("section directory end overflow".into()))?;
    if (dir_end as u64) > header.total_len {
        return Err(XoError::BinBounds(
            "section directory extends past total_len".into(),
        ));
    }

    let mut entries = Vec::with_capacity(header.section_count as usize);
    for i in 0..(header.section_count as usize) {
        let base = XO_RUNTIME_HEADER_LEN
            .checked_add(
                i.checked_mul(XO_RUNTIME_SECTION_ENTRY_LEN)
                    .ok_or_else(|| XoError::BinBounds("section index overflow".into()))?,
            )
            .ok_or_else(|| XoError::BinBounds("section offset overflow".into()))?;
        let raw_kind = read_u32_le(bytes, base)
            .ok_or_else(|| XoError::BinBounds("truncated section kind".into()))?;
        let kind = XoSectionKind::from_u32(raw_kind)
            .ok_or_else(|| XoError::BinCorrupt(format!("unknown section kind {raw_kind}")))?;
        let flags = read_u32_le(bytes, base + 4)
            .ok_or_else(|| XoError::BinBounds("truncated section flags".into()))?;
        let offset = read_u64_le(bytes, base + 8)
            .ok_or_else(|| XoError::BinBounds("truncated section offset".into()))?;
        let len = read_u64_le(bytes, base + 16)
            .ok_or_else(|| XoError::BinBounds("truncated section len".into()))?;

        if offset < (dir_end as u64) {
            return Err(XoError::BinBounds(format!(
                "section {kind:?} offset {offset} overlaps header/directory ({dir_end})"
            )));
        }
        if offset % XO_RUNTIME_SECTION_ALIGN != 0 {
            return Err(XoError::BinBounds(format!(
                "section {kind:?} offset {offset} is not 8-byte aligned"
            )));
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| XoError::BinBounds(format!("section {kind:?} offset+len overflow")))?;
        if end > header.total_len {
            return Err(XoError::BinBounds(format!(
                "section {kind:?} end {end} exceeds total_len {}",
                header.total_len
            )));
        }
        entries.push(XoSectionEntry {
            kind,
            flags,
            offset,
            len,
        });
    }

    // Check pairwise overlaps after sorting by offset.
    let mut sorted = entries.clone();
    sorted.sort_by_key(|e| (e.offset, e.len));
    let mut prev_end = dir_end as u64;
    for e in sorted {
        if e.offset < prev_end {
            return Err(XoError::BinBounds(format!(
                "section {:?} at {} overlaps previous end {prev_end}",
                e.kind, e.offset
            )));
        }
        prev_end = e
            .offset
            .checked_add(e.len)
            .ok_or_else(|| XoError::BinBounds("section end overflow".into()))?;
    }

    Ok(entries)
}
