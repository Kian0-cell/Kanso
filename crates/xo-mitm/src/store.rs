//! Read-only `mmap` loader and strict integrity verifier for `XOMOD1` (`xo-modules-{gen}.bin`).
//!
//! Deliberately self-contained (does NOT depend on offline `xo-module`) so `xo-ffi`
//! stays free of module parsing dependencies.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xo_core::XoError;

pub const XO_MOD_MAGIC: [u8; 6] = *b"XOMOD1";
pub const XO_MOD_FORMAT_VERSION: u16 = 1;
pub const XO_MOD_HEADER_LEN: usize = 64;
pub const XO_MOD_SECTION_ENTRY_LEN: usize = 24;
pub const XO_QUICKJS_ENGINE_FINGERPRINT: &str = "rquickjs-0.15.0:quickjs-ng:le:v1";

/// Decoded `[MITM]` host matcher sets from `XOMOD1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XoMitmHostMatchers {
    pub includes: Vec<String>,
    pub excludes: Vec<String>,
}

/// Decoded URL rewrite entry stored in `XOMOD1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum XoStoredUrlAction {
    Redirect302 { target: String },
    Redirect307 { target: String },
    Header { target: String },
    Reject,
    RejectDrop,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStoredUrlRule {
    pub pattern: String,
    pub action: XoStoredUrlAction,
    pub source_line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoStoredPhase {
    Request,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum XoStoredHeaderOp {
    Add { name: String, value: String },
    Del { name: String },
    Replace { name: String, value: String },
    ReplaceRegex {
        name: String,
        pattern: String,
        replacement: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStoredHeaderRule {
    pub phase: XoStoredPhase,
    pub url_pattern: String,
    pub op: XoStoredHeaderOp,
    pub source_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStoredBodyRegexRule {
    pub phase: XoStoredPhase,
    pub url_pattern: String,
    pub pattern: String,
    pub replacement: String,
    pub source_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStoredJqRule {
    pub phase: XoStoredPhase,
    pub url_pattern: String,
    pub expr: String,
    pub source_line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoStoredDialect {
    Surge,
    Loon,
    QuantumultX,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XoStoredScriptKind {
    HttpRequest,
    HttpResponse,
    EchoResponse,
    Cron,
    Event,
    Generic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStoredScriptEntry {
    pub name: String,
    pub dialect: XoStoredDialect,
    pub kind: XoStoredScriptKind,
    pub pattern: String,
    pub requires_body: bool,
    pub binary_body_mode: bool,
    pub max_size_bytes: Option<usize>,
    pub timeout_ms: u64,
    pub argument: Option<String>,
    pub bytecode_offset: u64,
    pub bytecode_len: u64,
}

/// Verified, read-only mapped `XOMOD1` runtime bundle.
pub struct XoModuleStore {
    mmap: Mmap,
    pub compile_gen: u64,
    pub hosts: XoMitmHostMatchers,
    pub url_rewrites: Vec<XoStoredUrlRule>,
    pub header_rewrites: Vec<XoStoredHeaderRule>,
    pub body_regex_rewrites: Vec<XoStoredBodyRegexRule>,
    pub jq_filters: Vec<XoStoredJqRule>,
    pub scripts: Vec<XoStoredScriptEntry>,
    bytecode_range: Option<(usize, usize)>,
}

impl XoModuleStore {
    /// Open, memory-map, and strictly validate `xo-modules-{gen}.bin`.
    pub fn open(path: &Path) -> Result<Self, XoError> {
        let file = File::open(path)?;
        // SAFETY: The XOMOD1 artifact is immutable after atomic rename (never modified in place).
        // All reads are bounds-checked before slicing.
        #[allow(unsafe_code)]
        let mmap = unsafe { Mmap::map(&file)? };
        Self::from_mmap(mmap)
    }

    /// Validate a mapped `XOMOD1` buffer (checks magic, version, SHA-256, alignment,
    /// section overlaps, and QuickJS engine fingerprint).
    fn from_mmap(mmap: Mmap) -> Result<Self, XoError> {
        let buf: &[u8] = &mmap;
        if buf.len() < XO_MOD_HEADER_LEN {
            return Err(XoError::BinBounds("XOMOD1 shorter than header".into()));
        }
        let magic = buf.get(0..6).ok_or(XoError::BinMagic)?;
        if magic != XO_MOD_MAGIC {
            return Err(XoError::BinMagic);
        }
        let ver = read_u16(buf, 6)?;
        if ver != XO_MOD_FORMAT_VERSION {
            return Err(XoError::BinVersion(ver));
        }
        let compile_gen = read_u64(buf, 8)?;
        let section_count = read_u32(buf, 20)? as usize;
        let total_len = read_u64(buf, 24)? as usize;
        if total_len != buf.len() {
            return Err(XoError::BinBounds(format!(
                "total_len {total_len} != file len {}",
                buf.len()
            )));
        }
        let expected_sha = buf
            .get(32..64)
            .ok_or_else(|| XoError::BinBounds("missing sha256 header".into()))?;
        let payload = buf
            .get(XO_MOD_HEADER_LEN..total_len)
            .ok_or_else(|| XoError::BinBounds("payload slice invalid".into()))?;
        let actual_sha = Sha256::digest(payload);
        if actual_sha.as_slice() != expected_sha {
            return Err(XoError::BinChecksum);
        }

        let dir_bytes = section_count
            .checked_mul(XO_MOD_SECTION_ENTRY_LEN)
            .ok_or_else(|| XoError::BinBounds("section directory overflow".into()))?;
        let dir_end = XO_MOD_HEADER_LEN
            .checked_add(dir_bytes)
            .ok_or_else(|| XoError::BinBounds("dir_end overflow".into()))?;
        if dir_end > total_len {
            return Err(XoError::BinBounds("section directory exceeds file".into()));
        }

        let mut sections: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(section_count);
        for i in 0..section_count {
            let entry_off = XO_MOD_HEADER_LEN
                .checked_add(
                    i.checked_mul(XO_MOD_SECTION_ENTRY_LEN)
                        .ok_or_else(|| XoError::BinBounds("entry offset overflow".into()))?,
                )
                .ok_or_else(|| XoError::BinBounds("entry offset overflow".into()))?;
            let kind = read_u32(buf, entry_off)?;
            let off = read_u64(buf, entry_off + 8)? as usize;
            let len = read_u64(buf, entry_off + 16)? as usize;
            if !off.is_multiple_of(8) {
                return Err(XoError::BinBounds(format!("section {kind} unaligned offset {off}")));
            }
            let end = off
                .checked_add(len)
                .ok_or_else(|| XoError::BinBounds("section end overflow".into()))?;
            if off < dir_end || end > total_len {
                return Err(XoError::BinBounds(format!("section {kind} out of bounds")));
            }
            sections.insert(kind, (off, len));
            if len > 0 {
                ranges.push((off, end));
            }
        }

        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            if let [a, b] = pair
                && a.1 > b.0
            {
                return Err(XoError::BinBounds("overlapping XOMOD1 sections".into()));
            }
        }

        // Verify QuickJS bytecode engine fingerprint strictly before trusting any blob.
        let fp_slice = section_slice(buf, &sections, 9)?;
        let actual_fp = std::str::from_utf8(fp_slice)
            .map_err(|_| XoError::BinCorrupt("invalid engine fingerprint utf8".into()))?;
        if actual_fp != XO_QUICKJS_ENGINE_FINGERPRINT {
            return Err(XoError::ModuleBytecodeMismatch {
                expected: XO_QUICKJS_ENGINE_FINGERPRINT.to_owned(),
                actual: actual_fp.to_owned(),
            });
        }

        let hosts: XoMitmHostMatchers = parse_json_section(buf, &sections, 1)?;
        let url_rewrites: Vec<XoStoredUrlRule> = parse_json_section(buf, &sections, 2)?;
        let header_rewrites: Vec<XoStoredHeaderRule> = parse_json_section(buf, &sections, 3)?;
        let body_regex_rewrites: Vec<XoStoredBodyRegexRule> =
            parse_json_section(buf, &sections, 4)?;
        let jq_filters: Vec<XoStoredJqRule> = parse_json_section(buf, &sections, 5)?;
        let scripts: Vec<XoStoredScriptEntry> = parse_json_section(buf, &sections, 7)?;
        let bytecode_range = sections.get(&8).copied();

        Ok(Self {
            mmap,
            compile_gen,
            hosts,
            url_rewrites,
            header_rewrites,
            body_regex_rewrites,
            jq_filters,
            scripts,
            bytecode_range,
        })
    }

    /// Borrow a verified precompiled QuickJS bytecode slice for a script entry.
    pub fn script_bytecode(&self, entry: &XoStoredScriptEntry) -> Result<&[u8], XoError> {
        let Some((base, pool_len)) = self.bytecode_range else {
            return Err(XoError::BinBounds("missing bytecode pool section".into()));
        };
        let rel_off = entry.bytecode_offset as usize;
        let len = entry.bytecode_len as usize;
        let rel_end = rel_off
            .checked_add(len)
            .ok_or_else(|| XoError::BinBounds("bytecode slice overflow".into()))?;
        if rel_end > pool_len {
            return Err(XoError::BinBounds("bytecode slice exceeds pool".into()));
        }
        let abs_start = base
            .checked_add(rel_off)
            .ok_or_else(|| XoError::BinBounds("abs_start overflow".into()))?;
        let abs_end = abs_start
            .checked_add(len)
            .ok_or_else(|| XoError::BinBounds("abs_end overflow".into()))?;
        self.mmap
            .get(abs_start..abs_end)
            .ok_or_else(|| XoError::BinBounds("bytecode slice out of mmap".into()))
    }
}

fn section_slice<'a>(
    buf: &'a [u8],
    sections: &BTreeMap<u32, (usize, usize)>,
    kind: u32,
) -> Result<&'a [u8], XoError> {
    let Some(&(off, len)) = sections.get(&kind) else {
        return Err(XoError::BinCorrupt(format!("missing XOMOD1 section {kind}")));
    };
    let end = off
        .checked_add(len)
        .ok_or_else(|| XoError::BinBounds("section end overflow".into()))?;
    buf.get(off..end)
        .ok_or_else(|| XoError::BinBounds("section slice invalid".into()))
}

fn parse_json_section<T: for<'de> Deserialize<'de>>(
    buf: &[u8],
    sections: &BTreeMap<u32, (usize, usize)>,
    kind: u32,
) -> Result<T, XoError> {
    let slice = section_slice(buf, sections, kind)?;
    serde_json::from_slice(slice)
        .map_err(|e| XoError::BinCorrupt(format!("section {kind} json error: {e}")))
}

fn read_u16(buf: &[u8], off: usize) -> Result<u16, XoError> {
    let b = buf
        .get(off..off + 2)
        .ok_or_else(|| XoError::BinBounds("u16 oob".into()))?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(b);
    Ok(u16::from_le_bytes(arr))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, XoError> {
    let b = buf
        .get(off..off + 4)
        .ok_or_else(|| XoError::BinBounds("u32 oob".into()))?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(b);
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, XoError> {
    let b = buf
        .get(off..off + 8)
        .ok_or_else(|| XoError::BinBounds("u64 oob".into()))?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(b);
    Ok(u64::from_le_bytes(arr))
}
