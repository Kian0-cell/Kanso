//! Atomic `XOMOD1` compiler producing `xo-modules-{gen}.bin` with `SHA-256`
//! integrity header and 8-byte aligned sections.
//!
//! Strictly strips `XoScriptExecHost::HostAppOnly` scripts (Gate #3) so `cron`
//! and panel tasks NEVER enter the extension runtime artifact.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xo_core::XoError;

use crate::bytecode::{compile_js_to_bytecode, engine_fingerprint};
use crate::format::{
    XO_MOD_FLAG_LOW_MEM, XO_MOD_FORMAT_VERSION, XO_MOD_HEADER_LEN, XO_MOD_MAGIC,
    XO_MOD_SECTION_ENTRY_LEN, XoModSectionKind, align_up_8,
};
use crate::ir::{
    XoBodyRegexRule, XoDegradedItem, XoHeaderRewriteRule, XoJqFilterRule, XoMapLocalRule,
    XoModuleDialect, XoModuleIR, XoScriptExecHost, XoScriptKind, XoUrlRewriteRule,
};
use crate::mitm_merge::merge_mitm_hosts;

/// Compiled data-plane script table entry stored in `XOMOD1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoCompiledScriptEntry {
    pub name: String,
    pub dialect: XoModuleDialect,
    pub kind: XoScriptKind,
    pub pattern: String,
    pub requires_body: bool,
    pub binary_body_mode: bool,
    pub max_size_bytes: Option<usize>,
    pub timeout_ms: u64,
    pub argument: Option<String>,
    pub bytecode_offset: u64,
    pub bytecode_len: u64,
}

/// Output summary produced by `compile_modules`.
#[derive(Debug, Clone)]
pub struct XoCompiledModules {
    pub compile_gen: u64,
    pub bundle_bytes: Vec<u8>,
    pub payload_sha256_hex: String,
    pub data_plane_script_count: usize,
    pub stripped_host_app_scripts: Vec<String>,
}

/// Compile one or more parsed modules into a deterministic `XOMOD1` binary.
pub fn compile_modules(
    modules: &[XoModuleIR],
    compile_gen: u64,
    low_mem: bool,
) -> Result<XoCompiledModules, XoError> {
    let hosts = merge_mitm_hosts(modules);
    let mut url_rewrites: Vec<XoUrlRewriteRule> = Vec::new();
    let mut header_rewrites: Vec<XoHeaderRewriteRule> = Vec::new();
    let mut body_regex_rewrites: Vec<XoBodyRegexRule> = Vec::new();
    let mut jq_filters: Vec<XoJqFilterRule> = Vec::new();
    let mut map_locals: Vec<XoMapLocalRule> = Vec::new();
    let mut script_entries: Vec<XoCompiledScriptEntry> = Vec::new();
    let mut bytecode_blob: Vec<u8> = Vec::new();
    let mut degraded: Vec<XoDegradedItem> = Vec::new();
    let mut stripped_host_app_scripts: Vec<String> = Vec::new();

    for m in modules {
        url_rewrites.extend(m.url_rewrites.iter().cloned());
        header_rewrites.extend(m.header_rewrites.iter().cloned());
        body_regex_rewrites.extend(m.body_regex_rewrites.iter().cloned());
        jq_filters.extend(m.jq_filters.iter().cloned());
        map_locals.extend(m.map_locals.iter().cloned());
        degraded.extend(m.degraded_items.iter().cloned());

        for s in &m.scripts {
            // Gate #3: NEVER emit HostAppOnly (cron / event / panel) scripts into XOMOD1.
            if s.exec_host == XoScriptExecHost::HostAppOnly {
                stripped_host_app_scripts.push(s.name.clone());
                continue;
            }
            let (bc_off, bc_len) = if let Some(ref src) = s.inline_source {
                let bc = compile_js_to_bytecode(&s.name, src)?;
                let off = bytecode_blob.len() as u64;
                let len = bc.len() as u64;
                bytecode_blob.extend_from_slice(&bc);
                (off, len)
            } else {
                (0, 0)
            };
            script_entries.push(XoCompiledScriptEntry {
                name: s.name.clone(),
                dialect: s.dialect,
                kind: s.kind,
                pattern: s.pattern.clone(),
                requires_body: s.requires_body,
                binary_body_mode: s.binary_body_mode,
                max_size_bytes: s.max_size_bytes,
                timeout_ms: s.timeout_ms,
                argument: s.argument.clone(),
                bytecode_offset: bc_off,
                bytecode_len: bc_len,
            });
        }
    }

    let sections: Vec<(XoModSectionKind, Vec<u8>)> = vec![
        (XoModSectionKind::MitmHostMatchers, to_json_vec(&hosts)?),
        (XoModSectionKind::UrlRewrites, to_json_vec(&url_rewrites)?),
        (XoModSectionKind::HeaderRewrites, to_json_vec(&header_rewrites)?),
        (XoModSectionKind::BodyRegexRewrites, to_json_vec(&body_regex_rewrites)?),
        (XoModSectionKind::JqFilters, to_json_vec(&jq_filters)?),
        (XoModSectionKind::MapLocals, to_json_vec(&map_locals)?),
        (XoModSectionKind::ScriptTable, to_json_vec(&script_entries)?),
        (XoModSectionKind::BytecodeBlobPool, bytecode_blob),
        (
            XoModSectionKind::EngineFingerprint,
            engine_fingerprint().as_bytes().to_vec(),
        ),
        (XoModSectionKind::DegradedSummary, to_json_vec(&degraded)?),
    ];

    let dir_len = sections
        .len()
        .checked_mul(XO_MOD_SECTION_ENTRY_LEN)
        .ok_or_else(|| XoError::BinBounds("section directory overflow".into()))?;
    let mut cursor = align_up_8(
        XO_MOD_HEADER_LEN
            .checked_add(dir_len)
            .ok_or_else(|| XoError::BinBounds("header + directory overflow".into()))?,
    )
    .ok_or_else(|| XoError::BinBounds("alignment overflow".into()))?;

    let mut dir_bytes = Vec::with_capacity(dir_len);
    let mut body_bytes = Vec::new();
    for (kind, data) in &sections {
        let aligned = align_up_8(cursor)
            .ok_or_else(|| XoError::BinBounds("section offset overflow".into()))?;
        let pad = aligned.saturating_sub(cursor);
        body_bytes.resize(body_bytes.len().saturating_add(pad), 0u8);
        cursor = aligned;

        dir_bytes.extend_from_slice(&(*kind as u32).to_le_bytes());
        dir_bytes.extend_from_slice(&0u32.to_le_bytes());
        dir_bytes.extend_from_slice(&(cursor as u64).to_le_bytes());
        dir_bytes.extend_from_slice(&(data.len() as u64).to_le_bytes());

        body_bytes.extend_from_slice(data);
        cursor = cursor
            .checked_add(data.len())
            .ok_or_else(|| XoError::BinBounds("payload size overflow".into()))?;
    }

    let payload_len = dir_bytes
        .len()
        .checked_add(body_bytes.len())
        .ok_or_else(|| XoError::BinBounds("payload overflow".into()))?;
    let data_offset = align_up_8(
        XO_MOD_HEADER_LEN
            .checked_add(dir_len)
            .ok_or_else(|| XoError::BinBounds("data offset overflow".into()))?,
    )
    .ok_or_else(|| XoError::BinBounds("alignment overflow".into()))?;
    let header_pad = data_offset.saturating_sub(XO_MOD_HEADER_LEN + dir_len);

    let mut payload = Vec::with_capacity(payload_len.saturating_add(header_pad));
    payload.extend_from_slice(&dir_bytes);
    payload.resize(payload.len().saturating_add(header_pad), 0u8);
    payload.extend_from_slice(&body_bytes);

    let total_len = XO_MOD_HEADER_LEN
        .checked_add(payload.len())
        .ok_or_else(|| XoError::BinBounds("total len overflow".into()))?;
    let digest = Sha256::digest(&payload);
    let mut sha = [0u8; 32];
    sha.copy_from_slice(digest.as_slice());

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&XO_MOD_MAGIC);
    out.extend_from_slice(&XO_MOD_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&compile_gen.to_le_bytes());
    out.extend_from_slice(&(if low_mem { XO_MOD_FLAG_LOW_MEM } else { 0u32 }).to_le_bytes());
    out.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    out.extend_from_slice(&(total_len as u64).to_le_bytes());
    out.extend_from_slice(&sha);
    out.extend_from_slice(&payload);

    let hex = sha.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok(XoCompiledModules {
        compile_gen,
        bundle_bytes: out,
        payload_sha256_hex: hex,
        data_plane_script_count: script_entries.len(),
        stripped_host_app_scripts,
    })
}

/// Atomically write `xo-modules-{gen}.bin` via `tmp -> sync_all -> rename`.
pub fn write_modules_atomic(
    out_dir: &Path,
    compiled: &XoCompiledModules,
) -> Result<PathBuf, XoError> {
    fs::create_dir_all(out_dir)?;
    let final_path = out_dir.join(format!("xo-modules-{}.bin", compiled.compile_gen));
    let tmp_path = out_dir.join(format!(".xo-modules-{}.bin.tmp", compiled.compile_gen));
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&compiled.bundle_bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

fn to_json_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, XoError> {
    serde_json::to_vec(value).map_err(|e| XoError::BinCorrupt(format!("json encode: {e}")))
}
