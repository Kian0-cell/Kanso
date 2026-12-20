//! Atomic shared-directory helpers for `xo-manifest-{gen}.json`,
//! `xo-active-gen.ptr`, and `xo-crash-marker.json`.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use xo_core::XoError;

/// Active generation pointer filename inside `shared_exchange_dir`.
pub const XO_ACTIVE_GEN_PTR_FILE: &str = "xo-active-gen.ptr";
/// Crash / memory-pressure marker filename inside `shared_exchange_dir`.
pub const XO_CRASH_MARKER_FILE: &str = "xo-crash-marker.json";

/// Pointer file written atomically alongside `xo-manifest-{gen}.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoActiveGenPtr {
    /// Active/target generation number.
    pub compile_gen: u64,
    /// Relative filename of the manifest (`xo-manifest-{gen}.json`).
    pub manifest_filename: String,
    /// Unix epoch timestamp when written.
    pub updated_at_unix: u64,
}

/// Crash or memory-pressure marker written prior to abrupt daemon termination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoCrashMarker {
    /// Unix epoch timestamp when recorded.
    pub ts_unix: u64,
    /// Machine-readable reason (`"memory_pressure"`, `"panic"`, `"watchdog"`).
    pub reason: String,
    /// Observed resident memory in bytes.
    pub mem_bytes: u64,
    /// Active connection count at marker time.
    pub active_conns: u32,
}

/// Atomically persist `bytes` to `dir/final_name` via `{final_name}.tmp -> sync_all -> rename`.
pub fn write_atomic_file(dir: &Path, final_name: &str, bytes: &[u8]) -> Result<PathBuf, XoError> {
    fs::create_dir_all(dir)?;
    let tmp_path = dir.join(format!("{final_name}.tmp"));
    let final_path = dir.join(final_name);

    let mut file = File::create(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// Atomically write `xo-active-gen.ptr`.
pub fn write_active_gen_ptr(dir: &Path, ptr: &XoActiveGenPtr) -> Result<PathBuf, XoError> {
    let bytes = serde_json::to_vec_pretty(ptr)
        .map_err(|e| XoError::IpcProtocol(format!("serialize active-gen ptr: {e}")))?;
    write_atomic_file(dir, XO_ACTIVE_GEN_PTR_FILE, &bytes)
}

/// Read `xo-active-gen.ptr` if present.
pub fn read_active_gen_ptr(dir: &Path) -> Result<Option<XoActiveGenPtr>, XoError> {
    let path = dir.join(XO_ACTIVE_GEN_PTR_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path)?;
    let ptr: XoActiveGenPtr = serde_json::from_slice(&bytes)
        .map_err(|e| XoError::IpcProtocol(format!("parse active-gen ptr: {e}")))?;
    Ok(Some(ptr))
}

/// Atomically write `xo-crash-marker.json`.
pub fn write_crash_marker(dir: &Path, marker: &XoCrashMarker) -> Result<PathBuf, XoError> {
    let bytes = serde_json::to_vec_pretty(marker)
        .map_err(|e| XoError::IpcProtocol(format!("serialize crash marker: {e}")))?;
    write_atomic_file(dir, XO_CRASH_MARKER_FILE, &bytes)
}

/// Read (and optionally clear) `xo-crash-marker.json`.
pub fn read_crash_marker(dir: &Path, clear: bool) -> Result<Option<XoCrashMarker>, XoError> {
    let path = dir.join(XO_CRASH_MARKER_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path)?;
    let marker: XoCrashMarker = serde_json::from_slice(&bytes)
        .map_err(|e| XoError::IpcProtocol(format!("parse crash marker: {e}")))?;
    if clear {
        let _ = fs::remove_file(&path);
    }
    Ok(Some(marker))
}
