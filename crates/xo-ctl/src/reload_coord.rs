//! Six-step atomic hot-reload coordinator ensuring `xo-meta.db` never drifts ahead
//! of the daemon's active `compile_gen`.

use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xo_core::{XoError, XoOverrideOp, XoRulePreset};
use xo_ipc::{
    XoActiveGenPtr, XoIpcClient, XoIpcMessage, XoIpcReloadClosePolicy, write_active_gen_ptr,
    write_atomic_file,
};
use xo_sub::{
    XoCompileOptions, XoMetaDb, apply_preset, compile_runtime_artifacts, lint_profile,
    merge_overrides,
};

use crate::paths::XoDataPaths;

/// Result of a coordinated hot-reload attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoReloadOutcome {
    /// New generation number when committed (`None` if rejected).
    pub active_gen: u64,
    /// Whether the daemon accepted and switched to `target_gen`.
    pub accepted: bool,
    /// Optional rejection error code reported by the daemon.
    pub error_code: Option<String>,
    /// Optional rejection message reported by the daemon.
    pub error_msg: Option<String>,
    /// Non-fatal compiler/daemon warnings.
    pub warnings: Vec<String>,
}

/// Execute the 6-step atomic hot-reload sequence:
/// 1. Apply preset + override merge + lint + compile `target_gen` (`> active_gen`)
/// 2. Atomically write `xo-runtime-{gen}.bin` & `xo-manifest-{gen}.json` (`tmp -> sync_all -> rename`)
/// 3. Update `xo-active-gen.ptr` hint
/// 4. Send IPC `ReloadConfig` and await `ReloadAck`
/// 5. On `ok == true`: record `target_gen` inside `xo-meta.db` (retaining recent generations)
/// 6. On `ok == false`: keep `xo-meta.db` untouched and delete unactivated temp artifacts
#[allow(clippy::too_many_arguments)]
pub async fn coordinate_hot_reload(
    paths: &XoDataPaths,
    meta_db: &mut XoMetaDb,
    client: &XoIpcClient,
    profile: &xo_core::XoProfileIR,
    preset: XoRulePreset,
    overrides: &[XoOverrideOp],
    active_gen: u64,
    close_policy: XoIpcReloadClosePolicy,
    low_mem: bool,
    timeout: Duration,
) -> Result<XoReloadOutcome, XoError> {
    let target_gen = active_gen
        .checked_add(1)
        .ok_or_else(|| XoError::ReloadRejected("compile_gen overflow".into()))?;

    let prepared = apply_preset(profile.clone(), preset);
    let merged = merge_overrides(&prepared, overrides);
    let lint_issues = lint_profile(&merged)?;
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen: target_gen,
            low_mem,
            lint_issues: lint_issues.clone(),
        },
    )?;

    let bin_name = format!("xo-runtime-{target_gen}.bin");
    let manifest_name = format!("xo-manifest-{target_gen}.json");
    let bin_path = write_atomic_file(paths.shared_exchange_dir(), &bin_name, &artifacts.runtime_bytes)?;
    let manifest_bytes = serde_json::to_vec_pretty(&artifacts.report)
        .map_err(|e| XoError::IpcProtocol(format!("serialize manifest: {e}")))?;
    let manifest_path =
        write_atomic_file(paths.shared_exchange_dir(), &manifest_name, &manifest_bytes)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = write_active_gen_ptr(
        paths.shared_exchange_dir(),
        &XoActiveGenPtr {
            compile_gen: target_gen,
            manifest_filename: manifest_name.clone(),
            updated_at_unix: ts,
        },
    );

    let resp = client
        .request(
            &XoIpcMessage::ReloadConfig {
                target_gen,
                manifest_path: manifest_path.to_string_lossy().into_owned(),
                close_policy,
            },
            timeout,
        )
        .await?;

    match resp {
        XoIpcMessage::ReloadAck {
            compile_gen,
            ok,
            error_code: _,
            error_msg: _,
            warnings,
        } if ok && compile_gen == target_gen => {
            meta_db.record_generation(&artifacts, &merged.tracked_ops, &lint_issues)?;
            Ok(XoReloadOutcome {
                active_gen: target_gen,
                accepted: true,
                error_code: None,
                error_msg: None,
                warnings,
            })
        }
        XoIpcMessage::ReloadAck {
            error_code,
            error_msg,
            warnings,
            ..
        } => {
            // Rollback: leave xo-meta.db untouched on active_gen and remove unactivated files.
            let _ = fs::remove_file(&bin_path);
            let _ = fs::remove_file(&manifest_path);
            Ok(XoReloadOutcome {
                active_gen,
                accepted: false,
                error_code,
                error_msg,
                warnings,
            })
        }
        other => {
            let _ = fs::remove_file(&bin_path);
            let _ = fs::remove_file(&manifest_path);
            Err(XoError::IpcProtocol(format!(
                "expected ReloadAck, got msg_type {}",
                other.msg_type()
            )))
        }
    }
}
