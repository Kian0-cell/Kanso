//! `xo-cli compile <config-path> --out <dir> --gen <N>`

use std::fs;
use std::path::Path;

use serde::Serialize;
use xo_core::{XoCompileReport, XoError, XoOverrideOp, XoRulePreset, XoYamlLimits};
use xo_sub::{
    XoCompileOptions, XoMetaDb, apply_preset, compile_runtime_artifacts, lint_profile,
    merge_overrides, write_artifacts_atomic,
};

use super::load_profile_auto;

#[derive(Debug, Serialize)]
struct CompileOutput {
    ok: bool,
    runtime_path: String,
    manifest_path: String,
    meta_db_path: String,
    report: XoCompileReport,
}

pub fn run(
    config_path: &Path,
    out_dir: &Path,
    compile_gen: u64,
    override_file: Option<&Path>,
    preset: XoRulePreset,
    low_mem: bool,
    json_out: bool,
) -> Result<(), XoError> {
    let limits = if low_mem || cfg!(feature = "ios-low-mem") {
        XoYamlLimits::low_mem()
    } else {
        XoYamlLimits::default()
    };

    let (base_profile, _fmt, mut lint_issues, _import_warnings) =
        load_profile_auto(config_path, &limits)?;

    let profile = apply_preset(base_profile, preset);

    let ops: Vec<XoOverrideOp> = match override_file {
        Some(p) => {
            let text = fs::read_to_string(p)?;
            serde_json::from_str(&text)
                .map_err(|e| XoError::OverrideInvalid(format!("override JSON parse error: {e}")))?
        }
        None => Vec::new(),
    };

    let merged = merge_overrides(&profile, &ops);
    let mut lint = lint_profile(&merged)?;
    lint_issues.append(&mut lint);

    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen,
            low_mem,
            lint_issues: lint_issues.clone(),
        },
    )?;

    let written = write_artifacts_atomic(out_dir, &artifacts)?;
    let meta_db_path = out_dir.join("xo-meta.db");
    let mut meta_db = XoMetaDb::open(&meta_db_path)?;
    meta_db.record_generation(&artifacts, &merged.tracked_ops, &lint_issues)?;

    let output = CompileOutput {
        ok: true,
        runtime_path: written.runtime_path.display().to_string(),
        manifest_path: written.manifest_path.display().to_string(),
        meta_db_path: meta_db_path.display().to_string(),
        report: artifacts.report,
    };

    if json_out {
        let s = serde_json::to_string_pretty(&output)
            .map_err(|e| XoError::Io(format!("json encode: {e}")))?;
        println!("{s}");
    } else {
        println!(
            "COMPILED gen={} rules={} segments={} size={}B sha256={} -> {}",
            output.report.compile_gen,
            output.report.rule_count,
            output.report.segment_count,
            output.report.binary_bytes,
            output.report.payload_sha256.get(..16).unwrap_or(&output.report.payload_sha256),
            output.runtime_path
        );
    }
    Ok(())
}
