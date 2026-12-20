//! Redacted diagnostic `.zip` bundle exporter (`zip 9.10.0`, fixes `RUSTSEC-2026-0548`)
//! with strict size cap, manifest SHA-256, and `enforce_header_consistency(true)` reader.

use std::io::{Cursor, Read, Write};

use sha2::{Digest, Sha256};
use xo_core::XoError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::pcapng::{XoRedactedPacket, encode_pcapng};
use crate::redact::redact_diagnostic_text;

/// Maximum uncompressed diagnostic bundle payload size (`16 MiB`).
pub const MAX_DIAG_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

/// Input sections packaged into the redacted diagnostic `.zip`.
#[derive(Debug, Clone, Default)]
pub struct XoDiagBundleInput {
    pub system_check_json: String,
    pub lint_report_json: String,
    pub xray_summary_json: String,
    pub crash_markers_json: String,
    pub packets: Vec<XoRedactedPacket>,
}

/// Export a strongly redacted diagnostic `.zip` archive in memory.
pub fn export_redacted_zip(input: &XoDiagBundleInput) -> Result<Vec<u8>, XoError> {
    let mut entries: Vec<(&str, Vec<u8>)> = vec![
        (
            "system_check.json",
            redact_diagnostic_text(&input.system_check_json).into_bytes(),
        ),
        (
            "lint_report.json",
            redact_diagnostic_text(&input.lint_report_json).into_bytes(),
        ),
        (
            "xray_summary.json",
            redact_diagnostic_text(&input.xray_summary_json).into_bytes(),
        ),
        (
            "crash_markers.json",
            redact_diagnostic_text(&input.crash_markers_json).into_bytes(),
        ),
    ];
    if !input.packets.is_empty() {
        entries.push(("trace_redacted.pcapng", encode_pcapng(&input.packets)));
    }

    let mut manifest_entries = serde_json::Map::new();
    let mut total_uncompressed = 0usize;
    for (name, bytes) in &entries {
        total_uncompressed = total_uncompressed
            .checked_add(bytes.len())
            .ok_or_else(|| XoError::DiagError("bundle size overflow".into()))?;
        if total_uncompressed > MAX_DIAG_BUNDLE_BYTES {
            return Err(XoError::DiagError("diagnostic bundle exceeded 16 MiB cap".into()));
        }
        let sha = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        manifest_entries.insert((*name).to_owned(), serde_json::Value::String(sha));
    }
    let manifest_bytes = serde_json::to_vec_pretty(&serde_json::json!({
        "brand": "Kanso · powered by Xo",
        "format": "xo-diag-v1",
        "sha256": manifest_entries,
    }))
    .map_err(|e| XoError::DiagError(format!("manifest encode: {e}")))?;

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("manifest.json", opts)
            .map_err(|e| XoError::DiagError(format!("zip start manifest: {e}")))?;
        zip.write_all(&manifest_bytes)?;
        for (name, bytes) in entries {
            zip.start_file(name, opts)
                .map_err(|e| XoError::DiagError(format!("zip start {name}: {e}")))?;
            zip.write_all(&bytes)?;
        }
        zip.finish()
            .map_err(|e| XoError::DiagError(format!("zip finish: {e}")))?;
    }
    Ok(cursor.into_inner())
}

/// Safely read and inspect entries inside a diagnostic `.zip` with
/// `enforce_header_consistency(true)` (mitigates zip cloaking `CVE-2026-115905`).
pub fn verify_and_extract_zip(zip_bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, XoError> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| XoError::DiagError(format!("zip open failed: {e}")))?;
    let read_opts = zip::read::ZipReadOptions::new().enforce_header_consistency(true);

    let mut out = Vec::with_capacity(archive.len());
    let mut total = 0usize;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index_with_options(i, read_opts.clone())
            .map_err(|e| XoError::DiagError(format!("zip entry {i}: {e}")))?;
        let name = file
            .name()
            .map_err(|e| XoError::DiagError(format!("zip entry name invalid: {e}")))?
            .into_owned();
        let cap = MAX_DIAG_BUNDLE_BYTES.saturating_sub(total).saturating_add(1);
        let mut buf = Vec::new();
        file.by_ref().take(cap as u64).read_to_end(&mut buf)?;
        total = total
            .checked_add(buf.len())
            .ok_or_else(|| XoError::DiagError("zip extract overflow".into()))?;
        if total > MAX_DIAG_BUNDLE_BYTES {
            return Err(XoError::DiagError("zip bomb detected: exceeds 16 MiB".into()));
        }
        out.push((name, buf));
    }
    Ok(out)
}
