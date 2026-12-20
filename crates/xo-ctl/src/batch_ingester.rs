//! Idempotent batch ingester scanning `xo-stat-*.bin` inside `shared_exchange_dir`.
//!
//! Guarantees:
//! - Skips `.tmp` in-progress files.
//! - Quarantines corrupt/checksum-mismatched files into `corrupt/` without halting.
//! - Deletes the original batch file **strictly after** SQLite `COMMIT` succeeds.

use std::fs;

use tracing::warn;
use xo_core::XoError;
use xo_ipc::XoStatBatch;

use crate::paths::XoDataPaths;
use crate::stats_db::XoStatsDb;

/// Summary returned after one ingest sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XoIngestSummary {
    /// Files newly committed into `xo-stats.db`.
    pub ingested: usize,
    /// Files skipped as duplicate `(boot_id, batch_seq)` (still removed safely).
    pub duplicates: usize,
    /// Corrupt files moved into `corrupt/`.
    pub quarantined: usize,
}

/// Scan `paths.shared_exchange_dir()` for `xo-stat-*.bin`, ingest idempotently, and clean up.
pub fn ingest_pending_batches(
    paths: &XoDataPaths,
    db: &mut XoStatsDb,
) -> Result<XoIngestSummary, XoError> {
    let mut summary = XoIngestSummary::default();
    let dir = paths.shared_exchange_dir();
    if !dir.exists() {
        return Ok(summary);
    }

    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("xo-stat-") && name.ends_with(".bin") {
            files.push(entry.path());
        }
    }
    files.sort();

    for path in files {
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                warn!(target: "xo::ctl", "failed reading stat batch {}: {e}", path.display());
                continue;
            }
        };
        let batch = match XoStatBatch::decode(&raw) {
            Ok(b) => b,
            Err(e) => {
                warn!(target: "xo::ctl", code = e.code(), "quarantining corrupt stat batch {}", path.display());
                let qdir = paths.corrupt_batch_dir();
                let _ = fs::create_dir_all(&qdir);
                if let Some(fname) = path.file_name() {
                    let _ = fs::rename(&path, qdir.join(fname));
                }
                summary.quarantined = summary.quarantined.saturating_add(1);
                continue;
            }
        };

        // Transaction commits INSIDE `consume_batch_idempotent` BEFORE file deletion below.
        let inserted = db.consume_batch_idempotent(&batch)?;
        if inserted {
            summary.ingested = summary.ingested.saturating_add(1);
        } else {
            summary.duplicates = summary.duplicates.saturating_add(1);
        }
        let _ = fs::remove_file(&path);
    }

    Ok(summary)
}
