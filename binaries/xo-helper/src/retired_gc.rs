//! Windows-safe `retired_files` deferred GC queue.
//!
//! `XoRetiredFileGuard` is placed **directly inside `xo_engine::XoRuntimeSnapshot`**
//! strictly **after** `rules: Arc<XoCompiledRules>`. Because Rust drops struct fields
//! in declaration order, the underlying `Mmap` (`UnmapViewOfFile`) is guaranteed to
//! release *before* the file path is queued for deletion — even when in-flight
//! connections hold cloned `Arc<XoRuntimeSnapshot>` references.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing::{debug, warn};

/// Shared retry queue drained after hot reloads, periodically, and on shutdown.
#[derive(Clone, Default)]
pub struct XoRetiredGcQueue {
    inner: Arc<Mutex<Vec<PathBuf>>>,
}

impl XoRetiredGcQueue {
    /// Create an empty deferred deletion queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a drop guard bound to `path` that enqueues `path` when the last
    /// `Arc<XoRuntimeSnapshot>` finishes dropping its `Mmap`.
    #[must_use]
    pub fn guard_for(&self, path: PathBuf) -> XoRetiredFileGuard {
        XoRetiredFileGuard {
            path,
            queue: Arc::clone(&self.inner),
        }
    }

    /// Number of paths currently waiting for deletion.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.inner.lock().map(|q| q.len()).unwrap_or(0)
    }

    /// Attempt to delete all queued retired files; leaves busy/locked files for next retry.
    pub fn sweep(&self) -> usize {
        let pending = match self.inner.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => return 0,
        };
        let mut deleted = 0usize;
        let mut still_locked = Vec::new();
        for path in pending {
            if !path.exists() {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {
                    deleted = deleted.saturating_add(1);
                    debug!(target: "xo::helper", path = %path.display(), "deleted retired runtime artifact");
                }
                Err(e) => {
                    warn!(target: "xo::helper", path = %path.display(), "retired file still busy, deferring: {e}");
                    still_locked.push(path);
                }
            }
        }
        if !still_locked.is_empty()
            && let Ok(mut q) = self.inner.lock()
        {
            q.extend(still_locked);
        }
        deleted
    }
}

/// Drop guard stored inside `XoRuntimeSnapshot::retired_guard` (after `rules`).
pub struct XoRetiredFileGuard {
    path: PathBuf,
    queue: Arc<Mutex<Vec<PathBuf>>>,
}

impl Drop for XoRetiredFileGuard {
    fn drop(&mut self) {
        if let Ok(mut q) = self.queue.lock() {
            q.push(self.path.clone());
        }
    }
}

/// Startup orphan sweep: delete old `xo-runtime-{gen}.bin` and `xo-manifest-{gen}.json`
/// files strictly older than `active_gen` (never touches `active_gen` or newer files).
pub fn sweep_orphan_generations(shared_dir: &Path, active_gen: u64) -> usize {
    let Ok(entries) = fs::read_dir(shared_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let gen_opt = extract_gen_from_name(&name, "xo-runtime-", ".bin")
            .or_else(|| extract_gen_from_name(&name, "xo-manifest-", ".json"));
        if let Some(file_gen) = gen_opt
            && file_gen < active_gen
            && fs::remove_file(entry.path()).is_ok()
        {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

fn extract_gen_from_name(name: &str, prefix: &str, suffix: &str) -> Option<u64> {
    let middle = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    middle.parse::<u64>().ok()
}
