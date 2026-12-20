//! Strict storage boundary enforcement: `xo-meta.db` and `xo-stats.db` MUST live
//! exclusively inside `private_db_dir`, NEVER inside `shared_exchange_dir` or nested
//! within it (prevents iOS `RUNNINGBOARD 0xdead10cc` and cross-process DB locking).

use std::path::{Component, Path, PathBuf};

use xo_core::XoError;

/// Validated pair of isolated directories separating private SQLite from shared exchange files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoDataPaths {
    private_db_dir: PathBuf,
    shared_exchange_dir: PathBuf,
}

impl XoDataPaths {
    /// Construct and enforce strict non-equal, non-nested separation between
    /// `private_db_dir` and `shared_exchange_dir`.
    pub fn new(
        private_db_dir: impl Into<PathBuf>,
        shared_exchange_dir: impl Into<PathBuf>,
    ) -> Result<Self, XoError> {
        let priv_raw = private_db_dir.into();
        let share_raw = shared_exchange_dir.into();
        let priv_norm = normalize_path(&priv_raw);
        let share_norm = normalize_path(&share_raw);

        if priv_norm == share_norm
            || priv_norm.starts_with(&share_norm)
            || share_norm.starts_with(&priv_norm)
        {
            return Err(XoError::SharedSqliteForbidden(format!(
                "private_db_dir ({}) and shared_exchange_dir ({}) must be disjoint and non-nested",
                priv_norm.display(),
                share_norm.display()
            )));
        }

        Ok(Self {
            private_db_dir: priv_norm,
            shared_exchange_dir: share_norm,
        })
    }

    /// Private directory hosting `xo-meta.db`, `xo-stats.db`, and user-side proxy backup.
    #[must_use]
    pub fn private_db_dir(&self) -> &Path {
        &self.private_db_dir
    }

    /// Shared exchange directory hosting `xo-runtime-{gen}.bin`, `xo-manifest-{gen}.json`,
    /// `xo-stat-*.bin`, `xo-active-gen.ptr`, and `xo-crash-marker.json`.
    #[must_use]
    pub fn shared_exchange_dir(&self) -> &Path {
        &self.shared_exchange_dir
    }

    /// Canonical path to `xo-meta.db` (strictly inside `private_db_dir`).
    #[must_use]
    pub fn meta_db_path(&self) -> PathBuf {
        self.private_db_dir.join("xo-meta.db")
    }

    /// Canonical path to `xo-stats.db` (strictly inside `private_db_dir`).
    #[must_use]
    pub fn stats_db_path(&self) -> PathBuf {
        self.private_db_dir.join("xo-stats.db")
    }

    /// User-space `HKCU` system proxy backup path (strictly inside `private_db_dir`).
    #[must_use]
    pub fn sys_proxy_backup_path(&self) -> PathBuf {
        self.private_db_dir.join("xo-sys-proxy-backup.json")
    }

    /// Quarantine directory for corrupted `xo-stat-*.bin` files.
    #[must_use]
    pub fn corrupt_batch_dir(&self) -> PathBuf {
        self.shared_exchange_dir.join("corrupt")
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let canonical = std::fs::canonicalize(&abs).unwrap_or(abs);
    let mut cleaned = PathBuf::new();
    for comp in canonical.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    cleaned
}
