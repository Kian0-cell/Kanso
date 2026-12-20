//! Default-off HTTP capture controller with mandatory 15-minute auto-off deadline
//! and bounded redacted in-memory rewrite diff ring buffer (Gate #4).
//!
//! Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`) are ALWAYS redacted,
//! and previews are capped to `<= 16 KiB`. Nothing is ever written to `xo-stats.db` or logs.

use std::collections::VecDeque;
use std::sync::Mutex;

/// Single redacted rewrite diff record held only in RAM.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct XoCaptureDiffEntry {
    pub ts_unix_secs: u64,
    pub host: String,
    pub method: String,
    pub path: String,
    pub matched_module: Option<String>,
    pub before_preview: String,
    pub after_preview: String,
    pub truncated: bool,
    pub skip_reason: Option<String>,
}

struct CaptureInner {
    expires_at_unix: Option<u64>,
    entries: VecDeque<XoCaptureDiffEntry>,
}

/// Thread-safe capture controller enforcing Gate #4 (`auto_off_secs = 900`).
pub struct XoCaptureController {
    auto_off_secs: u64,
    max_entries: usize,
    max_preview_bytes: usize,
    inner: Mutex<CaptureInner>,
}

impl XoCaptureController {
    /// Create a capture controller defaulting to `OFF`.
    #[must_use]
    pub fn new(auto_off_secs: u64, max_entries: usize, max_preview_bytes: usize) -> Self {
        Self {
            auto_off_secs,
            max_entries: max_entries.max(1),
            max_preview_bytes: max_preview_bytes.min(16 * 1024),
            inner: Mutex::new(CaptureInner {
                expires_at_unix: None,
                entries: VecDeque::new(),
            }),
        }
    }

    /// Enable capture at `now_unix_secs`, arming the mandatory auto-off timer.
    pub fn enable(&self, now_unix_secs: u64) {
        if let Ok(mut g) = self.inner.lock() {
            g.expires_at_unix = Some(now_unix_secs.saturating_add(self.auto_off_secs));
        }
    }

    /// Manually disable capture immediately.
    pub fn disable(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.expires_at_unix = None;
        }
    }

    /// Check whether capture is currently active at `now_unix_secs` (auto-disabling on expiry).
    #[must_use]
    pub fn is_active(&self, now_unix_secs: u64) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if let Some(exp) = g.expires_at_unix {
            if now_unix_secs >= exp {
                g.expires_at_unix = None;
                return false;
            }
            return true;
        }
        false
    }

    /// Remaining active seconds at `now_unix_secs` (`0` when inactive/expired).
    #[must_use]
    pub fn remaining_secs(&self, now_unix_secs: u64) -> u64 {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        if let Some(exp) = g.expires_at_unix {
            if now_unix_secs >= exp {
                g.expires_at_unix = None;
                return 0;
            }
            return exp.saturating_sub(now_unix_secs);
        }
        0
    }

    /// Record a diff entry only when capture is active; truncates previews cleanly.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        now_unix_secs: u64,
        host: String,
        method: String,
        path: String,
        matched_module: Option<String>,
        before_raw: &[u8],
        after_raw: &[u8],
        skip_reason: Option<String>,
    ) {
        if !self.is_active(now_unix_secs) {
            return;
        }
        let (before_preview, trunc_b) = truncate_preview(before_raw, self.max_preview_bytes);
        let (after_preview, trunc_a) = truncate_preview(after_raw, self.max_preview_bytes);
        if let Ok(mut g) = self.inner.lock() {
            if g.entries.len() >= self.max_entries {
                let _ = g.entries.pop_front();
            }
            g.entries.push_back(XoCaptureDiffEntry {
                ts_unix_secs: now_unix_secs,
                host,
                method,
                path,
                matched_module,
                before_preview,
                after_preview,
                truncated: trunc_b || trunc_a,
                skip_reason,
            });
        }
    }

    /// Snapshot current in-memory diff entries.
    #[must_use]
    pub fn snapshot(&self) -> Vec<XoCaptureDiffEntry> {
        self.inner
            .lock()
            .map(|g| g.entries.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Redact sensitive HTTP header values (`Authorization`, `Cookie`, `Set-Cookie`, etc.).
    #[must_use]
    pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
        headers
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
                ) {
                    (k.clone(), "<redacted>".to_owned())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect()
    }
}

fn truncate_preview(raw: &[u8], max_bytes: usize) -> (String, bool) {
    let truncated = raw.len() > max_bytes;
    let slice = raw.get(..max_bytes.min(raw.len())).unwrap_or(raw);
    (String::from_utf8_lossy(slice).into_owned(), truncated)
}
