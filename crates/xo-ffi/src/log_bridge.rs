//! Lightweight rate-limited `tracing` bridge forwarding redacted log lines
//! to Swift's `os.Logger` callback (uses `registry`-only `tracing-subscriber`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::abi::{XoFfiBytes, XoFfiCallbacks};

struct MsgVisitor {
    msg: String,
}

impl Visit for MsgVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.msg = format!("{value:?}");
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.msg = value.to_owned();
        }
    }
}

/// Simple rate-limited forwarding layer emitting at most ~50 log messages/sec.
pub struct XoFfiLogLayer {
    cbs: XoFfiCallbacks,
    window_sec: Arc<AtomicU64>,
    count_in_sec: Arc<AtomicU64>,
}

impl XoFfiLogLayer {
    /// Construct a forwarding layer tied to `cbs.on_log`.
    #[must_use]
    pub fn new(cbs: XoFfiCallbacks) -> Self {
        Self {
            cbs,
            window_sec: Arc::new(AtomicU64::new(0)),
            count_in_sec: Arc::new(AtomicU64::new(0)),
        }
    }

    fn allow_log(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev = self.window_sec.load(Ordering::Relaxed);
        if now != prev {
            self.window_sec.store(now, Ordering::Relaxed);
            self.count_in_sec.store(1, Ordering::Relaxed);
            return true;
        }
        self.count_in_sec.fetch_add(1, Ordering::Relaxed) < 50
    }
}

impl<S: Subscriber> Layer<S> for XoFfiLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let Some(cb) = self.cbs.on_log else {
            return;
        };
        if !self.allow_log() {
            return;
        }
        let meta = event.metadata();
        let target = meta.target();
        let level_u8: u8 = match *meta.level() {
            Level::ERROR => 1,
            Level::WARN => 2,
            Level::INFO => 3,
            Level::DEBUG => 4,
            Level::TRACE => 5,
        };
        let mut visitor = MsgVisitor { msg: String::new() };
        event.record(&mut visitor);
        cb(
            self.cbs.user_ctx,
            level_u8,
            XoFfiBytes {
                ptr: target.as_ptr(),
                len: target.len(),
            },
            XoFfiBytes {
                ptr: visitor.msg.as_ptr(),
                len: visitor.msg.len(),
            },
        );
    }
}
