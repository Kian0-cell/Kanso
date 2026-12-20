//! Optional bounded warm connection pool (automatically disabled under `ios-low-mem`).

use std::collections::VecDeque;
use std::sync::Mutex;

use xo_core::ENGINE_CONN_POOL_SIZE;
use xo_proto::XoStream;

/// Lightweight idle stream cache keyed internally by node label.
pub struct XoWarmConnPool {
    max_size: usize,
    idle: Mutex<VecDeque<(String, Box<dyn XoStream>)>>,
}

impl Default for XoWarmConnPool {
    fn default() -> Self {
        Self::new(ENGINE_CONN_POOL_SIZE)
    }
}

impl XoWarmConnPool {
    /// Construct a pool with hard capacity limit (`0` disables pooling).
    #[must_use]
    pub fn new(max_size: usize) -> Self {
        Self {
            max_size,
            idle: Mutex::new(VecDeque::with_capacity(max_size)),
        }
    }

    /// Return a previously pooled warm stream for `label`, if any.
    #[must_use]
    pub fn take(&self, label: &str) -> Option<Box<dyn XoStream>> {
        if self.max_size == 0 {
            return None;
        }
        let mut q = self.idle.lock().ok()?;
        let pos = q.iter().position(|(l, _)| l == label)?;
        q.remove(pos).map(|(_, s)| s)
    }

    /// Return a reusable stream to the pool; drops oldest if full.
    pub fn put(&self, label: String, stream: Box<dyn XoStream>) {
        if self.max_size == 0 {
            return;
        }
        if let Ok(mut q) = self.idle.lock() {
            if q.len() >= self.max_size {
                let _ = q.pop_front();
            }
            q.push_back((label, stream));
        }
    }

    /// Maximum pool capacity.
    #[must_use]
    pub const fn max_size(&self) -> usize {
        self.max_size
    }
}
