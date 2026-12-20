//! Pre-allocated fixed-slot packet buffer pool reducing hot-path heap churn.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};

/// Pooled packet buffer automatically returned to its parent `XoPacketPool` on drop.
#[derive(Debug)]
pub struct XoPacketBuf {
    data: Vec<u8>,
    pool: Option<Arc<PoolInner>>,
}

impl XoPacketBuf {
    /// Wrap a standalone owned buffer without returning it to a pool.
    #[must_use]
    pub fn from_vec(data: Vec<u8>) -> Self {
        Self { data, pool: None }
    }

    /// Create an empty standalone buffer with the requested capacity.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            data: Vec::with_capacity(cap),
            pool: None,
        }
    }

    /// Overwrite buffer contents with `bytes`, resizing if necessary.
    pub fn copy_from_slice(&mut self, bytes: &[u8]) {
        self.data.clear();
        self.data.extend_from_slice(bytes);
    }

    /// Return the current packet length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Return whether the packet buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Clear logical length while retaining backing capacity.
    pub fn clear(&mut self) {
        self.data.clear();
    }

    /// Return a shared slice of packet bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Consume and detach the inner `Vec<u8>`.
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        self.pool = None;
        std::mem::take(&mut self.data)
    }

    /// Return the mutable backing vector for zero-copy packet serialization.
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.data
    }
}

impl Clone for XoPacketBuf {
    fn clone(&self) -> Self {
        // Cloned buffers are detached to avoid exceeding pool retention bounds.
        Self {
            data: self.data.clone(),
            pool: None,
        }
    }
}

impl Deref for XoPacketBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DerefMut for XoPacketBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl Drop for XoPacketBuf {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            let mut buf = std::mem::take(&mut self.data);
            buf.clear();
            // Clamp wildly overgrown buffers before returning them to the pool.
            if buf.capacity() <= pool.slot_size.saturating_mul(2)
                && let Ok(mut free) = pool.free.lock()
                && free.len() < pool.max_buffers
            {
                free.push(buf);
            }
        }
    }
}

#[derive(Debug)]
struct PoolInner {
    slot_size: usize,
    max_buffers: usize,
    free: Mutex<Vec<Vec<u8>>>,
}

/// Thread-safe bounded packet buffer pool.
#[derive(Debug, Clone)]
pub struct XoPacketPool {
    inner: Arc<PoolInner>,
}

impl XoPacketPool {
    /// Create a pool with slots aligned up to at least 64 bytes and capped at `max_buffers`.
    #[must_use]
    pub fn new(slot_size: usize, max_buffers: usize) -> Self {
        let aligned = slot_size.max(64).next_multiple_of(64);
        let cap = max_buffers.max(1);
        let prealloc = cap.min(32);
        let mut free = Vec::with_capacity(prealloc);
        for _ in 0..prealloc {
            free.push(Vec::with_capacity(aligned));
        }
        Self {
            inner: Arc::new(PoolInner {
                slot_size: aligned,
                max_buffers: cap,
                free: Mutex::new(free),
            }),
        }
    }

    /// Checkout a cleared buffer, reusing a pooled allocation when available.
    #[must_use]
    pub fn alloc(&self) -> XoPacketBuf {
        let existing = self
            .inner
            .free
            .lock()
            .ok()
            .and_then(|mut free| free.pop());
        let mut data = existing.unwrap_or_else(|| Vec::with_capacity(self.inner.slot_size));
        data.clear();
        XoPacketBuf {
            data,
            pool: Some(Arc::clone(&self.inner)),
        }
    }

    /// Checkout a buffer populated with `bytes`.
    #[must_use]
    pub fn alloc_copy(&self, bytes: &[u8]) -> XoPacketBuf {
        let mut buf = self.alloc();
        buf.copy_from_slice(bytes);
        buf
    }

    /// Current number of idle buffers held in the pool.
    #[must_use]
    pub fn idle_count(&self) -> usize {
        self.inner.free.lock().map(|f| f.len()).unwrap_or(0)
    }

    /// Configured maximum retained buffer count.
    #[must_use]
    pub fn max_buffers(&self) -> usize {
        self.inner.max_buffers
    }

    /// Aligned slot capacity per buffer.
    #[must_use]
    pub fn slot_size(&self) -> usize {
        self.inner.slot_size
    }
}
