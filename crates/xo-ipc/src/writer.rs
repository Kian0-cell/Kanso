//! Single-writer IPC scheduler with prioritized control channel and
//! non-blocking `DropOldest` real-time queue (guarantees slow UI readers
//! never backpressure `XoEngine` forwarding loops).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::AsyncWrite;
use tokio::sync::{Notify, mpsc};
use xo_core::XoError;

use crate::frame::{XoIpcRawFrame, write_frame};

/// Default capacity of the high-priority control queue.
pub const XO_IPC_CTRL_QUEUE_CAP: usize = 128;
/// Default capacity of the droppable real-time telemetry ring buffer.
pub const XO_IPC_RT_QUEUE_CAP: usize = 256;

struct RtRing {
    buf: Mutex<VecDeque<XoIpcRawFrame>>,
    cap: usize,
    notify: Notify,
    dropped: AtomicU64,
}

impl RtRing {
    fn new(cap: usize) -> Self {
        let c = cap.max(1);
        Self {
            buf: Mutex::new(VecDeque::with_capacity(c)),
            cap: c,
            notify: Notify::new(),
            dropped: AtomicU64::new(0),
        }
    }

    fn push_drop_oldest(&self, frame: XoIpcRawFrame) {
        if let Ok(mut q) = self.buf.lock() {
            if q.len() >= self.cap {
                let _ = q.pop_front();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            q.push_back(frame);
            drop(q);
            self.notify.notify_one();
        }
    }

    fn pop(&self) -> Option<XoIpcRawFrame> {
        self.buf.lock().ok().and_then(|mut q| q.pop_front())
    }
}

/// Cloneable handle for sending control RPCs and droppable real-time events
/// into one serialized connection writer task.
#[derive(Clone)]
pub struct XoIpcWriter {
    ctrl_tx: mpsc::Sender<XoIpcRawFrame>,
    rt: Arc<RtRing>,
}

impl XoIpcWriter {
    /// Spawn a dedicated single-writer task owning `sink`.
    pub fn spawn<W: AsyncWrite + Unpin + Send + 'static>(
        mut sink: W,
        ctrl_cap: usize,
        rt_cap: usize,
    ) -> (Self, tokio::task::JoinHandle<Result<(), XoError>>) {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<XoIpcRawFrame>(ctrl_cap.max(1));
        let rt = Arc::new(RtRing::new(rt_cap));
        let rt_task = Arc::clone(&rt);

        let handle = tokio::spawn(async move {
            loop {
                // Always drain all queued high-priority control frames first!
                while let Ok(ctrl_frame) = ctrl_rx.try_recv() {
                    write_frame(&mut sink, &ctrl_frame).await?;
                }
                if let Some(rt_frame) = rt_task.pop() {
                    write_frame(&mut sink, &rt_frame).await?;
                    continue;
                }

                tokio::select! {
                    biased;
                    maybe_ctrl = ctrl_rx.recv() => {
                        match maybe_ctrl {
                            Some(frame) => write_frame(&mut sink, &frame).await?,
                            None => return Ok(()),
                        }
                    }
                    () = rt_task.notify.notified() => {
                        // Next loop iteration prioritizes control frames, then pops rt.
                    }
                }
            }
        });

        (Self { ctrl_tx, rt }, handle)
    }

    /// Send a high-priority control frame (RPC request/response, `ReloadAck`, `StateChanged`).
    pub async fn send_control(&self, frame: XoIpcRawFrame) -> Result<(), XoError> {
        self.ctrl_tx
            .send(frame)
            .await
            .map_err(|_| XoError::IpcDisconnected("ipc writer task closed".into()))
    }

    /// Non-blocking enqueue of a droppable real-time frame (`RateTick` / `TimelineEvent`).
    ///
    /// When full, evicts the oldest queued real-time frame and increments `dropped_count()`.
    pub fn push_realtime(&self, frame: XoIpcRawFrame) {
        self.rt.push_drop_oldest(frame);
    }

    /// Total real-time frames dropped due to slow reader backpressure.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.rt.dropped.load(Ordering::Relaxed)
    }
}
