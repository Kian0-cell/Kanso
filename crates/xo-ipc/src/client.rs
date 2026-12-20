//! Multiplexed RPC + push-event client layered on top of `XoIpcWriter` and `read_frame`.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use std::collections::HashMap;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use xo_core::XoError;

use crate::frame::read_frame;
use crate::protocol::{XO_IPC_PROTOCOL_VERSION, XoClientKind, XoDaemonStateSnapshot, XoIpcMessage};
use crate::writer::{XO_IPC_CTRL_QUEUE_CAP, XO_IPC_RT_QUEUE_CAP, XoIpcWriter};

/// Multiplexed async IPC client correlating responses by `req_id` and delivering
/// server-pushed events (`req_id == 0`) on a dedicated channel.
pub struct XoIpcClient {
    writer: XoIpcWriter,
    next_req_id: AtomicU64,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<XoIpcMessage>>>>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<Result<(), XoError>>,
}

impl XoIpcClient {
    /// Wrap any connected duplex byte stream (`UnixStream`, `NamedPipeClient`, `DuplexStream`).
    #[must_use]
    pub fn from_stream<S>(stream: S) -> (Self, mpsc::Receiver<XoIpcMessage>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, writer_half) = tokio::io::split(stream);
        let (writer, writer_task) =
            XoIpcWriter::spawn(writer_half, XO_IPC_CTRL_QUEUE_CAP, XO_IPC_RT_QUEUE_CAP);
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<XoIpcMessage>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, event_rx) = mpsc::channel(256);

        let pending_bg = Arc::clone(&pending);
        let reader_task = tokio::spawn(async move {
            loop {
                let Ok(raw) = read_frame(&mut reader).await else {
                    break;
                };
                let Ok(msg) = XoIpcMessage::from_frame(&raw) else {
                    break;
                };
                if raw.req_id == 0 {
                    // Best-effort deliver push event without stalling RPC responses.
                    let _ = event_tx.try_send(msg);
                } else if let Ok(mut map) = pending_bg.lock()
                    && let Some(tx) = map.remove(&raw.req_id)
                {
                    let _ = tx.send(msg);
                }
            }
            // Fail all in-flight RPC waiters immediately on disconnect.
            if let Ok(mut map) = pending_bg.lock() {
                map.clear();
            }
        });

        (
            Self {
                writer,
                next_req_id: AtomicU64::new(1),
                pending,
                reader_task,
                writer_task,
            },
            event_rx,
        )
    }

    /// Send an RPC request and await its correlated response within `timeout`.
    pub async fn request(
        &self,
        msg: &XoIpcMessage,
        timeout: Duration,
    ) -> Result<XoIpcMessage, XoError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = msg.to_frame(req_id)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .pending
                .lock()
                .map_err(|_| XoError::IpcProtocol("pending map lock poisoned".into()))?;
            map.insert(req_id, tx);
        }

        if let Err(e) = self.writer.send_control(frame).await {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&req_id);
            }
            return Err(e);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(XoError::IpcDisconnected("rpc peer closed before reply".into())),
            Err(_) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&req_id);
                }
                Err(XoError::DnsTimeout(format!("ipc rpc timeout after {timeout:?}")))
            }
        }
    }

    /// Execute the `Hello` / `HelloAck` version negotiation handshake.
    pub async fn hello(
        &self,
        client_kind: XoClientKind,
        last_seen_gen: u64,
        last_event_id: u64,
        timeout: Duration,
    ) -> Result<(u64, XoDaemonStateSnapshot), XoError> {
        let resp = self
            .request(
                &XoIpcMessage::Hello {
                    proto_ver: XO_IPC_PROTOCOL_VERSION,
                    client_kind,
                    last_seen_gen,
                    last_event_id,
                },
                timeout,
            )
            .await?;
        match resp {
            XoIpcMessage::HelloAck {
                proto_ver,
                compatible,
                boot_id,
                state,
            } => {
                if !compatible || proto_ver != XO_IPC_PROTOCOL_VERSION {
                    return Err(XoError::IpcVersionMismatch {
                        peer: proto_ver,
                        expected: XO_IPC_PROTOCOL_VERSION,
                    });
                }
                Ok((boot_id, state))
            }
            other => Err(XoError::IpcProtocol(format!(
                "expected HelloAck, got msg_type {}",
                other.msg_type()
            ))),
        }
    }
}

impl Drop for XoIpcClient {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}
