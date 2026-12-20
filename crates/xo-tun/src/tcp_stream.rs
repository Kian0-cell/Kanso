//! Async `XoTunTcpStream` bridging `smoltcp` socket buffers to `tokio::io::{AsyncRead, AsyncWrite}`
//! with real bounded-buffer backpressure, half-close (`FIN`), and abort (`RST`) semantics.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// Shared state between one `XoTunTcpStream` and its owning `XoSmoltcpStack`.
#[derive(Debug)]
pub(crate) struct TcpStreamInner {
    /// Data received from peer via `smoltcp`, waiting for `AsyncRead`.
    /// When full, `XoSmoltcpStack` stops calling `socket.recv()` so TCP window shrinks to 0.
    pub(crate) to_app: VecDeque<u8>,
    pub(crate) to_app_cap: usize,
    /// Data written by `AsyncWrite`, waiting to be pushed into `smoltcp` `socket.send()`.
    pub(crate) from_app: VecDeque<u8>,
    pub(crate) from_app_cap: usize,
    /// Peer has closed its write half (`FIN` received and no buffered data left in `smoltcp`).
    pub(crate) peer_eof: bool,
    /// Peer abruptly reset the connection (`RST`) or stack shut down.
    pub(crate) peer_reset: bool,
    /// Application called `poll_shutdown` (send `FIN` once `from_app` drains).
    pub(crate) app_shutdown: bool,
    /// Application dropped the stream before graceful close (abort with `RST`).
    pub(crate) app_aborted: bool,
    /// Socket handle has been fully closed and removed from `SocketSet`.
    pub(crate) closed: bool,
    pub(crate) read_waker: Option<Waker>,
    pub(crate) write_waker: Option<Waker>,
}

impl TcpStreamInner {
    pub(crate) fn new(rx_cap: usize, tx_cap: usize) -> Self {
        Self {
            to_app: VecDeque::new(),
            to_app_cap: rx_cap.max(1024),
            from_app: VecDeque::new(),
            from_app_cap: tx_cap.max(1024),
            peer_eof: false,
            peer_reset: false,
            app_shutdown: false,
            app_aborted: false,
            closed: false,
            read_waker: None,
            write_waker: None,
        }
    }

    #[inline]
    pub(crate) fn to_app_available(&self) -> usize {
        self.to_app_cap.saturating_sub(self.to_app.len())
    }

    #[inline]
    pub(crate) fn tx_queue_available(&self) -> usize {
        self.from_app_cap.saturating_sub(self.from_app.len())
    }
}

/// Async stream representing a transparent TCP connection terminated by `XoTcpStack`.
pub struct XoTunTcpStream {
    pub(crate) inner: Arc<Mutex<TcpStreamInner>>,
    pub(crate) stack_notify: Arc<Notify>,
}

impl XoTunTcpStream {
    pub(crate) fn new(inner: Arc<Mutex<TcpStreamInner>>, stack_notify: Arc<Notify>) -> Self {
        Self {
            inner,
            stack_notify,
        }
    }
}

impl AsyncRead for XoTunTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => {
                return Poll::Ready(Err(io::Error::other("tun tcp stream lock poisoned")));
            }
        };

        if !guard.to_app.is_empty() {
            let max_read = buf.remaining().min(guard.to_app.len());
            let (front, back) = guard.to_app.as_slices();
            let take_front = max_read.min(front.len());
            if let Some(s) = front.get(..take_front) {
                buf.put_slice(s);
            }
            let remaining = max_read.saturating_sub(take_front);
            if remaining > 0
                && let Some(s) = back.get(..remaining)
            {
                buf.put_slice(s);
            }
            guard.to_app.drain(..max_read);
            drop(guard);
            // Notify stack so it can pull more bytes from smoltcp and re-open RX window.
            self.stack_notify.notify_one();
            return Poll::Ready(Ok(()));
        }

        if guard.peer_reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "tun tcp peer reset",
            )));
        }

        if guard.peer_eof || guard.closed {
            return Poll::Ready(Ok(()));
        }

        guard.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for XoTunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => {
                return Poll::Ready(Err(io::Error::other("tun tcp stream lock poisoned")));
            }
        };

        if guard.peer_reset || guard.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tun tcp stream closed",
            )));
        }
        if guard.app_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tun tcp stream already shut down",
            )));
        }

        let avail = guard.tx_queue_available();
        if avail == 0 {
            guard.write_waker = Some(cx.waker().clone());
            drop(guard);
            self.stack_notify.notify_one();
            return Poll::Pending;
        }

        let to_write = avail.min(buf.len());
        if let Some(slice) = buf.get(..to_write) {
            guard.from_app.extend(slice.iter().copied());
        }
        drop(guard);
        self.stack_notify.notify_one();
        Poll::Ready(Ok(to_write))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stack_notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Ok(mut guard) = self.inner.lock() {
            guard.app_shutdown = true;
            if let Some(w) = guard.write_waker.take() {
                w.wake();
            }
        }
        self.stack_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for XoTunTcpStream {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock()
            && !guard.app_shutdown
            && !guard.peer_eof
            && !guard.closed
        {
            guard.app_aborted = true;
        }
        self.stack_notify.notify_one();
    }
}
