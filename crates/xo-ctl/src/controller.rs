//! `XoController` connection state machine, `Hello` alignment, anti-split-brain
//! reconnect, and on-demand telemetry subscriptions.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use xo_core::{XoError, XoRunMode};
use xo_ipc::{
    XoClientKind, XoDaemonStateSnapshot, XoIpcClient, XoIpcMessage, XoTimelineFilter,
};

use crate::paths::XoDataPaths;

/// High-level daemon connection state tracked by `XoController`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XoConnectionPhase {
    Disconnected,
    Connected { boot_id: u64 },
}

/// Core control-plane state machine owned by the host app (never touches packet forwarding).
pub struct XoController {
    paths: XoDataPaths,
    state: Arc<RwLock<XoDaemonStateSnapshot>>,
    phase: Arc<RwLock<XoConnectionPhase>>,
    last_event_id: Arc<RwLock<u64>>,
}

impl XoController {
    /// Create a controller pinned to strictly isolated `XoDataPaths`.
    #[must_use]
    pub fn new(paths: XoDataPaths) -> Self {
        Self {
            paths,
            state: Arc::new(RwLock::new(XoDaemonStateSnapshot::default())),
            phase: Arc::new(RwLock::new(XoConnectionPhase::Disconnected)),
            last_event_id: Arc::new(RwLock::new(0)),
        }
    }

    /// Borrow validated storage paths.
    #[must_use]
    pub const fn paths(&self) -> &XoDataPaths {
        &self.paths
    }

    /// Current cached daemon state snapshot.
    pub async fn snapshot(&self) -> XoDaemonStateSnapshot {
        self.state.read().await.clone()
    }

    /// Current connection phase.
    pub async fn phase(&self) -> XoConnectionPhase {
        self.phase.read().await.clone()
    }

    /// Align local state against a connected daemon via `Hello` / `HelloAck`
    /// (prevents split-brain after UI restarts or daemon reconnects).
    pub async fn align_with_daemon(
        &self,
        client: &XoIpcClient,
        timeout: Duration,
    ) -> Result<XoDaemonStateSnapshot, XoError> {
        let last_gen = self.state.read().await.active_gen;
        let last_evt = *self.last_event_id.read().await;
        let (boot_id, remote_state) = client
            .hello(XoClientKind::KansoApp, last_gen, last_evt, timeout)
            .await?;
        *self.state.write().await = remote_state.clone();
        *self.phase.write().await = XoConnectionPhase::Connected { boot_id };
        Ok(remote_state)
    }

    /// Mark controller disconnected without corrupting the last known generation.
    pub async fn mark_disconnected(&self) {
        *self.phase.write().await = XoConnectionPhase::Disconnected;
    }

    /// Switch run mode (`Rule`/`Global`/`Direct`).
    pub async fn set_run_mode(
        &self,
        client: &XoIpcClient,
        mode: XoRunMode,
        timeout: Duration,
    ) -> Result<(), XoError> {
        match client.request(&XoIpcMessage::SetRunMode { mode }, timeout).await? {
            XoIpcMessage::SimpleAck { ok: true, .. } => {
                self.state.write().await.run_mode = Some(mode);
                Ok(())
            }
            XoIpcMessage::SimpleAck {
                error_msg, ..
            } => Err(XoError::IpcProtocol(
                error_msg.unwrap_or_else(|| "set_run_mode rejected".into()),
            )),
            other => Err(XoError::IpcProtocol(format!(
                "unexpected response msg_type {}",
                other.msg_type()
            ))),
        }
    }

    /// Toggle rate-tick push stream (enable only while dashboard is visible).
    pub async fn subscribe_rates(
        &self,
        client: &XoIpcClient,
        interval_ms: u32,
        timeout: Duration,
    ) -> Result<(), XoError> {
        let _ = client
            .request(&XoIpcMessage::SubscribeRates { interval_ms }, timeout)
            .await?;
        Ok(())
    }

    /// Disable rate-tick push stream.
    pub async fn unsubscribe_rates(
        &self,
        client: &XoIpcClient,
        timeout: Duration,
    ) -> Result<(), XoError> {
        let _ = client
            .request(&XoIpcMessage::UnsubscribeRates, timeout)
            .await?;
        Ok(())
    }

    /// Subscribe to live connection timeline events starting after `since_event_id`.
    pub async fn subscribe_timeline(
        &self,
        client: &XoIpcClient,
        filter: XoTimelineFilter,
        timeout: Duration,
    ) -> Result<(), XoError> {
        let since = *self.last_event_id.read().await;
        let _ = client
            .request(
                &XoIpcMessage::SubscribeTimeline {
                    filter,
                    since_event_id: since,
                },
                timeout,
            )
            .await?;
        Ok(())
    }

    /// Unsubscribe from timeline push events.
    pub async fn unsubscribe_timeline(
        &self,
        client: &XoIpcClient,
        timeout: Duration,
    ) -> Result<(), XoError> {
        let _ = client
            .request(&XoIpcMessage::UnsubscribeTimeline, timeout)
            .await?;
        Ok(())
    }
}
