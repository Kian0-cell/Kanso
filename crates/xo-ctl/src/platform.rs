//! Platform-agnostic controller trait implemented by Windows `XoHelperService`
//! and Phase 5 iOS `NEPacketTunnelProvider` bridges.

use xo_core::{XoError, XoRunMode};
use xo_ipc::{XoDaemonStateSnapshot, XoSystemCheckReport, XoTunLaunchParams};

/// Abstract platform tunnel lifecycle interface exposed to `XoController`.
pub trait XoPlatformController: Send + Sync {
    /// Start the platform tunnel/daemon.
    fn start_tunnel(
        &self,
        mode: XoRunMode,
        manifest_path: &str,
        tun_cfg: &XoTunLaunchParams,
    ) -> impl std::future::Future<Output = Result<(), XoError>> + Send;

    /// Stop the platform tunnel/daemon gracefully.
    fn stop_tunnel(&self) -> impl std::future::Future<Output = Result<(), XoError>> + Send;

    /// Fetch current daemon state snapshot.
    fn query_state(&self) -> impl std::future::Future<Output = Result<XoDaemonStateSnapshot, XoError>> + Send;

    /// Execute platform health checks (SMHNR, NRPT GPO shadowing, Wintun, WFP).
    fn system_check(&self) -> impl std::future::Future<Output = Result<XoSystemCheckReport, XoError>> + Send;
}
