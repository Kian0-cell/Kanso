//! Bounded silent-window NAT keepalive probe scheduler (`<= 180s`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use xo_core::XoError;

/// Schedule a single delayed UDP probe packet capped strictly at `max_secs` (`<= 180s`).
pub fn spawn_keepalive_probe(
    socket: Arc<UdpSocket>,
    dst: SocketAddr,
    payload: Vec<u8>,
    delay_secs: u64,
    max_secs: u64,
) -> Result<(), XoError> {
    let cap = max_secs.min(180);
    if delay_secs > cap {
        return Err(XoError::StunProtocol(format!(
            "keepalive delay {delay_secs}s exceeds cap {cap}s"
        )));
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(delay_secs)).await;
        let _ = socket.send_to(&payload, dst).await;
    });
    Ok(())
}
