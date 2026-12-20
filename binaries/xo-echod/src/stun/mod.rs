//! RFC 5780 STUN listener supporting three honest deployment modes:
//! - `single_ip_partial`: primary IP + 2 ports, omits `OTHER-ADDRESS` (never fakes Full-Cone).
//! - `dual_ip_local`: two local IPs × 2 ports on one host (true RFC 5780 filtering/mapping matrix).
//! - `two_node_peer`: HMAC-authenticated control channel forwarding `CHANGE-IP` requests to peer VPS.

pub mod codec;
pub mod keepalive;
pub mod peer_proto;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use xo_core::XoError;

use crate::config::{XoEchodConfig, XoStunMode};
use crate::metrics::XoEchodMetrics;
use crate::stun::codec::{decode_stun_request, encode_stun_response};
use crate::stun::peer_proto::XoStunPeerProbe;

/// Running STUN listener addresses and honest mode description.
#[derive(Debug, Clone)]
pub struct XoStunHandles {
    pub mode: XoStunMode,
    pub primary_addr: SocketAddr,
    pub alt_port_addr: SocketAddr,
    pub secondary_primary_addr: Option<SocketAddr>,
    pub secondary_alt_addr: Option<SocketAddr>,
    pub ctrl_addr: Option<SocketAddr>,
}

/// Bind and spawn the configured STUN UDP listeners.
pub async fn start_stun_service(
    config: &XoEchodConfig,
    secret_provider: Arc<crate::auth::XoAuthGuard>,
    metrics: Arc<XoEchodMetrics>,
    shutdown: CancellationToken,
) -> Result<Option<XoStunHandles>, XoError> {
    if config.stun_mode == XoStunMode::Off {
        return Ok(None);
    }

    let p1 = Arc::new(UdpSocket::bind(config.stun_primary).await?);
    let primary_addr = p1.local_addr()?;
    let p2_bind = SocketAddr::new(config.stun_primary.ip(), config.stun_alt_port);
    let p2 = Arc::new(UdpSocket::bind(p2_bind).await?);
    let alt_port_addr = p2.local_addr()?;

    let (s1, s2, secondary_primary_addr, secondary_alt_addr, other_addr) =
        match config.stun_mode {
            XoStunMode::SingleIpPartial => {
                // Honest degradation: NEVER emit OTHER-ADDRESS on single-IP host!
                (None, None, None, None, None)
            }
            XoStunMode::DualIpLocal => {
                let sec_ip = config
                    .stun_secondary_ip
                    .ok_or_else(|| XoError::StunProtocol("missing secondary ip".into()))?;
                let s1_sock = Arc::new(
                    UdpSocket::bind(SocketAddr::new(sec_ip, config.stun_primary.port())).await?,
                );
                let s1_addr = s1_sock.local_addr()?;
                let s2_sock = Arc::new(
                    UdpSocket::bind(SocketAddr::new(sec_ip, config.stun_alt_port)).await?,
                );
                let s2_addr = s2_sock.local_addr()?;
                (Some(s1_sock), Some(s2_sock), Some(s1_addr), Some(s2_addr), Some(s2_addr))
            }
            XoStunMode::TwoNodePeer => {
                (None, None, None, None, config.stun_peer_other)
            }
            XoStunMode::Off => return Ok(None),
        };

    // Spawn control listener if configured (used by receiving peer node in `two_node_peer`).
    let ctrl_addr = if let Some(ctrl_bind) = config.stun_ctrl_listen {
        let ctrl_sock = Arc::new(UdpSocket::bind(ctrl_bind).await?);
        let addr = ctrl_sock.local_addr()?;
        let p1_c = Arc::clone(&p1);
        let p2_c = Arc::clone(&p2);
        let sec = Arc::clone(&secret_provider);
        let shut = shutdown.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2_048];
            loop {
                tokio::select! {
                    () = shut.cancelled() => break,
                    res = ctrl_sock.recv_from(&mut buf) => {
                        let Ok((n, _)) = res else { break; };
                        let Some(slice) = buf.get(..n) else { continue; };
                        let Ok(probe) = serde_json::from_slice::<XoStunPeerProbe>(slice) else { continue; };
                        let secret = sec.current_secret();
                        let Ok(tx_id) = probe.verify(secret.as_slice()) else {
                            debug!(target: "xo::echod", "rejected invalid STUN peer HMAC probe");
                            continue;
                        };
                        let sender = if probe.use_alt_port { &p2_c } else { &p1_c };
                        if let Ok(origin) = sender.local_addr() {
                            let resp = encode_stun_response(tx_id, probe.client_addr, origin, probe.other_address);
                            let _ = sender.send_to(&resp, probe.client_addr).await;
                        }
                    }
                }
            }
        });
        Some(addr)
    } else {
        None
    };

    // Spawn primary responder loop.
    spawn_stun_responder(
        Arc::clone(&p1),
        Arc::clone(&p2),
        s1.clone(),
        s2.clone(),
        other_addr,
        config.stun_peer_ctrl,
        Arc::clone(&secret_provider),
        Arc::clone(&metrics),
        shutdown.clone(),
    );
    // Spawn alt-port responder loop.
    spawn_stun_responder(
        Arc::clone(&p2),
        Arc::clone(&p1),
        s2.clone(),
        s1.clone(),
        other_addr,
        config.stun_peer_ctrl,
        Arc::clone(&secret_provider),
        Arc::clone(&metrics),
        shutdown.clone(),
    );
    if let (Some(sec1), Some(sec2)) = (s1, s2) {
        let primary_other = Some(alt_port_addr);
        spawn_stun_responder(
            Arc::clone(&sec1),
            Arc::clone(&sec2),
            Some(Arc::clone(&p1)),
            Some(Arc::clone(&p2)),
            primary_other,
            None,
            Arc::clone(&secret_provider),
            Arc::clone(&metrics),
            shutdown.clone(),
        );
        spawn_stun_responder(
            sec2,
            sec1,
            Some(p2),
            Some(p1),
            primary_other,
            None,
            secret_provider,
            metrics,
            shutdown,
        );
    }

    info!(
        target: "xo::echod",
        mode = ?config.stun_mode,
        primary = %primary_addr,
        alt_port = %alt_port_addr,
        "STUN listener started"
    );

    Ok(Some(XoStunHandles {
        mode: config.stun_mode,
        primary_addr,
        alt_port_addr,
        secondary_primary_addr,
        secondary_alt_addr,
        ctrl_addr,
    }))
}

#[allow(clippy::too_many_arguments)]
fn spawn_stun_responder(
    recv_sock: Arc<UdpSocket>,
    alt_port_sock: Arc<UdpSocket>,
    alt_ip_sock: Option<Arc<UdpSocket>>,
    alt_ip_port_sock: Option<Arc<UdpSocket>>,
    other_address: Option<SocketAddr>,
    peer_ctrl: Option<SocketAddr>,
    secret_provider: Arc<crate::auth::XoAuthGuard>,
    metrics: Arc<XoEchodMetrics>,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        let mut buf = [0u8; 2_048];
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                res = recv_sock.recv_from(&mut buf) => {
                    let Ok((n, client)) = res else { break; };
                    let Some(slice) = buf.get(..n) else { continue; };
                    let Ok(req) = decode_stun_request(slice) else {
                        metrics.malformed_inputs.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    metrics.stun_requests.fetch_add(1, Ordering::Relaxed);
                    let reply_target = match req.response_port {
                        Some(p) if p > 0 => SocketAddr::new(client.ip(), p),
                        _ => client,
                    };

                    if req.change_ip {
                        if let Some(peer) = peer_ctrl {
                            // Two-node collaboration via HMAC-authenticated UDP control message.
                            let sec = secret_provider.current_secret();
                            let probe = XoStunPeerProbe::sign(
                                sec.as_slice(),
                                req.tx_id,
                                reply_target,
                                req.change_port,
                                other_address,
                            );
                            if let Ok(bytes) = serde_json::to_vec(&probe) {
                                let _ = recv_sock.send_to(&bytes, peer).await;
                            }
                            continue;
                        }
                        let target_sock = if req.change_port {
                            alt_ip_port_sock.as_ref()
                        } else {
                            alt_ip_sock.as_ref()
                        };
                        if let Some(sock) = target_sock {
                            if let Ok(origin) = sock.local_addr() {
                                let resp = encode_stun_response(req.tx_id, client, origin, other_address);
                                let _ = sock.send_to(&resp, reply_target).await;
                            }
                            continue;
                        }
                        // Single-IP mode cannot change IP: ignore honestly rather than faking!
                        continue;
                    }

                    let sender = if req.change_port {
                        &alt_port_sock
                    } else {
                        &recv_sock
                    };
                    if let Ok(origin) = sender.local_addr() {
                        let resp = encode_stun_response(req.tx_id, client, origin, other_address);
                        let _ = sender.send_to(&resp, reply_target).await;
                    }
                }
            }
        }
    });
}
