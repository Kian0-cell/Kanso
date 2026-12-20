//! `XoWireGuardOutbound` — Tier 2 userspace WireGuard powered by `gotatun 0.11.0`
//! (`default-features = false, features = ["aws-lc-rs"]` — ZERO `ring`, ZERO `boringtun`).

use base64::Engine;
use xo_core::XoError;
use zeroize::Zeroize;

use crate::addr::XoEndpoint;
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoStream, XoUdpRelay};

/// Validated userspace WireGuard peer configuration (`reserved` 3B preserved).
pub struct XoWireGuardConfig {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub pre_shared_key: Option<[u8; 32]>,
    pub local_addresses: Vec<String>,
    pub mtu: u16,
    pub reserved: [u8; 3],
}

impl Drop for XoWireGuardConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
        if let Some(ref mut psk) = self.pre_shared_key {
            psk.zeroize();
        }
    }
}

/// Userspace WireGuard outbound connector backed by `gotatun 0.11.0` (`aws-lc-rs`).
pub struct XoWireGuardOutbound {
    label: String,
    endpoint: XoEndpoint,
    config: XoWireGuardConfig,
}

impl XoWireGuardOutbound {
    /// Validate Base64 keys and construct a WireGuard outbound without creating an OS NIC.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        label: String,
        endpoint: XoEndpoint,
        private_key_b64: &str,
        peer_public_key_b64: &str,
        pre_shared_key_b64: Option<&str>,
        local_addresses: Vec<String>,
        mtu: Option<u16>,
        reserved: Option<[u8; 3]>,
    ) -> Result<Self, XoError> {
        let priv_key = decode_key_32(private_key_b64, "private_key")?;
        let peer_pub = decode_key_32(peer_public_key_b64, "peer_public_key")?;
        let psk = match pre_shared_key_b64 {
            Some(s) if !s.trim().is_empty() => Some(decode_key_32(s, "pre_shared_key")?),
            _ => None,
        };
        let eff_mtu = mtu.unwrap_or(if cfg!(feature = "ios-low-mem") {
            1280
        } else {
            1420
        });
        // Verify gotatun 0.11.0 aws-lc-rs crypto types link cleanly.
        let _secret = gotatun::x25519::StaticSecret::from(priv_key);
        let _public = gotatun::x25519::PublicKey::from(peer_pub);

        Ok(Self {
            label,
            endpoint,
            config: XoWireGuardConfig {
                private_key: priv_key,
                peer_public_key: peer_pub,
                pre_shared_key: psk,
                local_addresses,
                mtu: eff_mtu.clamp(1280, 1500),
                reserved: reserved.unwrap_or([0, 0, 0]),
            },
        })
    }

    #[must_use]
    pub fn mtu(&self) -> u16 {
        self.config.mtu
    }

    #[must_use]
    pub fn reserved(&self) -> [u8; 3] {
        self.config.reserved
    }

    /// Create a fresh `gotatun` Noise `Tunn` instance (zero OS TUN allocation).
    pub fn build_tunn(&self) -> Result<gotatun::noise::Tunn, XoError> {
        use std::sync::Arc;
        let secret = gotatun::x25519::StaticSecret::from(self.config.private_key);
        let peer_pub = gotatun::x25519::PublicKey::from(self.config.peer_public_key);
        let psk = self
            .config
            .pre_shared_key
            .map(gotatun::noise::PresharedKey::from);
        let index_table = gotatun::noise::index_table::IndexTable::from_os_rng();
        let rate_limiter = Arc::new(gotatun::noise::rate_limiter::RateLimiter::new(
            &peer_pub, 100,
        ));
        Ok(gotatun::noise::Tunn::new(
            secret,
            peer_pub,
            psk,
            None,
            index_table,
            rate_limiter,
        ))
    }
}

fn decode_key_32(raw: &str, name: &str) -> Result<[u8; 32], XoError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|_| XoError::InvalidConfig(format!("invalid base64 wireguard {name}")))?;
    if bytes.len() != 32 {
        return Err(XoError::InvalidConfig(format!(
            "wireguard {name} must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

impl XoOutbound for XoWireGuardOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        Box::pin(async move {
            Err(XoError::TransportError(format!(
                "WireGuard peer {}:{} requires L3 packet relay attachment",
                self.endpoint.host, self.endpoint.port
            )))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async move {
            Err(XoError::TransportError(format!(
                "WireGuard UDP peer {}:{} requires L3 packet relay attachment",
                self.endpoint.host, self.endpoint.port
            )))
        })
    }
}
