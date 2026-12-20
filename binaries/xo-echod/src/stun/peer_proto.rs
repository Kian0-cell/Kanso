//! HMAC-authenticated control protocol for `two_node_peer` RFC 5780 STUN collaboration.
//!
//! Strictly sends replies from the peer VPS's **own legitimate socket IP** —
//! NEVER attempts IP source spoofing.

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use serde::{Deserialize, Serialize};
use xo_core::XoError;

use crate::auth::{XO_TOKEN_MAX_SKEW_SECS, decode_hex, encode_hex};

/// Control message sent from primary STUN node to collaborating secondary node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XoStunPeerProbe {
    pub unix_ts: u64,
    pub tx_id_hex: String,
    pub client_addr: SocketAddr,
    pub use_alt_port: bool,
    pub other_address: Option<SocketAddr>,
    pub hmac_hex: String,
}

impl XoStunPeerProbe {
    /// Sign a collaboration request using `XO_SECRET` (`aws-lc-rs::hmac`).
    #[must_use]
    pub fn sign(
        secret: &[u8],
        tx_id: [u8; 12],
        client_addr: SocketAddr,
        use_alt_port: bool,
        other_address: Option<SocketAddr>,
    ) -> Self {
        let unix_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let tx_id_hex = encode_hex(&tx_id);
        let canonical = canonical_msg(unix_ts, &tx_id_hex, client_addr, use_alt_port);
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let tag = hmac::sign(&key, canonical.as_bytes());
        Self {
            unix_ts,
            tx_id_hex,
            client_addr,
            use_alt_port,
            other_address,
            hmac_hex: encode_hex(tag.as_ref()),
        }
    }

    /// Verify timestamp window and constant-time HMAC tag.
    pub fn verify(&self, secret: &[u8]) -> Result<[u8; 12], XoError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now.abs_diff(self.unix_ts) > XO_TOKEN_MAX_SKEW_SECS {
            return Err(XoError::StunProtocol("peer probe timestamp skew > 60s".into()));
        }
        let sig = decode_hex(&self.hmac_hex)
            .ok_or_else(|| XoError::StunProtocol("invalid peer hmac hex".into()))?;
        let canonical = canonical_msg(self.unix_ts, &self.tx_id_hex, self.client_addr, self.use_alt_port);
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        hmac::verify(&key, canonical.as_bytes(), &sig)
            .map_err(|_| XoError::StunProtocol("peer hmac mismatch".into()))?;
        let tx_bytes = decode_hex(&self.tx_id_hex)
            .ok_or_else(|| XoError::StunProtocol("invalid tx_id hex".into()))?;
        if tx_bytes.len() != 12 {
            return Err(XoError::StunProtocol("tx_id len != 12".into()));
        }
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&tx_bytes);
        Ok(tx_id)
    }
}

fn canonical_msg(unix_ts: u64, tx_id_hex: &str, client_addr: SocketAddr, use_alt_port: bool) -> String {
    format!("{unix_ts}.{tx_id_hex}.{client_addr}.{use_alt_port}")
}
