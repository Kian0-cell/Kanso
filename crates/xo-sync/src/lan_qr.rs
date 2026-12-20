//! One-time LAN QR pairing token validation (single-use PIN + TLS cert fingerprint pinning).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use xo_core::XoError;

/// Short-lived LAN pairing session (single-use, mandatory TLS fingerprint pinning).
pub struct XoLanPairingSession {
    pub tls_cert_sha256_hex: String,
    pin_tag: Vec<u8>,
    hmac_key: hmac::Key,
    expires_at_unix: u64,
    consumed: AtomicBool,
}

impl XoLanPairingSession {
    /// Create a fresh pairing session valid for `ttl_secs`.
    pub fn new(tls_cert_sha256_hex: String, pin_code: &str, ttl_secs: u64) -> Result<Self, XoError> {
        let mut raw_key = [0u8; 32];
        getrandom::fill(&mut raw_key).map_err(|e| XoError::SyncCrypto(format!("lan rng: {e}")))?;
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &raw_key);
        let pin_tag = hmac::sign(&hmac_key, pin_code.as_bytes()).as_ref().to_vec();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(Self {
            tls_cert_sha256_hex,
            pin_tag,
            hmac_key,
            expires_at_unix: now.saturating_add(ttl_secs),
            consumed: AtomicBool::new(false),
        })
    }

    /// Consume the pairing PIN exactly once; rejects wrong PIN, expiry, or replay.
    pub fn verify_and_consume(&self, submitted_pin: &str, now_unix: u64) -> Result<(), XoError> {
        if now_unix >= self.expires_at_unix {
            return Err(XoError::SyncBackend("LAN pairing session expired".into()));
        }
        if self
            .consumed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(XoError::ReplayDetected("LAN pairing token already consumed".into()));
        }
        hmac::verify(&self.hmac_key, submitted_pin.as_bytes(), &self.pin_tag)
            .map_err(|_| XoError::ProxyAuthFailed("invalid LAN pairing PIN".into()))
    }
}
