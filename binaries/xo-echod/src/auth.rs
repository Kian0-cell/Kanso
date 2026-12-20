//! `X-Xo-Token` short-lived HMAC-SHA256 verification using `aws-lc-rs::hmac`,
//! ±60s clock-skew check, bounded 10,000-entry nonce replay cache, anonymous
//! token-bucket rate limiting, and global concurrency semaphore.

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use aws_lc_rs::hmac;
use lru::LruCache;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use xo_core::XoError;

/// Maximum permitted clock skew between token timestamp and server clock.
pub const XO_TOKEN_MAX_SKEW_SECS: u64 = 60;
/// Maximum nonce entries retained for replay protection.
pub const XO_NONCE_CACHE_CAPACITY: usize = 10_000;

/// Sign an `X-Xo-Token` header value (`<unix_ts>.<nonce_hex_16>.<hmac_sha256_hex>`).
///
/// Reused by `xo-cli echo-diag` and E2E tests.
#[must_use]
pub fn sign_xo_token(secret: &[u8], unix_ts: u64, nonce_hex: &str, method: &str, path: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let msg = format!("{unix_ts}.{nonce_hex}.{method}.{path}");
    let tag = hmac::sign(&key, msg.as_bytes());
    let hex_tag = encode_hex(tag.as_ref());
    format!("{unix_ts}.{nonce_hex}.{hex_tag}")
}

/// Generate a fresh `X-Xo-Token` using the current system time and OS CSPRNG.
pub fn mint_xo_token(secret: &[u8], method: &str, path: &str) -> Result<String, XoError> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| XoError::EchodAuth("system clock before unix epoch".into()))?
        .as_secs();
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|e| XoError::EchodAuth(format!("csprng failed: {e}")))?;
    let nonce_hex = encode_hex(&nonce);
    Ok(sign_xo_token(secret, ts, &nonce_hex, method, path))
}

struct RateBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl RateBucket {
    fn new(rps: u64) -> Self {
        let rate = rps.max(1) as f64;
        Self {
            tokens: rate * 2.0,
            capacity: rate * 2.0,
            refill_per_sec: rate,
            last_refill: Instant::now(),
        }
    }

    fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Thread-safe token verifier, replay cache, rate limiter, and speed-test concurrency gate.
pub struct XoAuthGuard {
    secret: ArcSwap<Vec<u8>>,
    allow_insecure_no_auth: bool,
    nonces: Mutex<LruCache<String, u64>>,
    rate_bucket: Mutex<RateBucket>,
    speed_sem: Arc<Semaphore>,
}

impl XoAuthGuard {
    /// Construct a new guard with the configured secret and limits.
    #[must_use]
    pub fn new(
        secret: Vec<u8>,
        allow_insecure_no_auth: bool,
        max_concurrent_speed: usize,
        global_rate_limit_rps: u64,
    ) -> Self {
        let cap = NonZeroUsize::new(XO_NONCE_CACHE_CAPACITY).unwrap_or(NonZeroUsize::MIN);
        Self {
            secret: ArcSwap::from_pointee(secret),
            allow_insecure_no_auth,
            nonces: Mutex::new(LruCache::new(cap)),
            rate_bucket: Mutex::new(RateBucket::new(global_rate_limit_rps)),
            speed_sem: Arc::new(Semaphore::new(max_concurrent_speed.max(1))),
        }
    }

    /// Atomically rotate `XO_SECRET` (e.g., on `SIGHUP`).
    pub fn rotate_secret(&self, new_secret: Vec<u8>) {
        self.secret.store(Arc::new(new_secret));
    }

    /// Read current secret bytes (used by STUN peer HMAC channel).
    #[must_use]
    pub fn current_secret(&self) -> Arc<Vec<u8>> {
        self.secret.load_full()
    }

    /// Check global anonymous rate limit.
    #[must_use]
    pub fn check_rate_limit(&self) -> bool {
        self.rate_bucket
            .lock()
            .map(|mut b| b.try_consume())
            .unwrap_or(false)
    }

    /// Acquire one speed-test concurrency slot without blocking.
    pub fn try_acquire_speed_slot(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.speed_sem).try_acquire_owned().ok()
    }

    /// Return remaining free speed-test concurrency permits (used in assertions/tests).
    #[must_use]
    pub fn available_speed_slots(&self) -> usize {
        self.speed_sem.available_permits()
    }

    /// Verify an `X-Xo-Token` against the active secret, clock window, and replay cache.
    pub fn verify_token(&self, token_opt: Option<&str>, method: &str, path: &str) -> Result<(), XoError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        self.verify_token_at(token_opt, method, path, now_secs)
    }

    /// Deterministic clock-injected verification helper (also used by unit tests).
    pub fn verify_token_at(
        &self,
        token_opt: Option<&str>,
        method: &str,
        path: &str,
        now_secs: u64,
    ) -> Result<(), XoError> {
        if self.allow_insecure_no_auth && token_opt.is_none() {
            return Ok(());
        }
        let token = token_opt.ok_or_else(|| XoError::EchodAuth("missing X-Xo-Token".into()))?;
        let mut parts = token.split('.');
        let ts_str = parts
            .next()
            .ok_or_else(|| XoError::EchodAuth("missing timestamp".into()))?;
        let nonce_hex = parts
            .next()
            .ok_or_else(|| XoError::EchodAuth("missing nonce".into()))?;
        let sig_hex = parts
            .next()
            .ok_or_else(|| XoError::EchodAuth("missing signature".into()))?;
        if parts.next().is_some() {
            return Err(XoError::EchodAuth("unexpected extra token segment".into()));
        }

        let ts: u64 = ts_str
            .parse()
            .map_err(|_| XoError::EchodAuth("invalid timestamp".into()))?;
        if nonce_hex.len() < 8 || nonce_hex.len() > 64 {
            return Err(XoError::EchodAuth("invalid nonce length".into()));
        }
        let skew = now_secs.abs_diff(ts);
        if skew > XO_TOKEN_MAX_SKEW_SECS {
            return Err(XoError::EchodAuth(format!("clock skew {skew}s exceeds 60s")));
        }

        let sig_bytes = decode_hex(sig_hex)
            .ok_or_else(|| XoError::EchodAuth("invalid signature hex".into()))?;
        let secret = self.secret.load();
        if secret.is_empty() {
            return Err(XoError::EchodAuth("empty secret".into()));
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_slice());
        let msg = format!("{ts_str}.{nonce_hex}.{method}.{path}");
        // `aws_lc_rs::hmac::verify` performs constant-time tag verification.
        hmac::verify(&key, msg.as_bytes(), &sig_bytes)
            .map_err(|_| XoError::EchodAuth("hmac verification failed".into()))?;

        // Check & record nonce in bounded LRU replay cache.
        let mut cache = self
            .nonces
            .lock()
            .map_err(|_| XoError::EchodAuth("nonce cache lock poisoned".into()))?;
        if let Some(&seen_ts) = cache.get(nonce_hex)
            && now_secs.abs_diff(seen_ts) <= XO_TOKEN_MAX_SKEW_SECS.saturating_mul(2)
        {
            return Err(XoError::EchodAuth("replayed nonce".into()));
        }
        cache.put(nonce_hex.to_ascii_lowercase(), ts);
        Ok(())
    }
}

/// Lowercase hex encoder (no external crate required).
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(&hi) = HEX.get((b >> 4) as usize) {
            out.push(hi as char);
        }
        if let Some(&lo) = HEX.get((b & 0x0f) as usize) {
            out.push(lo as char);
        }
    }
    out
}

/// Strict lowercase/uppercase hex decoder.
#[must_use]
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = from_hex_nibble(*bytes.get(i)?)?;
        let lo = from_hex_nibble(*bytes.get(i.checked_add(1)?)?)?;
        out.push((hi << 4) | lo);
        i = i.checked_add(2)?;
    }
    Some(out)
}

const fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
