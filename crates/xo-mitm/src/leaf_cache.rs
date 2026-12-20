//! Dynamic leaf certificate issuer with `singleflight` deduplication, bounded LRU,
//! and strict `<= 90d` validity window aligned with modern Apple TLS policies.

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use lru::LruCache;
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::Notify;
use xo_core::XoError;

use crate::ca::XoRootCa;

/// Cached leaf certificate + private key ready for `rustls::ServerConfig`.
#[derive(Clone)]
pub struct XoLeafIdentity {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key_der: Arc<Vec<u8>>,
    pub expires_at: SystemTime,
}

impl XoLeafIdentity {
    /// Convert stored PKCS#8 bytes into a fresh `PrivateKeyDer`.
    #[must_use]
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.as_ref().clone()))
    }
}

/// Thread-safe dynamic leaf certificate cache with `singleflight` coalescing.
pub struct XoLeafCertCache {
    ca: Mutex<Arc<XoRootCa>>,
    lru: Mutex<LruCache<String, XoLeafIdentity>>,
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
    issued_count: AtomicU64,
}

impl XoLeafCertCache {
    /// Create a bounded leaf cache holding at most `capacity` entries.
    #[must_use]
    pub fn new(ca: Arc<XoRootCa>, capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        Self {
            ca: Mutex::new(ca),
            lru: Mutex::new(LruCache::new(cap)),
            inflight: Mutex::new(HashMap::new()),
            issued_count: AtomicU64::new(0),
        }
    }

    /// Total number of leaf certificates signed since creation (useful for singleflight tests).
    #[must_use]
    pub fn issued_count(&self) -> u64 {
        self.issued_count.load(Ordering::Relaxed)
    }

    /// Replace the active `Xo Root CA` and purge all cached leaf certificates.
    pub fn rotate_ca(&self, new_ca: Arc<XoRootCa>) {
        if let Ok(mut g) = self.ca.lock() {
            *g = new_ca;
        }
        if let Ok(mut lru) = self.lru.lock() {
            lru.clear();
        }
    }

    /// Evict cached leaf certificates under memory pressure.
    pub fn evict_pressure(&self) {
        if let Ok(mut lru) = self.lru.lock() {
            lru.clear();
        }
    }

    /// Fetch or sign a leaf certificate for `host`, coalescing concurrent callers.
    pub async fn get_or_issue(&self, host: &str) -> Result<XoLeafIdentity, XoError> {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Err(XoError::MitmCaError("empty leaf certificate host".into()));
        }

        loop {
            // Fast path: valid cache hit.
            if let Ok(mut lru) = self.lru.lock()
                && let Some(entry) = lru.get(&key)
                && entry.expires_at > SystemTime::now()
            {
                return Ok(entry.clone());
            }

            // Singleflight check: wait if another task is already issuing this host.
            let waiter = {
                let mut map = self
                    .inflight
                    .lock()
                    .map_err(|_| XoError::MitmCaError("inflight lock poisoned".into()))?;
                if let Some(existing) = map.get(&key) {
                    Some(Arc::clone(existing))
                } else {
                    map.insert(key.clone(), Arc::new(Notify::new()));
                    None
                }
            };

            if let Some(notify) = waiter {
                notify.notified().await;
                continue;
            }

            // Leader task issues the certificate.
            let ca = self
                .ca
                .lock()
                .map_err(|_| XoError::MitmCaError("ca lock poisoned".into()))?
                .clone();
            let res = issue_leaf_sync(&ca, &key);
            if let Ok(ref ident) = res {
                self.issued_count.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut lru) = self.lru.lock() {
                    lru.put(key.clone(), ident.clone());
                }
            }

            if let Ok(mut map) = self.inflight.lock()
                && let Some(n) = map.remove(&key)
            {
                n.notify_waiters();
            }
            return res;
        }
    }
}

fn issue_leaf_sync(ca: &XoRootCa, host: &str) -> Result<XoLeafIdentity, XoError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| XoError::MitmCaError(format!("leaf keygen failed: {e}")))?;

    let san = if let Ok(ip) = host.parse::<IpAddr>() {
        SanType::IpAddress(ip)
    } else {
        SanType::DnsName(
            host.try_into()
                .map_err(|e| XoError::MitmCaError(format!("invalid SAN host '{host}': {e}")))?,
        )
    };

    let now = SystemTime::now();
    let not_before = now.checked_sub(Duration::from_secs(86_400)).unwrap_or(now);
    let not_after = now
        .checked_add(Duration::from_secs(90 * 86_400))
        .unwrap_or(now);

    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![san];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = not_before.into();
    params.not_after = not_after.into();

    let cert = params
        .signed_by(&key_pair, ca.issuer())
        .map_err(|e| XoError::MitmCaError(format!("leaf sign failed: {e}")))?;

    let leaf_der = CertificateDer::from(cert.der().to_vec());
    let ca_der = CertificateDer::from(ca.cert_der().to_vec());
    let key_der = Arc::new(key_pair.serialize_der());

    Ok(XoLeafIdentity {
        cert_chain: vec![leaf_der, ca_der],
        key_der,
        expires_at: not_after,
    })
}
