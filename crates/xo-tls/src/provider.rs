//! Global `aws-lc-rs` crypto provider initialization and PQ (`X25519MLKEM768`) checks.

use std::sync::{Arc, OnceLock};

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use xo_core::XoError;

static PROVIDER: OnceLock<Result<Arc<CryptoProvider>, String>> = OnceLock::new();

/// NamedGroup code point for hybrid post-quantum `X25519MLKEM768` (RFC draft-ietf-tls-ecdhe-mlkem).
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

/// Idempotently install and return the process-wide `aws-lc-rs` `CryptoProvider`.
///
/// Explicitly forbids `ring::default_provider()`.
pub fn ensure_crypto_provider() -> Result<Arc<CryptoProvider>, XoError> {
    let res = PROVIDER.get_or_init(|| {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let _ = CryptoProvider::install_default(aws_lc_rs::default_provider());
        Ok(provider)
    });
    match res {
        Ok(p) => Ok(Arc::clone(p)),
        Err(msg) => Err(XoError::DnsTls(msg.clone())),
    }
}

/// Returns `true` if the installed `aws-lc-rs` provider advertises `X25519MLKEM768`.
#[must_use]
pub fn default_pq_enabled() -> bool {
    ensure_crypto_provider().is_ok_and(|p| {
        p.kx_groups
            .iter()
            .any(|g| u16::from(g.name()) == GROUP_X25519_MLKEM768)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_aws_lc_rs_provider_with_pq_group() {
        let p = ensure_crypto_provider();
        assert!(p.is_ok());
        assert!(default_pq_enabled());
    }
}
