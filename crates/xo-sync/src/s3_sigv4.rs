//! AWS SigV4 HMAC-SHA256 signer helper for S3 / Cloudflare R2 (`aws-lc-rs`, zero AWS SDK).

use aws_lc_rs::hmac;
use sha2::{Digest, Sha256};

/// Compute an AWS Signature Version 4 HMAC-SHA256 signature over `string_to_sign`.
#[must_use]
pub fn sign_s3_sigv4(
    secret_access_key: &str,
    date_yyyymmdd: &str,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> String {
    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_yyyymmdd.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    sig.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 hex digest of an S3 payload.
#[must_use]
pub fn payload_sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    if let Some(s) = tag.as_ref().get(..32) {
        out.copy_from_slice(s);
    }
    out
}
