//! Exact VMess AEAD key derivation (`CmdKey`, recursive HMAC-SHA256 `KDF`,
//! `EAuID`, header `ALength`/`AHeader` key/nonce, and response zero-AD key/iv).

use aws_lc_rs::hmac;
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;

/// Hardcoded VMess magic UUID salt appended before MD5 to derive `CmdKey`.
pub const VMESS_UUID_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

/// KDF root domain separation string.
pub const VMESS_KDF_SALT: &[u8] = b"VMess AEAD KDF";

/// KDF path constants matching upstream v2fly/Xray specifications verbatim.
pub const KDF_AUTH_ID_KEY: &str = "AES Auth ID Encryption";
pub const KDF_HEADER_LEN_KEY: &str = "VMess Header AEAD Key_Length";
pub const KDF_HEADER_LEN_NONCE: &str = "VMess Header AEAD Nonce_Length";
pub const KDF_HEADER_KEY: &str = "VMess Header AEAD Key";
pub const KDF_HEADER_NONCE: &str = "VMess Header AEAD Nonce";
pub const KDF_RESP_LEN_KEY: &str = "AEAD Resp Header Len Key";
pub const KDF_RESP_LEN_IV: &str = "AEAD Resp Header Len IV";
pub const KDF_RESP_KEY: &str = "AEAD Resp Header Key";
pub const KDF_RESP_IV: &str = "AEAD Resp Header IV";

/// Compute `CmdKey = MD5(uuid_bytes || VMESS_UUID_SALT)`.
#[must_use]
pub fn derive_cmd_key(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(uuid_bytes);
    hasher.update(VMESS_UUID_SALT);
    let out = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(out.as_slice());
    key
}

/// Nested HMAC-SHA256 `KDF(key, path...)` matching v2fly `vmess/aead/kdf.go`.
#[must_use]
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut current_key = VMESS_KDF_SALT.to_vec();
    for seg in path {
        let s_key = hmac::Key::new(hmac::HMAC_SHA256, &current_key);
        let tag = hmac::sign(&s_key, seg);
        current_key = tag.as_ref().to_vec();
    }
    let final_key = hmac::Key::new(hmac::HMAC_SHA256, &current_key);
    let digest = hmac::sign(&final_key, key);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Derive 16-byte `EAuID` AES key from `CmdKey`.
#[must_use]
pub fn derive_auth_id_key(cmd_key: &[u8; 16]) -> [u8; 16] {
    let full = vmess_kdf(cmd_key, &[KDF_AUTH_ID_KEY.as_bytes()]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Derive response body key/IV as `SHA256(req)[:16]`.
#[must_use]
pub fn derive_response_body_key_iv(req_key: &[u8; 16], req_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let rk = Sha256::digest(req_key);
    let ri = Sha256::digest(req_iv);
    let mut out_k = [0u8; 16];
    let mut out_i = [0u8; 16];
    if let Some(s) = rk.get(..16) {
        out_k.copy_from_slice(s);
    }
    if let Some(s) = ri.get(..16) {
        out_i.copy_from_slice(s);
    }
    (out_k, out_i)
}

/// Compute `EAuID` plaintext `[timestamp: i64 BE][rand: u32 BE][crc32_ieee: u32 BE]`.
#[must_use]
pub fn encode_auth_id_plaintext(timestamp_secs: i64, rand_u32: u32) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&timestamp_secs.to_be_bytes());
    buf[8..12].copy_from_slice(&rand_u32.to_be_bytes());
    let crc = crc32fast::hash(&buf[0..12]);
    buf[12..16].copy_from_slice(&crc.to_be_bytes());
    buf
}

/// Produce a deterministic 2-byte SHA3-derived mask sequence (`Opt(M)` chunk length masking).
#[must_use]
pub fn shake128_mask_u16(iv: &[u8; 16], count: usize) -> Vec<u16> {
    use sha3::{Digest, Sha3_256};
    let mut out = Vec::with_capacity(count);
    let mut block_idx = 0u32;
    while out.len() < count {
        let mut h = Sha3_256::new();
        h.update(iv);
        h.update(block_idx.to_le_bytes());
        let d = h.finalize();
        for c in d.chunks_exact(2) {
            if out.len() >= count {
                break;
            }
            let b0 = c.first().copied().unwrap_or(0);
            let b1 = c.get(1).copied().unwrap_or(0);
            out.push(u16::from_be_bytes([b0, b1]));
        }
        block_idx = block_idx.wrapping_add(1);
    }
    out
}
