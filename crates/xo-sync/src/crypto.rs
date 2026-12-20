//! End-to-end encryption envelope (`Argon2id` + `HKDF-SHA256` + `AES-256-GCM` + AAD).
//!
//! Validates KDF parameters against strict min/max bounds to defend against DoS,
//! and zeroizes all derived keys on drop.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use xo_core::XoError;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const XO_SYNC_FORMAT_VERSION: u16 = 1;
pub const MAX_ARGON2_MEM_KIB: u32 = 256 * 1024; // 256 MiB DoS cap
pub const MIN_ARGON2_MEM_KIB: u32 = 8 * 1024;   // 8 MiB floor
pub const MAX_ARGON2_TIME_COST: u32 = 8;

/// KDF parameters embedded in every encrypted sync envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoKdfParams {
    pub mem_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl XoKdfParams {
    #[must_use]
    pub const fn desktop() -> Self {
        Self {
            mem_kib: 64 * 1024,
            time_cost: 2,
            parallelism: 1,
        }
    }

    #[must_use]
    pub const fn mobile() -> Self {
        Self {
            mem_kib: 16 * 1024,
            time_cost: 2,
            parallelism: 1,
        }
    }

    /// Reject maliciously tiny or huge KDF parameters before allocating memory.
    pub fn validate(&self) -> Result<(), XoError> {
        if self.mem_kib < MIN_ARGON2_MEM_KIB || self.mem_kib > MAX_ARGON2_MEM_KIB {
            return Err(XoError::SyncCrypto(format!(
                "argon2 mem_kib {} out of bounds",
                self.mem_kib
            )));
        }
        if self.time_cost == 0 || self.time_cost > MAX_ARGON2_TIME_COST {
            return Err(XoError::SyncCrypto(format!(
                "argon2 time_cost {} out of bounds",
                self.time_cost
            )));
        }
        if self.parallelism == 0 || self.parallelism > 4 {
            return Err(XoError::SyncCrypto(format!(
                "argon2 parallelism {} out of bounds",
                self.parallelism
            )));
        }
        Ok(())
    }
}

/// Self-describing encrypted E2EE sync envelope stored on WebDAV/S3/R2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoEncryptedBlob {
    pub format_version: u16,
    pub schema_ver: u16,
    pub device_id: String,
    pub modified_at_unix: u64,
    pub kdf: XoKdfParams,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl XoEncryptedBlob {
    fn aad_bytes(&self) -> Vec<u8> {
        format!(
            "XOSYNC:v{}:s{}:{}:{}",
            self.format_version, self.schema_ver, self.device_id, self.modified_at_unix
        )
        .into_bytes()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedKeys {
    enc_key: [u8; 32],
}

fn derive_keys(passphrase: &str, salt: &[u8], kdf: XoKdfParams) -> Result<DerivedKeys, XoError> {
    kdf.validate()?;
    let params = Params::new(kdf.mem_kib, kdf.time_cost, kdf.parallelism, Some(32))
        .map_err(|e| XoError::SyncCrypto(format!("argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut master)
        .map_err(|e| XoError::SyncCrypto(format!("argon2 derive: {e}")))?;

    let hk = Hkdf::<Sha256>::new(Some(salt), &master);
    let mut enc_key = [0u8; 32];
    hk.expand(b"xo-sync-aead-enc-v1", &mut enc_key)
        .map_err(|_| XoError::SyncCrypto("hkdf expand failed".into()))?;
    master.zeroize();
    Ok(DerivedKeys { enc_key })
}

/// Encrypt plaintext JSON bytes into an authenticated `XoEncryptedBlob`.
pub fn encrypt_blob(
    passphrase: &str,
    device_id: &str,
    schema_ver: u16,
    modified_at_unix: u64,
    kdf: XoKdfParams,
    plaintext: &[u8],
) -> Result<XoEncryptedBlob, XoError> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| XoError::SyncCrypto(format!("salt rng: {e}")))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| XoError::SyncCrypto(format!("nonce rng: {e}")))?;

    let keys = derive_keys(passphrase, &salt, kdf)?;
    let cipher = Aes256Gcm::new_from_slice(&keys.enc_key)
        .map_err(|_| XoError::SyncCrypto("aes256 init".into()))?;

    let mut blob = XoEncryptedBlob {
        format_version: XO_SYNC_FORMAT_VERSION,
        schema_ver,
        device_id: device_id.to_owned(),
        modified_at_unix,
        kdf,
        salt_b64: base64::engine::general_purpose::STANDARD.encode(salt),
        nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
        ciphertext_b64: String::new(),
    };
    let aad = blob.aad_bytes();
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| XoError::SyncCrypto("encrypt failed".into()))?;
    blob.ciphertext_b64 = base64::engine::general_purpose::STANDARD.encode(ct);
    Ok(blob)
}

/// Decrypt and authenticate an `XoEncryptedBlob`; rejects wrong passphrases or tampered AAD/CT.
pub fn decrypt_blob(passphrase: &str, blob: &XoEncryptedBlob) -> Result<Vec<u8>, XoError> {
    if blob.format_version != XO_SYNC_FORMAT_VERSION {
        return Err(XoError::SyncCrypto(format!(
            "unsupported sync format_version {}",
            blob.format_version
        )));
    }
    let salt = base64::engine::general_purpose::STANDARD
        .decode(&blob.salt_b64)
        .map_err(|_| XoError::SyncCrypto("invalid salt base64".into()))?;
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(&blob.nonce_b64)
        .map_err(|_| XoError::SyncCrypto("invalid nonce base64".into()))?;
    let ct = base64::engine::general_purpose::STANDARD
        .decode(&blob.ciphertext_b64)
        .map_err(|_| XoError::SyncCrypto("invalid ciphertext base64".into()))?;
    if nonce_bytes.len() != 12 {
        return Err(XoError::SyncCrypto("invalid nonce length".into()));
    }

    let nonce_arr: [u8; 12] = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| XoError::SyncCrypto("invalid nonce length".into()))?;
    let keys = derive_keys(passphrase, &salt, blob.kdf)?;
    let cipher = Aes256Gcm::new_from_slice(&keys.enc_key)
        .map_err(|_| XoError::SyncCrypto("aes256 init".into()))?;
    let aad = blob.aad_bytes();
    cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| XoError::SyncCrypto("decryption failed (wrong passphrase or tampered data)".into()))
}
