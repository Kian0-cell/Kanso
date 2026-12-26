//! `xo-sync` — Self-hosted end-to-end encrypted configuration sync (`Argon2id` + `AES-256-GCM`).
//!
//! Strictly excluded from the iOS `KansoTunnel` extension (`xo-ffi`).

pub mod crypto;
pub mod lan_qr;
pub mod merge;
pub mod payload;
pub mod s3_sigv4;
pub mod transport;

pub use crypto::{
    XO_SYNC_FORMAT_VERSION, XoEncryptedBlob, XoKdfParams, decrypt_blob, encrypt_blob,
};
pub use lan_qr::XoLanPairingSession;
pub use merge::{XoMergeOutcome, merge_envelopes};
pub use payload::{XoSyncEnvelope, XoSyncedRecord};
pub use s3_sigv4::{payload_sha256_hex, sign_s3_sigv4};
pub use transport::{XoS3Client, XoS3Config, XoWebDavClient, XoWebDavConfig};
