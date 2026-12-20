//! Data-driven TLS ClientHello fingerprint profiles (`Chrome` / `Safari` / `Firefox`).
//!
//! No single hardcoded fingerprint constant is baked into handshake logic; all
//! parameters live inside `XoTlsProfile` and can be inspected/diffed by `ja4_check`.

use serde::{Deserialize, Serialize};

use crate::provider::GROUP_X25519_MLKEM768;

/// Named TLS signature/group/cipher metadata for a browser profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoTlsProfile {
    /// Logical identifier (e.g. `"chrome_latest"`, `"safari"`, `"firefox"`).
    pub id: String,
    /// Browser version baseline label.
    pub version_label: String,
    /// ALPN protocol order (e.g. `["h2", "http/1.1"]`).
    pub alpn: Vec<String>,
    /// Preferred TLS cipher suites (IANA u16 identifiers, excluding GREASE).
    pub cipher_suites: Vec<u16>,
    /// Preferred signature algorithms.
    pub signature_algorithms: Vec<u16>,
    /// Preferred named groups (`X25519MLKEM768` first when PQ enabled).
    pub supported_groups: Vec<u16>,
    /// Emit RFC 8701 GREASE values.
    pub enable_grease: bool,
    /// Permute TLS extension order (Chrome 110+ behavior).
    pub permute_extensions: bool,
    /// Emit RFC 7685 padding extension when needed.
    pub enable_padding_rfc7685: bool,
    /// RFC 8879 certificate compression algorithms (`zlib=1`, `brotli=2`, `zstd=3`).
    pub cert_compression: Vec<u16>,
    /// Enable hybrid post-quantum `X25519MLKEM768` key share (required by Xray >= v26.9.8).
    pub enable_x25519_mlkem768: bool,
    /// Emit GREASE ECH extension (guarded against `CVE-2026-27017` HPKE suite mismatch).
    pub enable_grease_ech: bool,
    /// Expected HPKE KDF/AEAD pair for GREASE ECH (`(kdf_id, aead_id)`).
    pub grease_ech_kdf_aead: Option<(u16, u16)>,
    /// Optional expected `JA4` benchmark string (`a_b_c`).
    pub expected_ja4: Option<String>,
}

impl XoTlsProfile {
    /// Look up a built-in profile by name (`chrome` / `chrome_latest`, `safari`, `firefox`).
    #[must_use]
    pub fn by_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "safari" => Self::safari(),
            "firefox" => Self::firefox(),
            _ => Self::chrome_latest(),
        }
    }

    /// Modern Chrome profile with `X25519MLKEM768`, GREASE, extension permutation, Brotli cert compression.
    #[must_use]
    pub fn chrome_latest() -> Self {
        Self {
            id: "chrome_latest".into(),
            version_label: "Chrome 131+".into(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            cipher_suites: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            signature_algorithms: vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ],
            supported_groups: vec![GROUP_X25519_MLKEM768, 0x001d, 0x0017, 0x0018],
            enable_grease: true,
            permute_extensions: true,
            enable_padding_rfc7685: true,
            cert_compression: vec![0x0002], // brotli
            enable_x25519_mlkem768: true,
            enable_grease_ech: true,
            // HKDF-SHA256 (0x0001) + AES-128-GCM (0x0001) — Chrome GREASE ECH alignment
            grease_ech_kdf_aead: Some((0x0001, 0x0001)),
            expected_ja4: None,
        }
    }

    /// Modern Safari profile with `X25519MLKEM768`, GREASE, Zlib cert compression.
    #[must_use]
    pub fn safari() -> Self {
        Self {
            id: "safari".into(),
            version_label: "Safari 18+".into(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            cipher_suites: vec![
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
                0xc009, 0xc014, 0xc013,
            ],
            signature_algorithms: vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ],
            supported_groups: vec![GROUP_X25519_MLKEM768, 0x001d, 0x0017, 0x0018, 0x0019],
            enable_grease: true,
            permute_extensions: false,
            enable_padding_rfc7685: false,
            cert_compression: vec![0x0001], // zlib
            enable_x25519_mlkem768: true,
            enable_grease_ech: false,
            grease_ech_kdf_aead: None,
            expected_ja4: None,
        }
    }

    /// Modern Firefox profile (no GREASE, Zlib/Brotli/Zstd cert compression, PQ enabled).
    #[must_use]
    pub fn firefox() -> Self {
        Self {
            id: "firefox".into(),
            version_label: "Firefox 133+".into(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            cipher_suites: vec![
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            signature_algorithms: vec![
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
            ],
            supported_groups: vec![GROUP_X25519_MLKEM768, 0x001d, 0x0017, 0x0018, 0x0019],
            enable_grease: false,
            permute_extensions: false,
            enable_padding_rfc7685: false,
            cert_compression: vec![0x0001, 0x0002, 0x0003],
            enable_x25519_mlkem768: true,
            enable_grease_ech: true,
            grease_ech_kdf_aead: Some((0x0001, 0x0001)),
            expected_ja4: None,
        }
    }

    /// Guardrail check aligned with `CVE-2026-27017` (rejects mismatched GREASE ECH HPKE config).
    #[must_use]
    pub fn validate_grease_ech_consistency(&self) -> bool {
        if !self.enable_grease_ech {
            return true;
        }
        matches!(self.grease_ech_kdf_aead, Some((0x0001, 0x0001 | 0x0003)))
    }
}

/// Check if an IANA `u16` value is an RFC 8701 GREASE code point (`0x?a?a`).
#[must_use]
pub const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0xff))
}
