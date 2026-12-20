//! XTLS-REALITY client authentication primitives, SessionID AEAD sealing,
//! Ed25519 HMAC-SHA512 certificate verification, and silent fallback detection.
//!
//! Verified against `XTLS/REALITY` upstream specification:
//! - `SessionID` 16-byte plaintext layout:
//!   - `[0..3]`: Xray client version `[major, minor, patch]` (e.g. `[26, 3, 27]`)
//!   - `[3]`: reserved `0x00`
//!   - `[4..8]`: Unix timestamp in seconds (`u32 BE`)
//!   - `[8..16]`: `short_id` (0..=8 bytes, right-padded with `0x00`, preserving leading zeroes)
//! - Key derivation (`auth_key`, 32B):
//!   - `HKDF-SHA256(salt = client_random[0..20], ikm = X25519(eph_priv, server_pub), info = b"REALITY")`
//! - AEAD seal (AES-256-GCM, 16B ct + 16B tag = 32B `SessionID`):
//!   - `nonce (12B) = client_random[20..32]`
//!   - `AAD = raw ClientHello bytes with the 32B SessionID zeroed`
//! - Server certificate authentication:
//!   - Leaf cert presents Ed25519 public key (32B) and signature (64B)
//!   - Verify `HMAC-SHA512(auth_key, ed25519_pub) == leaf_cert_sig` in constant time
//!   - Failure means the server silently fell back to its real camouflage target ->
//!     `XoError::RealityFallbackDetected { sni, missing_mlkem768 }`.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use xo_core::XoError;

use crate::profile::XoTlsProfile;
use crate::provider::GROUP_X25519_MLKEM768;

/// Default Xray-compatible client version bytes encoded inside `SessionID[0..3]`.
pub const REALITY_CLIENT_VERSION: [u8; 3] = [26, 3, 27];

/// Parsed REALITY client parameters.
#[derive(Debug, Clone)]
pub struct XoRealityConfig {
    /// Target camouflage SNI hostname.
    pub sni: String,
    /// Server 32-byte X25519 static public key.
    pub server_public_key: [u8; 32],
    /// Decoded `short_id` (0..=8 bytes).
    pub short_id: [u8; 8],
    /// Selected TLS browser fingerprint profile.
    pub profile: XoTlsProfile,
    /// Whether to include `X25519MLKEM768` hybrid share (required by Xray >= v26.9.8).
    pub support_x25519_mlkem768: bool,
    /// Optional spider path (reserved).
    pub spider_x: Option<String>,
}

impl XoRealityConfig {
    /// Construct and validate from Base64/Base64URL `public_key` and hex `short_id`.
    pub fn from_strings(
        sni: impl Into<String>,
        public_key_b64: &str,
        short_id_hex: &str,
        fingerprint: Option<&str>,
        support_x25519_mlkem768: bool,
        spider_x: Option<String>,
    ) -> Result<Self, XoError> {
        let pk_bytes = URL_SAFE_NO_PAD
            .decode(public_key_b64.trim())
            .or_else(|_| URL_SAFE.decode(public_key_b64.trim()))
            .or_else(|_| STANDARD_NO_PAD.decode(public_key_b64.trim()))
            .or_else(|_| STANDARD.decode(public_key_b64.trim()))
            .map_err(|_| XoError::TlsMalformedRecord("invalid REALITY public_key base64".into()))?;
        let server_public_key: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| XoError::TlsMalformedRecord("REALITY public_key must be 32 bytes".into()))?;
        let short_id = decode_short_id(short_id_hex)?;
        let profile = fingerprint
            .map(XoTlsProfile::by_name)
            .unwrap_or_else(XoTlsProfile::chrome_latest);

        Ok(Self {
            sni: sni.into(),
            server_public_key,
            short_id,
            profile,
            support_x25519_mlkem768,
            spider_x,
        })
    }
}

/// Decode a `short_id` hex string (0..=16 hex chars, preserving leading zeroes) into 8 bytes.
pub fn decode_short_id(hex_str: &str) -> Result<[u8; 8], XoError> {
    let trimmed = hex_str.trim();
    let mut out = [0u8; 8];
    if trimmed.is_empty() {
        return Ok(out);
    }
    if trimmed.len() > 16 || !trimmed.len().is_multiple_of(2) {
        return Err(XoError::TlsMalformedRecord(format!(
            "REALITY short_id must be even hex length <= 16, got {}",
            trimmed.len()
        )));
    }
    let bytes = trimmed.as_bytes();
    for i in 0..(bytes.len() / 2) {
        let pair = bytes
            .get(i * 2..i * 2 + 2)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| XoError::TlsMalformedRecord("invalid short_id UTF-8".into()))?;
        let val = u8::from_str_radix(pair, 16)
            .map_err(|_| XoError::TlsMalformedRecord("invalid short_id hex digit".into()))?;
        if let Some(slot) = out.get_mut(i) {
            *slot = val;
        }
    }
    Ok(out)
}

/// Build the 16-byte plaintext `SessionID` header before AEAD sealing.
#[must_use]
pub fn encode_session_id_plaintext(
    version: [u8; 3],
    unix_ts_secs: u32,
    short_id: [u8; 8],
) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[0] = version[0];
    plain[1] = version[1];
    plain[2] = version[2];
    plain[3] = 0x00;
    if let Some(ts) = plain.get_mut(4..8) {
        ts.copy_from_slice(&unix_ts_secs.to_be_bytes());
    }
    if let Some(sid) = plain.get_mut(8..16) {
        sid.copy_from_slice(&short_id);
    }
    plain
}

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// Derive 32-byte REALITY `auth_key` using HKDF-SHA256.
pub fn derive_auth_key(client_random: &[u8; 32], shared_secret: &[u8]) -> Result<[u8; 32], XoError> {
    let salt_bytes = client_random
        .get(..20)
        .ok_or_else(|| XoError::TlsMalformedRecord("missing client_random salt".into()))?;
    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let prk = salt.extract(shared_secret);
    let okm = prk
        .expand(&[b"REALITY"], Len32)
        .map_err(|_| XoError::DnsTls("REALITY HKDF expand failed".into()))?;
    let mut auth_key = [0u8; 32];
    okm.fill(&mut auth_key)
        .map_err(|_| XoError::DnsTls("REALITY HKDF fill failed".into()))?;
    Ok(auth_key)
}

/// Seal the 16-byte `SessionID` plaintext into 32 bytes (`ciphertext || tag`) using AES-256-GCM.
pub fn seal_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    plaintext: &[u8; 16],
    aad_zeroed_client_hello: &[u8],
) -> Result<[u8; 32], XoError> {
    let nonce_bytes: [u8; 12] = client_random
        .get(20..32)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| XoError::TlsMalformedRecord("missing client_random nonce".into()))?;
    let unbound = UnboundKey::new(&AES_256_GCM, auth_key)
        .map_err(|_| XoError::DnsTls("REALITY AES-256-GCM key init failed".into()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad_zeroed_client_hello),
        &mut buf,
    )
    .map_err(|_| XoError::DnsTls("REALITY SessionID seal failed".into()))?;
    buf.try_into()
        .map_err(|_| XoError::DnsTls("REALITY sealed SessionID length != 32".into()))
}

/// Open a 32-byte sealed `SessionID` on the server side (used by loopback tests).
pub fn open_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    sealed: &[u8; 32],
    aad_zeroed_client_hello: &[u8],
) -> Result<[u8; 16], XoError> {
    let nonce_bytes: [u8; 12] = client_random
        .get(20..32)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| XoError::TlsMalformedRecord("missing client_random nonce".into()))?;
    let unbound = UnboundKey::new(&AES_256_GCM, auth_key)
        .map_err(|_| XoError::DnsTls("REALITY AES-256-GCM key init failed".into()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = sealed.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_zeroed_client_hello),
            &mut buf,
        )
        .map_err(|_| XoError::ProxyAuthFailed("REALITY SessionID authentication failed".into()))?;
    plain
        .try_into()
        .map_err(|_| XoError::ProxyAuthFailed("REALITY plaintext length != 16".into()))
}

/// Compute the 64-byte REALITY pseudo-certificate HMAC-SHA512 signature over an Ed25519 pubkey.
#[must_use]
pub fn sign_reality_cert_hmac(auth_key: &[u8; 32], ed25519_pubkey: &[u8; 32]) -> [u8; 64] {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let tag = hmac::sign(&key, ed25519_pubkey);
    let mut out = [0u8; 64];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verify server certificate signature in constant time.
///
/// On mismatch, returns `XoError::RealityFallbackDetected { sni, missing_mlkem768 }`
/// so diagnostics clearly identify silent server fallback instead of generic EOF/cert errors.
pub fn verify_reality_cert_hmac(
    auth_key: &[u8; 32],
    ed25519_pubkey: &[u8; 32],
    cert_signature: &[u8],
    sni: &str,
    client_sent_mlkem768: bool,
) -> Result<(), XoError> {
    let expected = sign_reality_cert_hmac(auth_key, ed25519_pubkey);
    if cert_signature.len() != 64 || expected.ct_eq(cert_signature).unwrap_u8() != 1 {
        return Err(XoError::RealityFallbackDetected {
            sni: sni.to_owned(),
            missing_mlkem768: !client_sent_mlkem768,
        });
    }
    Ok(())
}

/// Generated REALITY ClientHello TLS record paired with its ephemeral `auth_key`.
#[derive(Debug, Clone)]
pub struct XoRealityClientHello {
    /// Complete single-record TLS 1.3 ClientHello ready to send on the wire.
    pub tls_record: Vec<u8>,
    /// Derived 32-byte `auth_key` needed to authenticate the server certificate.
    pub auth_key: [u8; 32],
    /// Client 32-byte random.
    pub client_random: [u8; 32],
    /// Whether `X25519MLKEM768` (`0x11ec`) was advertised in this ClientHello.
    pub sent_mlkem768: bool,
}

/// Build a REALITY-authenticated TLS 1.3 ClientHello record reusing an ephemeral X25519 key pair.
pub fn build_reality_client_hello(
    cfg: &XoRealityConfig,
    unix_ts_secs: u32,
) -> Result<XoRealityClientHello, XoError> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| XoError::DnsTls("X25519 keygen failed".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| XoError::DnsTls("X25519 pubkey failed".into()))?;

    let mut client_random = [0u8; 32];
    getrandom::fill(&mut client_random)
        .map_err(|e| XoError::DnsTls(format!("csprng failed: {e}")))?;

    let server_pk = UnparsedPublicKey::new(&X25519, cfg.server_public_key);
    let auth_key = agreement::agree_ephemeral(
        eph_priv,
        server_pk,
        XoError::DnsTls("X25519 ECDH failed".into()),
        |shared| derive_auth_key(&client_random, shared),
    )?;

    // Build ClientHello extensions
    let mut exts = Vec::with_capacity(256);
    // SNI (0x0000)
    let sni_bytes = cfg.sni.as_bytes();
    let sni_entry_len = 3 + sni_bytes.len();
    let sni_ext_len = 2 + sni_entry_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // supported_versions (0x002b): TLS 1.3
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // supported_groups (0x000a)
    let mut groups = Vec::new();
    if cfg.support_x25519_mlkem768 {
        groups.push(GROUP_X25519_MLKEM768);
    }
    groups.push(0x001d); // X25519
    groups.push(0x0017); // secp256r1
    let g_list_len = groups.len() * 2;
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&((2 + g_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(g_list_len as u16).to_be_bytes());
    for g in groups {
        exts.extend_from_slice(&g.to_be_bytes());
    }

    // key_share (0x0033): X25519 entry
    let ks_entry_len = 2 + 2 + eph_pub.as_ref().len();
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&((2 + ks_entry_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(ks_entry_len as u16).to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&(eph_pub.as_ref().len() as u16).to_be_bytes());
    exts.extend_from_slice(eph_pub.as_ref());

    // ALPN (0x0010)
    if !cfg.profile.alpn.is_empty() {
        let mut alpn_list = Vec::new();
        for proto in &cfg.profile.alpn {
            alpn_list.push(proto.len() as u8);
            alpn_list.extend_from_slice(proto.as_bytes());
        }
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&((2 + alpn_list.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_list);
    }

    // Assemble ClientHello body with zeroed 32B SessionID first (for AAD)
    let mut ch_body = Vec::with_capacity(128 + exts.len());
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    ch_body.extend_from_slice(&client_random);
    ch_body.push(32); // session_id len
    let sid_offset_in_body = ch_body.len();
    ch_body.extend_from_slice(&[0u8; 32]); // zeroed SessionID for AAD

    let cs_bytes_len = cfg.profile.cipher_suites.len() * 2;
    ch_body.extend_from_slice(&(cs_bytes_len as u16).to_be_bytes());
    for cs in &cfg.profile.cipher_suites {
        ch_body.extend_from_slice(&cs.to_be_bytes());
    }
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    // Build handshake message: [0x01][24-bit len][ch_body]
    let hs_len = ch_body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&ch_body);

    // Seal SessionID using zeroed handshake bytes as AAD
    let plain_sid = encode_session_id_plaintext(REALITY_CLIENT_VERSION, unix_ts_secs, cfg.short_id);
    let sealed_sid = seal_session_id(&auth_key, &client_random, &plain_sid, &hs)?;
    let sid_offset_in_hs = 4 + sid_offset_in_body;
    if let Some(slot) = hs.get_mut(sid_offset_in_hs..sid_offset_in_hs + 32) {
        slot.copy_from_slice(&sealed_sid);
    }

    // Wrap into TLS record [0x16][0x03][0x01][len BE][hs]
    let mut tls_record = Vec::with_capacity(5 + hs.len());
    tls_record.push(0x16);
    tls_record.push(0x03);
    tls_record.push(0x01);
    tls_record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    tls_record.extend_from_slice(&hs);

    Ok(XoRealityClientHello {
        tls_record,
        auth_key,
        client_random,
        sent_mlkem768: cfg.support_x25519_mlkem768,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn reality_session_id_seal_open_and_fallback_detection() {
        let short_id = decode_short_id("01234567").unwrap();
        assert_eq!(short_id, [0x01, 0x23, 0x45, 0x67, 0x00, 0x00, 0x00, 0x00]);

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let server_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let server_pub = server_priv.compute_public_key().unwrap();
        let pk_b64 = URL_SAFE_NO_PAD.encode(server_pub.as_ref());

        // Case 1: valid ML-KEM768 client & matching HMAC-SHA512 cert signature
        let cfg = XoRealityConfig::from_strings(
            "www.microsoft.com",
            &pk_b64,
            "01234567",
            Some("chrome_latest"),
            true,
            None,
        )
        .unwrap();
        let ch = build_reality_client_hello(&cfg, 1_766_000_000).unwrap();
        assert!(ch.sent_mlkem768);
        let parsed = crate::parse_client_hello(&ch.tls_record).unwrap();
        assert!(parsed.has_x25519_mlkem768);
        assert_eq!(parsed.session_id.len(), 32);

        let fake_ed_pub = [0x55u8; 32];
        let valid_sig = sign_reality_cert_hmac(&ch.auth_key, &fake_ed_pub);
        assert!(
            verify_reality_cert_hmac(&ch.auth_key, &fake_ed_pub, &valid_sig, &cfg.sni, true)
                .is_ok()
        );

        // Case 2: silent fallback (real site cert doesn't match HMAC-SHA512) without ML-KEM768
        let real_site_sig = [0xaa; 64];
        let err = verify_reality_cert_hmac(
            &ch.auth_key,
            &fake_ed_pub,
            &real_site_sig,
            "www.microsoft.com",
            false,
        )
        .unwrap_err();
        assert_eq!(err.code(), "XO_REALITY_FALLBACK");
        assert!(matches!(
            err,
            XoError::RealityFallbackDetected {
                missing_mlkem768: true,
                ..
            }
        ));

        // Roundtrip SessionID seal/open
        let plain = encode_session_id_plaintext(REALITY_CLIENT_VERSION, 1_766_000_000, short_id);
        let sealed = seal_session_id(&ch.auth_key, &ch.client_random, &plain, b"AAD_ZEROED").unwrap();
        let reopened = open_session_id(&ch.auth_key, &ch.client_random, &sealed, b"AAD_ZEROED").unwrap();
        assert_eq!(reopened, plain);
    }
}
