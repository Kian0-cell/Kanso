//! Pure-Rust TLS 1.3 XTLS-REALITY client handshake and encrypted stream (`RFC 8446`).
//!
//! Why a dedicated minimal TLS 1.3 client instead of `rustls::ClientConnection`?
//! REALITY requires sealing a 32-byte authenticated `SessionID` inside `ClientHello`
//! using `HKDF-SHA256(client_random[0..20], X25519(eph_priv, server_pub), "REALITY")`,
//! reusing that **exact** ephemeral X25519 (or `X25519MLKEM768` `0x11ec`) key share
//! for the TLS 1.3 key schedule, and verifying the server leaf certificate via
//! constant-time `HMAC-SHA512(auth_key, ed25519_pub) == cert_sig` (returning
//! `XoError::RealityFallbackDetected` on mismatch instead of generic cert failure).
//!
//! Supports:
//! - `X25519MLKEM768` (`0x11ec`, advertised BEFORE `X25519` per Xray >= v26.9.8) & `X25519` (`0x001d`)
//! - `TLS_AES_128_GCM_SHA256` (`0x1301`), `TLS_AES_256_GCM_SHA384` (`0x1302`),
//!   `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)
//! - Full `EncryptedExtensions` ALPN extraction, `CertificateVerify` Ed25519 verification,
//!   `Finished` MAC verification, `KeyUpdate`, and `close_notify` EOF handling.
//! - Zero `unsafe`, zero panics, zero new dependencies (`aws-lc-rs` only).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, Algorithm as AeadAlg, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{Context as DigestCtx, SHA256, SHA384};
use aws_lc_rs::hkdf::{HKDF_SHA256, HKDF_SHA384, KeyType, Prk};
use aws_lc_rs::hmac;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey as SigPubKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xo_core::XoError;

use crate::provider::GROUP_X25519_MLKEM768;
use crate::reality::{
    REALITY_CLIENT_VERSION, XoRealityConfig, derive_auth_key, encode_session_id_plaintext,
    seal_session_id, verify_reality_cert_hmac,
};

const GROUP_X25519: u16 = 0x001d;
const GROUP_SECP256R1: u16 = 0x0017;

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const CT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const CT_ALERT: u8 = 0x15;
const CT_HANDSHAKE: u8 = 0x16;
const CT_APPLICATION_DATA: u8 = 0x17;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;

const MAX_TLS_PLAINTEXT: usize = 16_384;
const MAX_TLS_RECORD_BODY: usize = 16_384 + 256;
const ED25519_OID: [u8; 3] = [0x2b, 0x65, 0x70];

/// Result of a successful TLS 1.3 REALITY client handshake.
pub struct XoRealityTlsResult<S> {
    /// Authenticated TLS 1.3 encrypted stream.
    pub stream: XoRealityStream<S>,
    /// Negotiated ALPN protocol (e.g. `"h2"` or `"http/1.1"`).
    pub alpn: Option<String>,
    /// Whether the server actually negotiated `X25519MLKEM768` (`0x11ec`).
    pub used_x25519_mlkem768: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    fn from_wire(v: u16) -> Option<Self> {
        match v {
            CS_AES_128_GCM_SHA256 => Some(Self::Aes128GcmSha256),
            CS_AES_256_GCM_SHA384 => Some(Self::Aes256GcmSha384),
            CS_CHACHA20_POLY1305_SHA256 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn aead_alg(self) -> &'static AeadAlg {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    fn hkdf_alg(self) -> aws_lc_rs::hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => HKDF_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HKDF_SHA256,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

struct DynLen(usize);
impl KeyType for DynLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn transcript_hash(cs: CipherSuite, msgs: &[u8]) -> Vec<u8> {
    let mut ctx = match cs {
        CipherSuite::Aes256GcmSha384 => DigestCtx::new(&SHA384),
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => DigestCtx::new(&SHA256),
    };
    ctx.update(msgs);
    ctx.finish().as_ref().to_vec()
}

fn hkdf_expand_label(
    prk: &Prk,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, XoError> {
    let full_label_len = 6usize
        .checked_add(label.len())
        .ok_or_else(|| XoError::DnsTls("TLS 1.3 label overflow".into()))?;
    if full_label_len > 255 || context.len() > 255 {
        return Err(XoError::DnsTls("TLS 1.3 HKDF label/context too long".into()));
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let slices = [info.as_slice()];
    let okm = prk
        .expand(&slices, DynLen(out_len))
        .map_err(|_| XoError::DnsTls("TLS 1.3 HKDF expand failed".into()))?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out)
        .map_err(|_| XoError::DnsTls("TLS 1.3 HKDF fill failed".into()))?;
    Ok(out)
}

fn derive_secret(cs: CipherSuite, secret: &[u8], label: &[u8], transcript: &[u8]) -> Result<Vec<u8>, XoError> {
    let prk = Prk::new_less_safe(cs.hkdf_alg(), secret);
    let th = transcript_hash(cs, transcript);
    hkdf_expand_label(&prk, label, &th, cs.hash_len())
}

fn finished_key(cs: CipherSuite, traffic_secret: &[u8]) -> Result<Vec<u8>, XoError> {
    let prk = Prk::new_less_safe(cs.hkdf_alg(), traffic_secret);
    hkdf_expand_label(&prk, b"finished", &[], cs.hash_len())
}

fn compute_finished(cs: CipherSuite, traffic_secret: &[u8], transcript: &[u8]) -> Result<Vec<u8>, XoError> {
    let fk = finished_key(cs, traffic_secret)?;
    let th = transcript_hash(cs, transcript);
    let key = hmac::Key::new(cs.hmac_alg(), &fk);
    Ok(hmac::sign(&key, &th).as_ref().to_vec())
}

struct TrafficCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    cs: CipherSuite,
    secret: Vec<u8>,
}

impl TrafficCipher {
    fn from_secret(cs: CipherSuite, secret: Vec<u8>) -> Result<Self, XoError> {
        let prk = Prk::new_less_safe(cs.hkdf_alg(), &secret);
        let key_bytes = hkdf_expand_label(&prk, b"key", &[], cs.key_len())?;
        let iv_bytes = hkdf_expand_label(&prk, b"iv", &[], 12)?;
        let iv: [u8; 12] = iv_bytes
            .try_into()
            .map_err(|_| XoError::DnsTls("TLS 1.3 iv length invalid".into()))?;
        let unbound = UnboundKey::new(cs.aead_alg(), &key_bytes)
            .map_err(|_| XoError::DnsTls("TLS 1.3 AEAD key init failed".into()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
            cs,
            secret,
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = self.iv;
        let seq_b = self.seq.to_be_bytes();
        for i in 0..8 {
            if let (Some(dst), Some(src)) = (n.get_mut(4 + i), seq_b.get(i)) {
                *dst ^= *src;
            }
        }
        self.seq = self.seq.wrapping_add(1);
        n
    }

    fn seal_record(&mut self, inner_ct: u8, payload: &[u8]) -> Result<Vec<u8>, XoError> {
        let mut buf = Vec::with_capacity(payload.len() + 1 + 16);
        buf.extend_from_slice(payload);
        buf.push(inner_ct);
        let ct_len = buf.len() + 16;
        let hdr = [
            CT_APPLICATION_DATA,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xff) as u8,
            (ct_len & 0xff) as u8,
        ];
        let nonce = self.next_nonce();
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&hdr), &mut buf)
            .map_err(|_| XoError::DnsTls("TLS 1.3 seal failed".into()))?;
        let mut rec = Vec::with_capacity(5 + buf.len());
        rec.extend_from_slice(&hdr);
        rec.extend_from_slice(&buf);
        Ok(rec)
    }

    fn open_record(&mut self, hdr: &[u8; 5], body: &[u8]) -> Result<(u8, Vec<u8>), XoError> {
        let nonce = self.next_nonce();
        let mut buf = body.to_vec();
        let plain = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(hdr), &mut buf)
            .map_err(|_| XoError::DnsTls("TLS 1.3 record decryption failed".into()))?;
        // Strip zero padding from end; last non-zero byte is inner ContentType.
        let mut end = plain.len();
        while end > 0 && plain.get(end - 1).copied() == Some(0) {
            end -= 1;
        }
        if end == 0 {
            return Err(XoError::TlsMalformedRecord("TLS 1.3 inner plaintext missing type".into()));
        }
        let inner_ct = plain.get(end - 1).copied().unwrap_or(0);
        let content = plain.get(..end - 1).unwrap_or(&[]).to_vec();
        Ok((inner_ct, content))
    }

    fn update_key(&mut self) -> Result<(), XoError> {
        let prk = Prk::new_less_safe(self.cs.hkdf_alg(), &self.secret);
        let next_secret = hkdf_expand_label(&prk, b"traffic upd", &[], self.cs.hash_len())?;
        *self = Self::from_secret(self.cs, next_secret)?;
        Ok(())
    }
}

/// Perform a full TLS 1.3 REALITY client handshake over `stream`.
pub async fn connect_reality<S>(
    mut stream: S,
    cfg: &XoRealityConfig,
    alpn_override: &[String],
) -> Result<XoRealityTlsResult<S>, XoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Generate raw 32-byte X25519 scalar so auth_key derivation and TLS 1.3
    // ServerHello ECDHE share the EXACT same client ephemeral X25519 keypair.
    let mut x25519_seed = [0u8; 32];
    getrandom::fill(&mut x25519_seed)
        .map_err(|e| XoError::DnsTls(format!("REALITY csprng failed: {e}")))?;

    let x25519_priv = aws_lc_rs::agreement::PrivateKey::from_private_key(&X25519, &x25519_seed)
        .map_err(|_| XoError::DnsTls("REALITY X25519 from_private_key failed".into()))?;
    let x25519_pub = x25519_priv
        .compute_public_key()
        .map_err(|_| XoError::DnsTls("REALITY X25519 pubkey failed".into()))?;

    let mut client_random = [0u8; 32];
    getrandom::fill(&mut client_random)
        .map_err(|e| XoError::DnsTls(format!("REALITY client_random csprng: {e}")))?;

    let server_static_pk = UnparsedPublicKey::new(&X25519, cfg.server_public_key.as_slice());
    let auth_key = {
        let priv_for_auth =
            aws_lc_rs::agreement::PrivateKey::from_private_key(&X25519, &x25519_seed)
                .map_err(|_| XoError::DnsTls("REALITY X25519 re-init failed".into()))?;
        let eph_wrap = agree_private_x25519(&priv_for_auth, &server_static_pk)?;
        derive_auth_key(&client_random, &eph_wrap)?
    };

    let mlkem_dk = if cfg.support_x25519_mlkem768 {
        Some(
            DecapsulationKey::generate(&ML_KEM_768)
                .map_err(|_| XoError::DnsTls("REALITY ML-KEM-768 keygen failed".into()))?,
        )
    } else {
        None
    };
    let mlkem_ek_bytes = if let Some(ref dk) = mlkem_dk {
        Some(
            dk.encapsulation_key()
                .and_then(|ek| ek.key_bytes())
                .map_err(|_| XoError::DnsTls("REALITY ML-KEM-768 ek failed".into()))?
                .as_ref()
                .to_vec(),
        )
    } else {
        None
    };

    let alpn_list = if alpn_override.is_empty() {
        cfg.profile.alpn.as_slice()
    } else {
        alpn_override
    };

    let unix_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);

    let ch_hs = build_tls13_reality_client_hello(
        cfg,
        &client_random,
        x25519_pub.as_ref(),
        mlkem_ek_bytes.as_deref(),
        alpn_list,
        &auth_key,
        unix_ts,
    )?;

    let mut transcript = ch_hs.clone();
    write_plain_record(&mut stream, CT_HANDSHAKE, 0x03, 0x01, &ch_hs).await?;
    stream.flush().await?;

    // Read ServerHello (skip ChangeCipherSpec if any)
    let sh_hs = loop {
        let (ct, body) = read_raw_record(&mut stream).await?;
        if ct == CT_CHANGE_CIPHER_SPEC {
            continue;
        }
        if ct == CT_ALERT {
            return Err(XoError::DnsTls(format!(
                "REALITY server sent TLS alert during ServerHello: {body:?}"
            )));
        }
        if ct != CT_HANDSHAKE {
            return Err(XoError::TlsMalformedRecord(format!(
                "REALITY expected Handshake (0x16), got 0x{ct:02x}"
            )));
        }
        break body;
    };

    let parsed_sh = parse_server_hello(&sh_hs)?;
    transcript.extend_from_slice(&sh_hs);

    let cs = CipherSuite::from_wire(parsed_sh.cipher_suite).ok_or_else(|| {
        XoError::DnsTls(format!(
            "REALITY unsupported TLS 1.3 cipher suite 0x{:04x}",
            parsed_sh.cipher_suite
        ))
    })?;

    let (shared_secret, used_mlkem768) = match parsed_sh.key_share_group {
        GROUP_X25519_MLKEM768 => {
            let dk = mlkem_dk.ok_or_else(|| {
                XoError::DnsTls("REALITY server picked X25519MLKEM768 unexpectedly".into())
            })?;
            let ct_slice = parsed_sh
                .key_share_data
                .get(..1088)
                .ok_or_else(|| XoError::TlsMalformedRecord("truncated ML-KEM-768 ct".into()))?;
            let srv_x_slice = parsed_sh
                .key_share_data
                .get(1088..1088 + 32)
                .ok_or_else(|| XoError::TlsMalformedRecord("truncated hybrid X25519 pk".into()))?;
            let mlkem_ss = dk
                .decapsulate(Ciphertext::from(ct_slice))
                .map_err(|_| XoError::DnsTls("REALITY ML-KEM-768 decapsulate failed".into()))?;
            let srv_x_pk = UnparsedPublicKey::new(&X25519, srv_x_slice);
            let x_ss = agree_private_x25519(&x25519_priv, &srv_x_pk)?;
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(mlkem_ss.as_ref());
            combined.extend_from_slice(&x_ss);
            (combined, true)
        }
        GROUP_X25519 => {
            if parsed_sh.key_share_data.len() != 32 {
                return Err(XoError::TlsMalformedRecord("REALITY X25519 server share != 32B".into()));
            }
            let srv_x_pk = UnparsedPublicKey::new(&X25519, parsed_sh.key_share_data.as_slice());
            let x_ss = agree_private_x25519(&x25519_priv, &srv_x_pk)?;
            (x_ss.to_vec(), false)
        }
        other => {
            return Err(XoError::DnsTls(format!(
                "REALITY unsupported ServerHello group 0x{other:04x}"
            )));
        }
    };

    // RFC 8446 §7.1 TLS 1.3 Key Schedule
    let zeros = vec![0u8; cs.hash_len()];
    let early_secret_bytes = hkdf_extract(cs, &zeros, &zeros);
    let derived1 = derive_secret(cs, &early_secret_bytes, b"derived", &[])?;
    let handshake_secret = hkdf_extract(cs, &derived1, &shared_secret);
    let client_hs_secret = derive_secret(cs, &handshake_secret, b"c hs traffic", &transcript)?;
    let server_hs_secret = derive_secret(cs, &handshake_secret, b"s hs traffic", &transcript)?;

    let mut srv_cipher = TrafficCipher::from_secret(cs, server_hs_secret.clone())?;
    let mut cli_hs_cipher = TrafficCipher::from_secret(cs, client_hs_secret.clone())?;

    // Consume encrypted server handshake flight:
    // EncryptedExtensions -> Certificate -> CertificateVerify -> Finished
    let mut hs_buf = Vec::new();
    let mut negotiated_alpn: Option<String> = None;
    let mut leaf_ed25519_pub: Option<[u8; 32]> = None;
    let mut got_ee = false;
    let mut got_cert = false;
    let mut got_cv = false;
    let mut got_fin = false;

    while !got_fin {
        if hs_buf.len() < 4 {
            let (ct, hdr, raw_body) = read_raw_record_with_hdr(&mut stream).await?;
            if ct == CT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if ct == CT_ALERT {
                return Err(XoError::DnsTls(format!(
                    "REALITY server sent plaintext alert: {raw_body:?}"
                )));
            }
            if ct != CT_APPLICATION_DATA {
                return Err(XoError::TlsMalformedRecord(format!(
                    "REALITY expected ApplicationData wrapper, got 0x{ct:02x}"
                )));
            }
            let (inner_ct, content) = srv_cipher.open_record(&hdr, &raw_body)?;
            if inner_ct == CT_ALERT {
                return Err(XoError::DnsTls(format!(
                    "REALITY server sent encrypted alert: {content:?}"
                )));
            }
            if inner_ct != CT_HANDSHAKE {
                return Err(XoError::TlsMalformedRecord(format!(
                    "REALITY unexpected inner content type 0x{inner_ct:02x}"
                )));
            }
            hs_buf.extend_from_slice(&content);
            continue;
        }
        let msg_type = hs_buf.first().copied().unwrap_or(0);
        let msg_len = (usize::from(hs_buf.get(1).copied().unwrap_or(0)) << 16)
            | (usize::from(hs_buf.get(2).copied().unwrap_or(0)) << 8)
            | usize::from(hs_buf.get(3).copied().unwrap_or(0));
        let total = 4usize
            .checked_add(msg_len)
            .ok_or_else(|| XoError::TlsMalformedRecord("TLS hs msg len overflow".into()))?;
        if hs_buf.len() < total {
            let (ct, hdr, raw_body) = read_raw_record_with_hdr(&mut stream).await?;
            if ct == CT_CHANGE_CIPHER_SPEC {
                continue;
            }
            let (inner_ct, content) = srv_cipher.open_record(&hdr, &raw_body)?;
            if inner_ct == CT_ALERT {
                return Err(XoError::DnsTls(format!(
                    "REALITY server sent encrypted alert: {content:?}"
                )));
            }
            hs_buf.extend_from_slice(&content);
            continue;
        }
        let full_msg = hs_buf.get(..total).unwrap_or(&[]).to_vec();
        let body = full_msg.get(4..).unwrap_or(&[]);
        hs_buf.drain(..total);

        match msg_type {
            HS_ENCRYPTED_EXTENSIONS => {
                negotiated_alpn = parse_encrypted_extensions_alpn(body);
                transcript.extend_from_slice(&full_msg);
                got_ee = true;
            }
            HS_CERTIFICATE => {
                let leaf_der = parse_certificate_leaf_der(body)?;
                let (ed_pub, cert_sig) = parse_x509_ed25519_pub_and_sig(leaf_der).map_err(|_| {
                    // If the server returned a non-Ed25519 real site cert (e.g. RSA/ECDSA),
                    // that is the signature of silent REALITY fallback to camouflage dest!
                    XoError::RealityFallbackDetected {
                        sni: cfg.sni.clone(),
                        missing_mlkem768: !cfg.support_x25519_mlkem768,
                    }
                })?;
                verify_reality_cert_hmac(
                    &auth_key,
                    &ed_pub,
                    &cert_sig,
                    &cfg.sni,
                    cfg.support_x25519_mlkem768,
                )?;
                leaf_ed25519_pub = Some(ed_pub);
                transcript.extend_from_slice(&full_msg);
                got_cert = true;
            }
            HS_CERTIFICATE_VERIFY => {
                let ed_pub = leaf_ed25519_pub.ok_or_else(|| {
                    XoError::TlsMalformedRecord("CertificateVerify before Certificate".into())
                })?;
                let (_sig_alg, sig_bytes) = parse_certificate_verify(body)?;
                let th = transcript_hash(cs, &transcript);
                let mut signed_msg = Vec::with_capacity(64 + 34 + th.len());
                signed_msg.extend_from_slice(&[0x20u8; 64]);
                signed_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                signed_msg.extend_from_slice(&th);
                let verifier = SigPubKey::new(&ED25519, &ed_pub);
                verifier
                    .verify(&signed_msg, sig_bytes)
                    .map_err(|_| XoError::ProxyAuthFailed("REALITY CertificateVerify failed".into()))?;
                transcript.extend_from_slice(&full_msg);
                got_cv = true;
            }
            HS_FINISHED => {
                let expected = compute_finished(cs, &server_hs_secret, &transcript)?;
                if body != expected.as_slice() {
                    return Err(XoError::ProxyAuthFailed(
                        "REALITY server Finished MAC mismatch".into(),
                    ));
                }
                transcript.extend_from_slice(&full_msg);
                got_fin = true;
            }
            other => {
                return Err(XoError::TlsMalformedRecord(format!(
                    "REALITY unexpected server handshake message {other}"
                )));
            }
        }
    }

    if !got_ee || !got_cert || !got_cv {
        return Err(XoError::TlsMalformedRecord(
            "REALITY server handshake missing required message".into(),
        ));
    }

    // Derive application traffic secrets from transcript through server Finished
    let derived2 = derive_secret(cs, &handshake_secret, b"derived", &[])?;
    let master_secret = hkdf_extract(cs, &derived2, &zeros);
    let client_app_secret = derive_secret(cs, &master_secret, b"c ap traffic", &transcript)?;
    let server_app_secret = derive_secret(cs, &master_secret, b"s ap traffic", &transcript)?;

    // Send middlebox compat ChangeCipherSpec + encrypted client Finished
    write_plain_record(&mut stream, CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, &[0x01]).await?;
    let cli_fin_mac = compute_finished(cs, &client_hs_secret, &transcript)?;
    let mut cli_fin_hs = Vec::with_capacity(4 + cli_fin_mac.len());
    cli_fin_hs.push(HS_FINISHED);
    cli_fin_hs.push(0x00);
    cli_fin_hs.push(0x00);
    cli_fin_hs.push(cli_fin_mac.len() as u8);
    cli_fin_hs.extend_from_slice(&cli_fin_mac);
    let fin_rec = cli_hs_cipher.seal_record(CT_HANDSHAKE, &cli_fin_hs)?;
    stream.write_all(&fin_rec).await?;
    stream.flush().await?;

    let read_cipher = TrafficCipher::from_secret(cs, server_app_secret)?;
    let write_cipher = TrafficCipher::from_secret(cs, client_app_secret)?;

    Ok(XoRealityTlsResult {
        stream: XoRealityStream::new(stream, read_cipher, write_cipher),
        alpn: negotiated_alpn,
        used_x25519_mlkem768: used_mlkem768,
    })
}

fn hkdf_extract(cs: CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(cs.hmac_alg(), salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

fn agree_private_x25519(
    priv_key: &aws_lc_rs::agreement::PrivateKey,
    peer_pk: &UnparsedPublicKey<&[u8]>,
) -> Result<[u8; 32], XoError> {
    let res = aws_lc_rs::agreement::agree(
        priv_key,
        peer_pk,
        XoError::DnsTls("REALITY X25519 agree failed".into()),
        |shared| {
            let mut out = [0u8; 32];
            let len = out.len().min(shared.len());
            if let (Some(d), Some(s)) = (out.get_mut(..len), shared.get(..len)) {
                d.copy_from_slice(s);
            }
            Ok(out)
        },
    )?;
    Ok(res)
}

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

fn pick_distinct_grease_values() -> [u16; 5] {
    let mut rnd = [0u8; 8];
    let _ = getrandom::fill(&mut rnd);
    let mut out = [0x0a0au16; 5];
    let mut base = (rnd[0] & 0x0f) as usize;
    for (idx, slot) in out.iter_mut().enumerate() {
        let step = 1 + ((rnd.get(idx + 1).copied().unwrap_or(1) & 0x03) as usize);
        base = (base + step) & 0x0f;
        *slot = GREASE_TABLE[base];
    }
    out
}

fn push_ext(list: &mut Vec<Vec<u8>>, ext_type: u16, data: &[u8]) {
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    list.push(buf);
}

#[allow(clippy::too_many_arguments)]
fn build_tls13_reality_client_hello(
    cfg: &XoRealityConfig,
    client_random: &[u8; 32],
    x25519_pub: &[u8],
    mlkem768_ek: Option<&[u8]>,
    alpn_list: &[String],
    auth_key: &[u8; 32],
    unix_ts_secs: u32,
) -> Result<Vec<u8>, XoError> {
    let profile = &cfg.profile;
    let [grease_cs, grease_group, grease_ver, grease_ext1, grease_ext2] =
        pick_distinct_grease_values();

    let mut core_exts: Vec<Vec<u8>> = Vec::with_capacity(18);

    // 1. server_name (0x0000)
    {
        let sni_b = cfg.sni.as_bytes();
        let sni_entry_len = 3 + sni_b.len();
        let mut data = Vec::with_capacity(2 + sni_entry_len);
        data.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        data.push(0x00);
        data.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        data.extend_from_slice(sni_b);
        push_ext(&mut core_exts, 0x0000, &data);
    }

    // 2. extended_master_secret (0x0017) + renegotiation_info (0xff01) + session_ticket (0x0023)
    push_ext(&mut core_exts, 0x0017, &[]);
    push_ext(&mut core_exts, 0xff01, &[0x00]);
    push_ext(&mut core_exts, 0x0023, &[]);

    // 3. supported_versions (0x002b): GREASE (if enabled) + TLS 1.3 (+ TLS 1.2 for browser parity)
    {
        let mut vers = Vec::with_capacity(6);
        if profile.enable_grease {
            vers.extend_from_slice(&grease_ver.to_be_bytes());
        }
        vers.extend_from_slice(&0x0304u16.to_be_bytes());
        vers.extend_from_slice(&0x0303u16.to_be_bytes());
        let mut data = Vec::with_capacity(1 + vers.len());
        data.push(vers.len() as u8);
        data.extend_from_slice(&vers);
        push_ext(&mut core_exts, 0x002b, &data);
    }

    // 4. signature_algorithms (0x000d): honor profile + guarantee Ed25519 (0x0807) for REALITY
    {
        let mut sig_algs = profile.signature_algorithms.clone();
        if sig_algs.is_empty() {
            sig_algs.extend_from_slice(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501]);
        }
        if !sig_algs.contains(&0x0807) {
            sig_algs.push(0x0807);
        }
        let mut data = Vec::with_capacity(2 + sig_algs.len() * 2);
        data.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
        for s in sig_algs {
            data.extend_from_slice(&s.to_be_bytes());
        }
        push_ext(&mut core_exts, 0x000d, &data);
    }

    // 5. supported_groups (0x000a): GREASE (if enabled) + X25519MLKEM768 FIRST + X25519 + profile curves
    {
        let mut groups = Vec::with_capacity(6);
        if profile.enable_grease {
            groups.push(grease_group);
        }
        if mlkem768_ek.is_some() {
            groups.push(GROUP_X25519_MLKEM768);
        }
        groups.push(GROUP_X25519);
        for &g in &profile.supported_groups {
            if g != GROUP_X25519_MLKEM768 && g != GROUP_X25519 && !groups.contains(&g) {
                groups.push(g);
            }
        }
        if !groups.contains(&GROUP_SECP256R1) {
            groups.push(GROUP_SECP256R1);
        }
        let mut data = Vec::with_capacity(2 + groups.len() * 2);
        data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            data.extend_from_slice(&g.to_be_bytes());
        }
        push_ext(&mut core_exts, 0x000a, &data);
    }

    // 6. ec_point_formats (0x000b) + status_request (0x0005) + signed_certificate_timestamp (0x0012)
    push_ext(&mut core_exts, 0x000b, &[0x01, 0x00]);
    push_ext(&mut core_exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    push_ext(&mut core_exts, 0x0012, &[]);

    // 7. psk_key_exchange_modes (0x002d)
    push_ext(&mut core_exts, 0x002d, &[0x01, 0x01]);

    // 8. key_share (0x0033): GREASE 1-byte share (if enabled) + X25519MLKEM768 + X25519
    {
        let mut ks_entries = Vec::with_capacity(mlkem768_ek.map_or(48, |e| e.len() + 88));
        if profile.enable_grease {
            ks_entries.extend_from_slice(&grease_group.to_be_bytes());
            ks_entries.extend_from_slice(&1u16.to_be_bytes());
            ks_entries.push(0x00);
        }
        if let Some(ek) = mlkem768_ek {
            let share_len = ek.len() + x25519_pub.len();
            ks_entries.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
            ks_entries.extend_from_slice(&(share_len as u16).to_be_bytes());
            ks_entries.extend_from_slice(ek);
            ks_entries.extend_from_slice(x25519_pub);
        }
        ks_entries.extend_from_slice(&GROUP_X25519.to_be_bytes());
        ks_entries.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
        ks_entries.extend_from_slice(x25519_pub);
        let mut data = Vec::with_capacity(2 + ks_entries.len());
        data.extend_from_slice(&(ks_entries.len() as u16).to_be_bytes());
        data.extend_from_slice(&ks_entries);
        push_ext(&mut core_exts, 0x0033, &data);
    }

    // 9. ALPN (0x0010)
    let mut has_h2 = false;
    if !alpn_list.is_empty() {
        let mut alpn_bytes = Vec::new();
        for p in alpn_list {
            if p == "h2" {
                has_h2 = true;
            }
            if !p.is_empty() && p.len() <= 255 {
                alpn_bytes.push(p.len() as u8);
                alpn_bytes.extend_from_slice(p.as_bytes());
            }
        }
        if !alpn_bytes.is_empty() {
            let mut data = Vec::with_capacity(2 + alpn_bytes.len());
            data.extend_from_slice(&(alpn_bytes.len() as u16).to_be_bytes());
            data.extend_from_slice(&alpn_bytes);
            push_ext(&mut core_exts, 0x0010, &data);
        }
    }

    // 10. compress_certificate (0x001b, RFC 8879) — Chrome: brotli(2), Safari: zlib(1)
    if !profile.cert_compression.is_empty() {
        let alg_bytes = profile.cert_compression.len() * 2;
        let mut data = Vec::with_capacity(1 + alg_bytes);
        data.push(alg_bytes as u8);
        for &alg in &profile.cert_compression {
            data.extend_from_slice(&alg.to_be_bytes());
        }
        push_ext(&mut core_exts, 0x001b, &data);
    }

    // 11. application_settings (0x4469, ALPS) for Chrome profiles negotiating h2
    if has_h2 && profile.id.starts_with("chrome") {
        // supported_protocols: length(2) + [len("h2")=2, b"h2"]
        push_ext(&mut core_exts, 0x4469, &[0x00, 0x03, 0x02, b'h', b'2']);
    }

    // Chrome 110+ extension order permutation (CSPRNG Fisher-Yates).
    if profile.permute_extensions && core_exts.len() > 1 {
        let mut shuffle_rnd = vec![0u8; core_exts.len()];
        let _ = getrandom::fill(&mut shuffle_rnd);
        for i in (1..core_exts.len()).rev() {
            let r = usize::from(shuffle_rnd.get(i).copied().unwrap_or(0));
            let j = r % (i + 1);
            core_exts.swap(i, j);
        }
    }

    // Assemble final extension wire buffer: leading GREASE + core_exts + trailing GREASE.
    let mut exts = Vec::with_capacity(mlkem768_ek.map_or(384, |e| e.len() + 512));
    if profile.enable_grease {
        exts.extend_from_slice(&grease_ext1.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
    }
    for ext in &core_exts {
        exts.extend_from_slice(ext);
    }
    if profile.enable_grease {
        exts.extend_from_slice(&grease_ext2.to_be_bytes());
        exts.extend_from_slice(&1u16.to_be_bytes());
        exts.push(0x00);
    }

    // Cipher suites: optional GREASE + TLS 1.3 core + browser profile suites.
    let mut suites: Vec<u16> = Vec::with_capacity(profile.cipher_suites.len() + 4);
    if profile.enable_grease {
        suites.push(grease_cs);
    }
    for &cs in &profile.cipher_suites {
        if !suites.contains(&cs) {
            suites.push(cs);
        }
    }
    for required in [
        CS_AES_128_GCM_SHA256,
        CS_AES_256_GCM_SHA384,
        CS_CHACHA20_POLY1305_SHA256,
    ] {
        if !suites.contains(&required) {
            suites.push(required);
        }
    }

    // RFC 7685 padding (0x0015): avoid 256..=511 byte ClientHello middlebox bug (Chrome parity).
    if profile.enable_padding_rfc7685 {
        let body_len_without_pad = 2 + 32 + 1 + 32 + 2 + suites.len() * 2 + 2 + 2 + exts.len();
        if (256..=511).contains(&body_len_without_pad) {
            let pad_data_len = 512usize.saturating_sub(body_len_without_pad).saturating_sub(4);
            exts.extend_from_slice(&0x0015u16.to_be_bytes());
            exts.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
            exts.resize(exts.len() + pad_data_len, 0x00);
        }
    }

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(client_random);
    body.push(32); // SessionID len
    let sid_off_body = body.len();
    body.extend_from_slice(&[0u8; 32]); // zeroed for AAD
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(HS_CLIENT_HELLO);
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(&body);

    let sid_plain = encode_session_id_plaintext(REALITY_CLIENT_VERSION, unix_ts_secs, cfg.short_id);
    let sealed_sid = seal_session_id(auth_key, client_random, &sid_plain, &hs)?;
    let sid_off_hs = 4 + sid_off_body;
    if let Some(slot) = hs.get_mut(sid_off_hs..sid_off_hs + 32) {
        slot.copy_from_slice(&sealed_sid);
    }
    Ok(hs)
}

struct ParsedServerHello {
    cipher_suite: u16,
    key_share_group: u16,
    key_share_data: Vec<u8>,
}

fn parse_server_hello(hs: &[u8]) -> Result<ParsedServerHello, XoError> {
    if hs.first().copied() != Some(HS_SERVER_HELLO) {
        return Err(XoError::TlsMalformedRecord("expected ServerHello".into()));
    }
    let body = hs.get(4..).unwrap_or(&[]);
    let mut off = 2 + 32; // legacy_version + random
    let sid_len = *body
        .get(off)
        .ok_or_else(|| XoError::TlsMalformedRecord("SH missing session_id len".into()))?
        as usize;
    off = off
        .checked_add(1 + sid_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("SH session_id overflow".into()))?;
    let cipher_suite = read_u16(body, off)?;
    off += 3; // cipher_suite (2) + legacy_compression_method (1)
    let ext_len = read_u16(body, off)? as usize;
    off += 2;
    let ext_end = off
        .checked_add(ext_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("SH ext overflow".into()))?;
    if ext_end > body.len() {
        return Err(XoError::TlsMalformedRecord("SH extensions truncated".into()));
    }
    let mut key_share_group = 0u16;
    let mut key_share_data = Vec::new();
    while off + 4 <= ext_end {
        let etype = read_u16(body, off)?;
        let elen = read_u16(body, off + 2)? as usize;
        let ds = off + 4;
        let de = ds
            .checked_add(elen)
            .ok_or_else(|| XoError::TlsMalformedRecord("SH ext len overflow".into()))?;
        let data = body
            .get(ds..de)
            .ok_or_else(|| XoError::TlsMalformedRecord("SH ext truncated".into()))?;
        if etype == 0x0033 && data.len() >= 4 {
            key_share_group = read_u16(data, 0)?;
            let klen = read_u16(data, 2)? as usize;
            key_share_data = data
                .get(4..4 + klen)
                .ok_or_else(|| XoError::TlsMalformedRecord("SH key_share truncated".into()))?
                .to_vec();
        }
        off = de;
    }
    Ok(ParsedServerHello {
        cipher_suite,
        key_share_group,
        key_share_data,
    })
}

fn parse_encrypted_extensions_alpn(body: &[u8]) -> Option<String> {
    let ext_len = read_u16(body, 0).ok()? as usize;
    let ext_end = 2usize.checked_add(ext_len)?.min(body.len());
    let mut off = 2usize;
    while off + 4 <= ext_end {
        let etype = read_u16(body, off).ok()?;
        let elen = read_u16(body, off + 2).ok()? as usize;
        let ds = off + 4;
        let de = ds.checked_add(elen)?;
        if etype == 0x0010 {
            let d = body.get(ds..de)?;
            let plen = *d.get(2)? as usize;
            let pbytes = d.get(3..3 + plen)?;
            return std::str::from_utf8(pbytes).ok().map(str::to_owned);
        }
        off = de;
    }
    None
}

fn parse_certificate_leaf_der(body: &[u8]) -> Result<&[u8], XoError> {
    let ctx_len = *body
        .first()
        .ok_or_else(|| XoError::TlsMalformedRecord("Certificate missing context len".into()))?
        as usize;
    let list_len_off = 1 + ctx_len;
    let list_len = read_u24(body, list_len_off)?;
    let first_off = list_len_off + 3;
    let cert_len = read_u24(body, first_off)?;
    let cert_start = first_off + 3;
    let cert_end = cert_start
        .checked_add(cert_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("Certificate len overflow".into()))?;
    if list_len == 0 || cert_len == 0 {
        return Err(XoError::TlsMalformedRecord("empty Certificate chain".into()));
    }
    body.get(cert_start..cert_end)
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated leaf Certificate DER".into()))
}

fn parse_certificate_verify(body: &[u8]) -> Result<(u16, &[u8]), XoError> {
    let sig_alg = read_u16(body, 0)?;
    let sig_len = read_u16(body, 2)? as usize;
    let sig = body
        .get(4..4 + sig_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated CertificateVerify sig".into()))?;
    Ok((sig_alg, sig))
}

/// Minimal safe ASN.1 DER extractor returning `(ed25519_pub_32, cert_sig_64)`.
fn parse_x509_ed25519_pub_and_sig(der: &[u8]) -> Result<([u8; 32], Vec<u8>), XoError> {
    let (tag, cert_inner, _) = der_tlv(der)?;
    if tag != 0x30 {
        return Err(XoError::TlsMalformedRecord("X.509 cert not SEQUENCE".into()));
    }
    // [0] tbsCertificate, [1] signatureAlgorithm, [2] signatureValue
    let (tbs_tag, tbs_inner, after_tbs) = der_tlv(cert_inner)?;
    if tbs_tag != 0x30 {
        return Err(XoError::TlsMalformedRecord("X.509 tbsCertificate not SEQUENCE".into()));
    }
    let (_, _, after_sig_alg) = der_tlv(after_tbs)?;
    let (sig_tag, sig_val, _) = der_tlv(after_sig_alg)?;
    if sig_tag != 0x03 || sig_val.first().copied() != Some(0x00) {
        return Err(XoError::TlsMalformedRecord("X.509 sig not BIT STRING".into()));
    }
    let sig_bytes = sig_val.get(1..).unwrap_or(&[]).to_vec();

    // Walk tbsCertificate fields to subjectPublicKeyInfo (index 6 with optional [0] version)
    let mut cur = tbs_inner;
    if cur.first().copied() == Some(0xa0) {
        let (_, _, next) = der_tlv(cur)?;
        cur = next;
    }
    for _ in 0..5 {
        let (_, _, next) = der_tlv(cur)?;
        cur = next;
    }
    let (spki_tag, spki_inner, _) = der_tlv(cur)?;
    if spki_tag != 0x30 {
        return Err(XoError::TlsMalformedRecord("X.509 SPKI not SEQUENCE".into()));
    }
    let (alg_tag, alg_inner, after_alg) = der_tlv(spki_inner)?;
    if alg_tag != 0x30 {
        return Err(XoError::TlsMalformedRecord("X.509 SPKI alg not SEQUENCE".into()));
    }
    let (oid_tag, oid_bytes, _) = der_tlv(alg_inner)?;
    if oid_tag != 0x06 || oid_bytes != ED25519_OID {
        return Err(XoError::TlsMalformedRecord("X.509 leaf key is not Ed25519".into()));
    }
    let (pk_tag, pk_val, _) = der_tlv(after_alg)?;
    if pk_tag != 0x03 || pk_val.first().copied() != Some(0x00) || pk_val.len() != 33 {
        return Err(XoError::TlsMalformedRecord("X.509 Ed25519 pubkey invalid".into()));
    }
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(pk_val.get(1..33).unwrap_or(&[]));
    Ok((ed_pub, sig_bytes))
}

fn der_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), XoError> {
    let tag = *buf
        .first()
        .ok_or_else(|| XoError::TlsMalformedRecord("DER unexpected EOF".into()))?;
    let b1 = *buf
        .get(1)
        .ok_or_else(|| XoError::TlsMalformedRecord("DER missing length".into()))?;
    let (len, hdr_len) = if (b1 & 0x80) == 0 {
        (b1 as usize, 2usize)
    } else {
        let num_bytes = (b1 & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return Err(XoError::TlsMalformedRecord("DER length bytes invalid".into()));
        }
        let mut l = 0usize;
        for i in 0..num_bytes {
            let byte = *buf
                .get(2 + i)
                .ok_or_else(|| XoError::TlsMalformedRecord("DER long length truncated".into()))?;
            l = (l << 8) | (byte as usize);
        }
        (l, 2 + num_bytes)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| XoError::TlsMalformedRecord("DER len overflow".into()))?;
    let inner = buf
        .get(hdr_len..end)
        .ok_or_else(|| XoError::TlsMalformedRecord("DER value truncated".into()))?;
    let rest = buf.get(end..).unwrap_or(&[]);
    Ok((tag, inner, rest))
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, XoError> {
    let slice = bytes
        .get(off..off.saturating_add(2))
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated u16".into()))?;
    Ok(u16::from_be_bytes([
        slice.first().copied().unwrap_or(0),
        slice.get(1).copied().unwrap_or(0),
    ]))
}

fn read_u24(bytes: &[u8], off: usize) -> Result<usize, XoError> {
    let slice = bytes
        .get(off..off.saturating_add(3))
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated u24".into()))?;
    Ok((usize::from(slice.first().copied().unwrap_or(0)) << 16)
        | (usize::from(slice.get(1).copied().unwrap_or(0)) << 8)
        | usize::from(slice.get(2).copied().unwrap_or(0)))
}

async fn write_plain_record<S: AsyncWrite + Unpin>(
    stream: &mut S,
    ct: u8,
    major: u8,
    minor: u8,
    body: &[u8],
) -> Result<(), XoError> {
    let mut rec = Vec::with_capacity(5 + body.len());
    rec.push(ct);
    rec.push(major);
    rec.push(minor);
    rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
    rec.extend_from_slice(body);
    stream.write_all(&rec).await?;
    Ok(())
}

async fn read_raw_record<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(u8, Vec<u8>), XoError> {
    let (ct, _, body) = read_raw_record_with_hdr(stream).await?;
    Ok((ct, body))
}

async fn read_raw_record_with_hdr<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, [u8; 5], Vec<u8>), XoError> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_RECORD_BODY {
        return Err(XoError::TlsMalformedRecord(format!(
            "TLS record body too large: {len}"
        )));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((hdr[0], hdr, body))
}

/// Authenticated encrypted TLS 1.3 stream implementing `AsyncRead + AsyncWrite`.
pub struct XoRealityStream<S> {
    inner: S,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    raw_in: Vec<u8>,
    raw_pos: usize,
    raw_hdr: [u8; 5],
    raw_stage_hdr: bool,
    raw_target: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    eof: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> XoRealityStream<S> {
    fn new(inner: S, read_cipher: TrafficCipher, write_cipher: TrafficCipher) -> Self {
        Self {
            inner,
            read_cipher,
            write_cipher,
            raw_in: vec![0u8; 5],
            raw_pos: 0,
            raw_hdr: [0u8; 5],
            raw_stage_hdr: true,
            raw_target: 5,
            plain_in: Vec::new(),
            plain_pos: 0,
            eof: false,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> XoRealityStream<S> {
    fn drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let Some(rem) = self.write_buf.get(self.write_pos..) else {
                break;
            };
            match Pin::new(&mut self.inner).poll_write(cx, rem) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "REALITY underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos = self.write_pos.saturating_add(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for XoRealityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if this.plain_pos < this.plain_in.len() {
                let rem = this.plain_in.get(this.plain_pos..).unwrap_or(&[]);
                let n = rem.len().min(buf.remaining());
                if let Some(src) = rem.get(..n) {
                    buf.put_slice(src);
                }
                this.plain_pos = this.plain_pos.saturating_add(n);
                if this.plain_pos >= this.plain_in.len() {
                    this.plain_in.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            while this.raw_pos < this.raw_target {
                let Some(dst) = this.raw_in.get_mut(this.raw_pos..this.raw_target) else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "REALITY read buffer error",
                    )));
                };
                let mut rb = ReadBuf::new(dst);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.raw_pos = this.raw_pos.saturating_add(n);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if this.raw_stage_hdr {
                let Some(hdr_s) = this.raw_in.get(..5) else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "REALITY header truncated",
                    )));
                };
                this.raw_hdr.copy_from_slice(hdr_s);
                let body_len = u16::from_be_bytes([this.raw_hdr[3], this.raw_hdr[4]]) as usize;
                if body_len > MAX_TLS_RECORD_BODY {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "REALITY record too large",
                    )));
                }
                this.raw_stage_hdr = false;
                this.raw_pos = 0;
                this.raw_target = body_len;
                if this.raw_in.len() < body_len {
                    this.raw_in.resize(body_len, 0);
                }
                continue;
            }

            let body = this.raw_in.get(..this.raw_target).unwrap_or(&[]);
            let ct = this.raw_hdr[0];
            this.raw_stage_hdr = true;
            this.raw_pos = 0;
            this.raw_target = 5;

            if ct == CT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if ct == CT_ALERT {
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
            if ct != CT_APPLICATION_DATA {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "REALITY unexpected record type",
                )));
            }
            let (inner_ct, content) = this
                .read_cipher
                .open_record(&this.raw_hdr, body)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            match inner_ct {
                CT_APPLICATION_DATA => {
                    this.plain_in = content;
                    this.plain_pos = 0;
                }
                CT_ALERT => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                CT_HANDSHAKE => {
                    // Ignore NewSessionTicket; handle KeyUpdate cleanly.
                    if content.first().copied() == Some(HS_KEY_UPDATE) {
                        let _ = this.read_cipher.update_key();
                    } else if content.first().copied() == Some(HS_NEW_SESSION_TICKET) {
                        // benign post-handshake message
                    }
                }
                _ => {}
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for XoRealityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let take = buf.len().min(MAX_TLS_PLAINTEXT);
        let Some(slice) = buf.get(..take) else {
            return Poll::Ready(Ok(0));
        };
        let rec = this
            .write_cipher
            .seal_record(CT_APPLICATION_DATA, slice)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        this.write_buf = rec;
        this.write_pos = 0;
        let _ = this.drain_write(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = this.drain_write(cx);
        if this.write_buf.is_empty()
            && let Ok(alert) = this.write_cipher.seal_record(CT_ALERT, &[1, 0])
        {
            this.write_buf = alert;
            this.write_pos = 0;
            let _ = this.drain_write(cx);
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use aws_lc_rs::kem::EncapsulationKey;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use crate::reality::sign_reality_cert_hmac;

    fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let l = content.len();
        if l < 128 {
            out.push(l as u8);
        } else if l < 256 {
            out.push(0x81);
            out.push(l as u8);
        } else {
            out.push(0x82);
            out.push(((l >> 8) & 0xff) as u8);
            out.push((l & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn build_fake_reality_ed25519_cert(ed_pub: &[u8; 32], hmac_sig: &[u8; 64]) -> Vec<u8> {
        let oid = [0x06, 0x03, 0x2b, 0x65, 0x70];
        let alg = der_wrap(0x30, &oid);
        let mut spki_bs = vec![0x00];
        spki_bs.extend_from_slice(ed_pub);
        let spki_inner = [alg.as_slice(), &der_wrap(0x03, &spki_bs)].concat();
        let spki = der_wrap(0x30, &spki_inner);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_wrap(0x02, &[0x01])); // serial
        tbs_body.extend_from_slice(&alg); // sig alg
        tbs_body.extend_from_slice(&der_wrap(0x30, &[])); // issuer
        tbs_body.extend_from_slice(&der_wrap(0x30, &[])); // validity
        tbs_body.extend_from_slice(&der_wrap(0x30, &[])); // subject
        tbs_body.extend_from_slice(&spki);
        let tbs = der_wrap(0x30, &tbs_body);

        let mut sig_bs = vec![0x00];
        sig_bs.extend_from_slice(hmac_sig);
        let cert_inner = [tbs.as_slice(), &alg, &der_wrap(0x03, &sig_bs)].concat();
        der_wrap(0x30, &cert_inner)
    }

    async fn run_reality_test_server(
        mut stream: tokio::io::DuplexStream,
        server_x25519_seed: [u8; 32],
        expect_mlkem: bool,
        tamper_sig: bool,
    ) {
        let (ct, ch_hs) = read_raw_record(&mut stream).await.unwrap();
        assert_eq!(ct, CT_HANDSHAKE);
        let body = &ch_hs[4..];
        let client_random: [u8; 32] = body[2..34].try_into().unwrap();
        let sid_len = body[34] as usize;
        assert_eq!(sid_len, 32);
        let sealed_sid: [u8; 32] = body[35..67].try_into().unwrap();

        // Find key_share in ClientHello extensions
        let mut off = 67;
        let cs_len = read_u16(body, off).unwrap() as usize;
        off += 2 + cs_len;
        let comp_len = body[off] as usize;
        off += 1 + comp_len;
        let ext_len = read_u16(body, off).unwrap() as usize;
        off += 2;
        let ext_end = off + ext_len;
        let mut mlkem_ek = None;
        let mut cli_x_pub = None;
        while off + 4 <= ext_end {
            let et = read_u16(body, off).unwrap();
            let el = read_u16(body, off + 2).unwrap() as usize;
            let data = &body[off + 4..off + 4 + el];
            if et == 0x0033 {
                let mut ko = 2;
                while ko + 4 <= data.len() {
                    let g = read_u16(data, ko).unwrap();
                    let kl = read_u16(data, ko + 2).unwrap() as usize;
                    let kd = &data[ko + 4..ko + 4 + kl];
                    if g == GROUP_X25519_MLKEM768 {
                        mlkem_ek = Some(kd[..1184].to_vec());
                        cli_x_pub = Some(kd[1184..1216].to_vec());
                    } else if g == GROUP_X25519 && cli_x_pub.is_none() {
                        cli_x_pub = Some(kd.to_vec());
                    }
                    ko += 4 + kl;
                }
            }
            off += 4 + el;
        }
        assert_eq!(mlkem_ek.is_some(), expect_mlkem);

        let srv_static = aws_lc_rs::agreement::PrivateKey::from_private_key(&X25519, &server_x25519_seed).unwrap();
        let cli_x = cli_x_pub.unwrap();
        let shared_auth = agree_private_x25519(&srv_static, &UnparsedPublicKey::new(&X25519, cli_x.as_slice())).unwrap();
        let auth_key = derive_auth_key(&client_random, &shared_auth).unwrap();

        let mut zeroed_ch = ch_hs.clone();
        zeroed_ch[39..71].fill(0);
        let plain_sid = crate::reality::open_session_id(&auth_key, &client_random, &sealed_sid, &zeroed_ch).unwrap();
        assert_eq!(&plain_sid[..3], &REALITY_CLIENT_VERSION);

        // Build ServerHello
        let mut eph_seed = [0u8; 32];
        fill_rand_test(&mut eph_seed);
        let srv_eph = aws_lc_rs::agreement::PrivateKey::from_private_key(&X25519, &eph_seed).unwrap();
        let srv_eph_pub = srv_eph.compute_public_key().unwrap();
        let x_ss = agree_private_x25519(&srv_eph, &UnparsedPublicKey::new(&X25519, cli_x.as_slice())).unwrap();

        let (sel_group, srv_ks_data, tls_ss) = if let Some(ek_b) = mlkem_ek {
            let ek = EncapsulationKey::new(&ML_KEM_768, &ek_b).unwrap();
            let (ct, ss) = ek.encapsulate().unwrap();
            let mut ks = Vec::with_capacity(1120);
            ks.extend_from_slice(ct.as_ref());
            ks.extend_from_slice(srv_eph_pub.as_ref());
            let mut comb = Vec::with_capacity(64);
            comb.extend_from_slice(ss.as_ref());
            comb.extend_from_slice(&x_ss);
            (GROUP_X25519_MLKEM768, ks, comb)
        } else {
            (GROUP_X25519, srv_eph_pub.as_ref().to_vec(), x_ss.to_vec())
        };

        let mut sh_exts = Vec::new();
        sh_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions TLS 1.3
        sh_exts.extend_from_slice(&0x0033u16.to_be_bytes());
        sh_exts.extend_from_slice(&((4 + srv_ks_data.len()) as u16).to_be_bytes());
        sh_exts.extend_from_slice(&sel_group.to_be_bytes());
        sh_exts.extend_from_slice(&(srv_ks_data.len() as u16).to_be_bytes());
        sh_exts.extend_from_slice(&srv_ks_data);

        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&[0x77u8; 32]);
        sh_body.push(32);
        sh_body.extend_from_slice(&sealed_sid);
        sh_body.extend_from_slice(&CS_AES_128_GCM_SHA256.to_be_bytes());
        sh_body.push(0x00);
        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);

        let mut sh_hs = vec![HS_SERVER_HELLO, 0, ((sh_body.len() >> 8) & 0xff) as u8, (sh_body.len() & 0xff) as u8];
        sh_hs.extend_from_slice(&sh_body);
        write_plain_record(&mut stream, CT_HANDSHAKE, 0x03, 0x03, &sh_hs).await.unwrap();

        let cs = CipherSuite::Aes128GcmSha256;
        let mut transcript = ch_hs;
        transcript.extend_from_slice(&sh_hs);
        let zeros = vec![0u8; cs.hash_len()];
        let early = hkdf_extract(cs, &zeros, &zeros);
        let d1 = derive_secret(cs, &early, b"derived", &[]).unwrap();
        let hs_sec = hkdf_extract(cs, &d1, &tls_ss);
        let c_hs = derive_secret(cs, &hs_sec, b"c hs traffic", &transcript).unwrap();
        let s_hs = derive_secret(cs, &hs_sec, b"s hs traffic", &transcript).unwrap();
        let mut s_cipher = TrafficCipher::from_secret(cs, s_hs.clone()).unwrap();
        let mut c_hs_cipher = TrafficCipher::from_secret(cs, c_hs).unwrap();

        // EncryptedExtensions with ALPN = "h2"
        let ee_body = [0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2'];
        let mut ee_hs = vec![HS_ENCRYPTED_EXTENSIONS, 0, 0, ee_body.len() as u8];
        ee_hs.extend_from_slice(&ee_body);
        transcript.extend_from_slice(&ee_hs);
        stream.write_all(&s_cipher.seal_record(CT_HANDSHAKE, &ee_hs).unwrap()).await.unwrap();

        // Certificate (Ed25519 with HMAC-SHA512 signature)
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
        let ed_pub: [u8; 32] = ed_kp.public_key().as_ref().try_into().unwrap();
        let mut cert_sig = sign_reality_cert_hmac(&auth_key, &ed_pub);
        if tamper_sig {
            cert_sig[0] ^= 0xff;
        }
        let cert_der = build_fake_reality_ed25519_cert(&ed_pub, &cert_sig);
        let entry_len = 3 + cert_der.len() + 2;
        let mut cert_body = vec![0x00, ((entry_len >> 16) & 0xff) as u8, ((entry_len >> 8) & 0xff) as u8, (entry_len & 0xff) as u8];
        cert_body.extend_from_slice(&[((cert_der.len() >> 16) & 0xff) as u8, ((cert_der.len() >> 8) & 0xff) as u8, (cert_der.len() & 0xff) as u8]);
        cert_body.extend_from_slice(&cert_der);
        cert_body.extend_from_slice(&[0x00, 0x00]); // cert extensions
        let mut cert_hs = vec![HS_CERTIFICATE, ((cert_body.len() >> 16) & 0xff) as u8, ((cert_body.len() >> 8) & 0xff) as u8, (cert_body.len() & 0xff) as u8];
        cert_hs.extend_from_slice(&cert_body);
        transcript.extend_from_slice(&cert_hs);
        stream.write_all(&s_cipher.seal_record(CT_HANDSHAKE, &cert_hs).unwrap()).await.unwrap();

        // CertificateVerify
        let th = transcript_hash(cs, &transcript);
        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        signed.extend_from_slice(&th);
        let sig = ed_kp.sign(&signed);
        let mut cv_body = vec![0x08, 0x07, 0x00, sig.as_ref().len() as u8];
        cv_body.extend_from_slice(sig.as_ref());
        let mut cv_hs = vec![HS_CERTIFICATE_VERIFY, 0, 0, cv_body.len() as u8];
        cv_hs.extend_from_slice(&cv_body);
        transcript.extend_from_slice(&cv_hs);
        stream.write_all(&s_cipher.seal_record(CT_HANDSHAKE, &cv_hs).unwrap()).await.unwrap();

        // Finished
        let fin_mac = compute_finished(cs, &s_hs, &transcript).unwrap();
        let mut fin_hs = vec![HS_FINISHED, 0, 0, fin_mac.len() as u8];
        fin_hs.extend_from_slice(&fin_mac);
        transcript.extend_from_slice(&fin_hs);
        stream.write_all(&s_cipher.seal_record(CT_HANDSHAKE, &fin_hs).unwrap()).await.unwrap();
        stream.flush().await.unwrap();

        if tamper_sig {
            return;
        }

        // Read client CCS + Finished
        let (ccs_ct, _) = read_raw_record(&mut stream).await.unwrap();
        assert_eq!(ccs_ct, CT_CHANGE_CIPHER_SPEC);
        let (_, cli_fin_hdr, cli_fin_raw) = read_raw_record_with_hdr(&mut stream).await.unwrap();
        let _ = c_hs_cipher.open_record(&cli_fin_hdr, &cli_fin_raw).unwrap();

        // Echo encrypted app data
        let d2 = derive_secret(cs, &hs_sec, b"derived", &[]).unwrap();
        let master = hkdf_extract(cs, &d2, &zeros);
        let c_ap = derive_secret(cs, &master, b"c ap traffic", &transcript).unwrap();
        let s_ap = derive_secret(cs, &master, b"s ap traffic", &transcript).unwrap();
        let mut s_ap_c = TrafficCipher::from_secret(cs, s_ap).unwrap();
        let mut c_ap_c = TrafficCipher::from_secret(cs, c_ap).unwrap();

        let (_, ah, ab) = read_raw_record_with_hdr(&mut stream).await.unwrap();
        let (ict, payload) = c_ap_c.open_record(&ah, &ab).unwrap();
        assert_eq!(ict, CT_APPLICATION_DATA);
        stream.write_all(&s_ap_c.seal_record(CT_APPLICATION_DATA, &payload).unwrap()).await.unwrap();
        stream.flush().await.unwrap();
    }

    fn fill_rand_test(out: &mut [u8]) {
        getrandom::fill(out).unwrap();
    }

    #[tokio::test]
    async fn reality_handshake_x25519_mlkem768_and_fallback_detection() {
        for use_mlkem in [true, false] {
            let mut srv_seed = [0u8; 32];
            fill_rand_test(&mut srv_seed);
            let srv_priv = aws_lc_rs::agreement::PrivateKey::from_private_key(&X25519, &srv_seed).unwrap();
            let srv_pk_b64 = URL_SAFE_NO_PAD.encode(srv_priv.compute_public_key().unwrap().as_ref());

            let cfg = XoRealityConfig::from_strings(
                "www.microsoft.com",
                &srv_pk_b64,
                "0123abcd",
                Some("chrome"),
                use_mlkem,
                None,
            )
            .unwrap();

            let (c, s) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(run_reality_test_server(s, srv_seed, use_mlkem, false));
            let res = connect_reality(c, &cfg, &["h2".into()]).await.unwrap();
            assert_eq!(res.alpn.as_deref(), Some("h2"));
            assert_eq!(res.used_x25519_mlkem768, use_mlkem);
            let mut st = res.stream;
            st.write_all(b"reality-pq-ok").await.unwrap();
            st.flush().await.unwrap();
            let mut got = [0u8; 13];
            st.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"reality-pq-ok");
            srv.await.unwrap();
        }

        // Tampered cert signature -> XO_REALITY_FALLBACK
        let mut srv_seed = [0u8; 32];
        fill_rand_test(&mut srv_seed);
        let srv_priv = aws_lc_rs::agreement::PrivateKey::from_private_key(&X25519, &srv_seed).unwrap();
        let srv_pk_b64 = URL_SAFE_NO_PAD.encode(srv_priv.compute_public_key().unwrap().as_ref());
        let cfg = XoRealityConfig::from_strings(
            "www.microsoft.com",
            &srv_pk_b64,
            "0123abcd",
            None,
            true,
            None,
        )
        .unwrap();
        let (c, s) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(run_reality_test_server(s, srv_seed, true, true));
        let err = connect_reality(c, &cfg, &[]).await.err().unwrap();
        assert_eq!(err.code(), "XO_REALITY_FALLBACK");
        srv.await.unwrap();
    }
}
