//! Pure-Rust Xray-core VLESS Encryption (`mlkem768x25519plus`) client.
//!
//! Byte-for-byte aligned with `XTLS/Xray-core/proxy/vless/encryption`:
//! - `client.go`, `common.go`, `xor.go`, and `infra/conf/vless.go`
//! - Supports all obfuscation modes: `native` (0), `xorpub` (1), `random` (2)
//! - Supports `1rtt` and `0rtt` session ticket resumption (with automatic
//!   ticket invalidation + 1-RTT retry when a cached ticket expires)
//! - Reuses `aws-lc-rs` (`ML_KEM_768`, `X25519`, `AES_256` ECB->CTR, `AES_256_GCM`,
//!   `CHACHA20_POLY1305`) — zero new external dependencies, zero `unsafe`, zero panics.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{
    AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use aws_lc_rs::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xo_core::XoError;
use zeroize::Zeroize;

use crate::traits::XoStream;

const MLKEM768_PK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const X25519_KEY_LEN: usize = 32;
const RELAY_HASH_LEN: usize = 32;
const IV_LEN: usize = 16;
const AEAD_TAG_LEN: usize = 16;
const MAX_RECORD_PAYLOAD: usize = 8192;
const MAX_RECORD_WIRE_LEN: usize = 16640;
const MIN_RECORD_WIRE_LEN: usize = 17;
const MAX_NONCE: [u8; 12] = [0xff; 12];
const MAX_TICKET_CACHE_ENTRIES: usize = 64;
const MAX_PADDING_TOTAL: usize = 18 + 65535;

/// Redact a VLESS `encryption` string for safe display in errors and logs.
/// Never leaks raw Base64URL key material.
#[must_use]
pub fn redact_encryption_spec(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return "none".to_owned();
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 4 && parts.first().copied() == Some("mlkem768x25519plus") {
        let mode = parts.get(1).copied().unwrap_or("?");
        let rtt = parts.get(2).copied().unwrap_or("?");
        return format!("mlkem768x25519plus.{mode}.{rtt}.<redacted>");
    }
    let prefix: String = trimmed.chars().take(24).collect();
    if trimmed.len() > 24 {
        format!("{prefix}...<redacted>")
    } else {
        prefix
    }
}

/// Public key element in a VLESS Encryption relay chain.
#[derive(Clone)]
enum RelayPubKey {
    X25519([u8; X25519_KEY_LEN]),
    MlKem768(Vec<u8>),
}

impl RelayPubKey {
    fn raw_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(b) => b.as_slice(),
            Self::MlKem768(b) => b.as_slice(),
        }
    }

    fn wire_len(&self) -> usize {
        match self {
            Self::X25519(_) => X25519_KEY_LEN,
            Self::MlKem768(_) => MLKEM768_CT_LEN,
        }
    }
}

/// Parsed client-side VLESS `mlkem768x25519plus` configuration.
#[derive(Clone)]
pub struct XoVlessEncryptionConfig {
    pub xor_mode: u32,
    pub enable_0rtt: bool,
    padding_lens: Vec<[usize; 3]>,
    padding_gaps: Vec<[usize; 3]>,
    relays: Vec<RelayPubKey>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    cache_key: [u8; 32],
    use_aes: bool,
}

impl XoVlessEncryptionConfig {
    /// Parse a client `encryption` string (`mlkem768x25519plus.<mode>.<rtt>.[padding...].<keys...>`).
    /// Returns `Ok(None)` when `raw` is empty or `"none"`.
    pub fn parse(raw: &str) -> Result<Option<Self>, XoError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return Ok(None);
        }
        let segments: Vec<&str> = trimmed.split('.').collect();
        if segments.len() < 4 || segments.first().copied() != Some("mlkem768x25519plus") {
            return Err(XoError::InvalidConfig(format!(
                "unsupported VLESS encryption '{}'",
                redact_encryption_spec(trimmed)
            )));
        }

        let xor_mode = match segments.get(1).copied() {
            Some("native") => 0,
            Some("xorpub") => 1,
            Some("random") => 2,
            Some(other) => {
                return Err(XoError::InvalidConfig(format!(
                    "unsupported VLESS encryption mode '{other}'"
                )));
            }
            None => {
                return Err(XoError::InvalidConfig("missing VLESS encryption mode".into()));
            }
        };

        let enable_0rtt = match segments.get(2).copied() {
            Some("1rtt") => false,
            Some("0rtt") => true,
            Some(other) => {
                return Err(XoError::InvalidConfig(format!(
                    "unsupported VLESS encryption rtt '{other}'"
                )));
            }
            None => {
                return Err(XoError::InvalidConfig("missing VLESS encryption rtt".into()));
            }
        };

        let tail = segments.get(3..).unwrap_or(&[]);
        let mut key_start = None;
        for (idx, seg) in tail.iter().enumerate() {
            if seg.len() >= 20 {
                key_start = Some(idx);
                break;
            }
        }
        let Some(k_idx) = key_start else {
            return Err(XoError::InvalidConfig(
                "VLESS encryption missing key segment".into(),
            ));
        };

        let padding_segs = tail.get(..k_idx).unwrap_or(&[]);
        let key_segs = tail.get(k_idx..).unwrap_or(&[]);
        let (padding_lens, padding_gaps) = parse_padding_segments(padding_segs)?;

        let mut relays = Vec::with_capacity(key_segs.len());
        let mut hash32s = Vec::with_capacity(key_segs.len());
        let mut relays_length = 0usize;

        for seg in key_segs {
            let decoded = URL_SAFE_NO_PAD
                .decode(seg.as_bytes())
                .map_err(|_| XoError::InvalidConfig("VLESS encryption invalid base64url key".into()))?;
            let pk = if decoded.len() == X25519_KEY_LEN {
                let mut arr = [0u8; X25519_KEY_LEN];
                arr.copy_from_slice(&decoded);
                // Validate public key shape via aws-lc-rs later during agree_ephemeral
                relays_length = relays_length
                    .checked_add(X25519_KEY_LEN + RELAY_HASH_LEN)
                    .ok_or_else(|| XoError::InvalidConfig("VLESS relay length overflow".into()))?;
                RelayPubKey::X25519(arr)
            } else if decoded.len() == MLKEM768_PK_LEN {
                // Validate encapsulation key upfront
                let _ = EncapsulationKey::new(&ML_KEM_768, &decoded).map_err(|_| {
                    XoError::InvalidConfig("VLESS encryption invalid ML-KEM-768 key".into())
                })?;
                relays_length = relays_length
                    .checked_add(MLKEM768_CT_LEN + RELAY_HASH_LEN)
                    .ok_or_else(|| XoError::InvalidConfig("VLESS relay length overflow".into()))?;
                RelayPubKey::MlKem768(decoded)
            } else {
                return Err(XoError::InvalidConfig(format!(
                    "VLESS encryption key segment has unexpected length {} (expected 32 or 1184)",
                    decoded.len()
                )));
            };
            hash32s.push(blake3_hash(pk.raw_bytes()));
            relays.push(pk);
        }

        if relays.is_empty() || relays_length < RELAY_HASH_LEN {
            return Err(XoError::InvalidConfig(
                "VLESS encryption has no relay keys".into(),
            ));
        }
        relays_length -= RELAY_HASH_LEN;

        Ok(Some(Self {
            xor_mode,
            enable_0rtt,
            padding_lens,
            padding_gaps,
            relays,
            hash32s,
            relays_length,
            cache_key: blake3_hash(trimmed.as_bytes()),
            use_aes: true,
        }))
    }
}

#[derive(Clone)]
struct CachedTicket {
    expire: Instant,
    pfs_key: [u8; 64],
    ticket: [u8; 16],
}

fn ticket_cache() -> &'static Mutex<HashMap<[u8; 32], CachedTicket>> {
    static CACHE: OnceLock<Mutex<HashMap<[u8; 32], CachedTicket>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn load_cached_ticket(key: &[u8; 32]) -> Option<CachedTicket> {
    let guard = ticket_cache().lock().ok()?;
    let entry = guard.get(key)?;
    if Instant::now() < entry.expire {
        Some(entry.clone())
    } else {
        None
    }
}

fn store_cached_ticket(key: [u8; 32], pfs_key: [u8; 64], ticket: [u8; 16], secs: u64) {
    if secs == 0 {
        return;
    }
    if let Ok(mut guard) = ticket_cache().lock() {
        if guard.len() >= MAX_TICKET_CACHE_ENTRIES && !guard.contains_key(&key) {
            let now = Instant::now();
            guard.retain(|_, v| now < v.expire);
            if guard.len() >= MAX_TICKET_CACHE_ENTRIES
                && let Some(first_key) = guard.keys().next().copied()
            {
                guard.remove(&first_key);
            }
        }
        guard.insert(
            key,
            CachedTicket {
                expire: Instant::now() + Duration::from_secs(secs),
                pfs_key,
                ticket,
            },
        );
    }
}

pub(crate) fn invalidate_cached_ticket(key: &[u8; 32], pfs_key: &[u8; 64]) {
    if let Ok(mut guard) = ticket_cache().lock()
        && let Some(entry) = guard.get(key)
        && &entry.pfs_key == pfs_key
    {
        guard.remove(key);
    }
}

/// Client handshake wrapper that establishes an encrypted `XoStream` matching Xray-core.
#[derive(Clone)]
pub struct XoVlessEncryptionClient {
    cfg: Arc<XoVlessEncryptionConfig>,
}

impl XoVlessEncryptionClient {
    /// Construct from a parsed config.
    #[must_use]
    pub fn new(cfg: XoVlessEncryptionConfig) -> Self {
        Self { cfg: Arc::new(cfg) }
    }

    /// Perform the `mlkem768x25519plus` client handshake over `stream`.
    /// Returns `(encrypted_stream, used_0rtt)`.
    pub async fn handshake(
        &self,
        stream: Box<dyn XoStream>,
    ) -> Result<(Box<dyn XoStream>, bool), XoError> {
        let (enc, used_0rtt, _direct_read) = self.handshake_with_bypass(stream).await?;
        Ok((enc, used_0rtt))
    }

    /// Perform the `mlkem768x25519plus` client handshake and return a shared
    /// `direct_read_bypass` flag that `XoVlessStream` sets upon completing a
    /// Vision `CMD_PADDING_DIRECT` (`0x02`) frame — matching Xray-core's
    /// `UnwrapRawConn` which bypasses `CommonConn` AEAD on subsequent downlink bytes.
    pub async fn handshake_with_bypass(
        &self,
        mut stream: Box<dyn XoStream>,
    ) -> Result<(Box<dyn XoStream>, bool, Arc<AtomicBool>), XoError> {
        let direct_read_bypass = Arc::new(AtomicBool::new(false));
        let cfg = &self.cfg;
        let mut iv = [0u8; IV_LEN];
        fill_random(&mut iv)?;

        let iv_and_relays_len = IV_LEN
            .checked_add(cfg.relays_length)
            .ok_or_else(|| XoError::TransportError("VLESS encryption header overflow".into()))?;
        let mut header_prefix = vec![0u8; iv_and_relays_len];
        if let Some(dst) = header_prefix.get_mut(..IV_LEN) {
            dst.copy_from_slice(&iv);
        }

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut relay_offset = IV_LEN;

        for (j, pk) in cfg.relays.iter().enumerate() {
            let index = pk.wire_len();
            let mut relay_out = vec![0u8; index];
            match pk {
                RelayPubKey::X25519(peer_pk) => {
                    let rng = SystemRandom::new();
                    let eph = EphemeralPrivateKey::generate(&X25519, &rng)
                        .map_err(|_| XoError::TransportError("VLESS X25519 keygen failed".into()))?;
                    let pub_bytes = eph
                        .compute_public_key()
                        .map_err(|_| XoError::TransportError("VLESS X25519 pubkey failed".into()))?;
                    relay_out.copy_from_slice(pub_bytes.as_ref());
                    let peer = UnparsedPublicKey::new(&X25519, peer_pk.as_slice());
                    let shared: [u8; 32] = agree_ephemeral(eph, peer, Unspecified, |material| {
                        let mut out = [0u8; 32];
                        let copy_len = out.len().min(material.len());
                        if let (Some(d), Some(s)) = (out.get_mut(..copy_len), material.get(..copy_len)) {
                            d.copy_from_slice(s);
                        }
                        Ok(out)
                    })
                    .map_err(|_| XoError::TransportError("VLESS X25519 agree failed".into()))?;
                    nfs_key = shared;
                }
                RelayPubKey::MlKem768(peer_pk) => {
                    let ek = EncapsulationKey::new(&ML_KEM_768, peer_pk)
                        .map_err(|_| XoError::TransportError("VLESS ML-KEM-768 key invalid".into()))?;
                    let (ct, ss) = ek
                        .encapsulate()
                        .map_err(|_| XoError::TransportError("VLESS ML-KEM-768 encap failed".into()))?;
                    relay_out.copy_from_slice(ct.as_ref());
                    let ss_bytes = ss.as_ref();
                    if ss_bytes.len() != 32 {
                        return Err(XoError::TransportError("VLESS ML-KEM-768 ss len invalid".into()));
                    }
                    nfs_key.copy_from_slice(ss_bytes);
                }
            }

            if cfg.xor_mode > 0 {
                let mut ctr = Aes256Ctr::new(pk.raw_bytes(), &iv)?;
                ctr.xor_in_place(&mut relay_out);
            }
            if let Some(ref mut prev_ctr) = last_ctr
                && let Some(head32) = relay_out.get_mut(..RELAY_HASH_LEN)
            {
                prev_ctr.xor_in_place(head32);
            }

            let end = relay_offset
                .checked_add(index)
                .ok_or_else(|| XoError::TransportError("VLESS relay offset overflow".into()))?;
            if let Some(dst) = header_prefix.get_mut(relay_offset..end) {
                dst.copy_from_slice(&relay_out);
            }
            relay_offset = end;

            if j + 1 == cfg.relays.len() {
                break;
            }
            let mut next_ctr = Aes256Ctr::new(&nfs_key, &iv)?;
            let mut tag = cfg
                .hash32s
                .get(j + 1)
                .copied()
                .ok_or_else(|| XoError::TransportError("VLESS relay hash missing".into()))?;
            next_ctr.xor_in_place(&mut tag);
            let h_end = relay_offset
                .checked_add(RELAY_HASH_LEN)
                .ok_or_else(|| XoError::TransportError("VLESS relay hash overflow".into()))?;
            if let Some(dst) = header_prefix.get_mut(relay_offset..h_end) {
                dst.copy_from_slice(&tag);
            }
            relay_offset = h_end;
            last_ctr = Some(next_ctr);
        }

        let mut nfs_aead = VlessAead::new(&iv, &nfs_key, cfg.use_aes)?;

        // 0-RTT fast path when a valid ticket is cached
        if cfg.enable_0rtt
            && let Some(cached) = load_cached_ticket(&cfg.cache_key)
        {
            let mut united_key = Vec::with_capacity(96);
            united_key.extend_from_slice(&cached.pfs_key);
            united_key.extend_from_slice(&nfs_key);
            nfs_key.zeroize();

            let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
            pre_write.extend_from_slice(&header_prefix);
            let len_ct = nfs_aead.seal_next(&encode_len(32), &[])?;
            pre_write.extend_from_slice(&len_ct);
            let ticket_ct = nfs_aead.seal_next(&cached.ticket, &[])?;
            pre_write.extend_from_slice(&ticket_ct);

            let out_aead = VlessAead::new(&ticket_ct, &united_key, cfg.use_aes)?;
            let pre_len = pre_write.len();
            let xor_state = if cfg.xor_mode == 2 {
                Some(XorState::new(
                    Some(Aes256Ctr::new(&united_key, &iv)?),
                    None,
                    pre_len,
                    16,
                ))
            } else {
                None
            };

            let wrapped = XoVlessEncStream::new(
                stream,
                united_key,
                out_aead,
                None,
                Some(pre_write),
                None,
                xor_state,
                cfg.use_aes,
                Some((cfg.cache_key, cached.pfs_key, iv)),
                Arc::clone(&direct_read_bypass),
            );
            return Ok((Box::new(wrapped) as Box<dyn XoStream>, true, direct_read_bypass));
        }

        // 1-RTT full post-quantum hybrid handshake
        let pfs_mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| XoError::TransportError("VLESS PFS ML-KEM-768 keygen failed".into()))?;
        let pfs_mlkem_ek = pfs_mlkem_dk
            .encapsulation_key()
            .map_err(|_| XoError::TransportError("VLESS PFS ML-KEM-768 ek failed".into()))?;
        let pfs_mlkem_ek_bytes = pfs_mlkem_ek
            .key_bytes()
            .map_err(|_| XoError::TransportError("VLESS PFS ML-KEM-768 ek bytes failed".into()))?;

        let rng = SystemRandom::new();
        let pfs_x25519_sk = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| XoError::TransportError("VLESS PFS X25519 keygen failed".into()))?;
        let pfs_x25519_pk = pfs_x25519_sk
            .compute_public_key()
            .map_err(|_| XoError::TransportError("VLESS PFS X25519 pk failed".into()))?;

        let mut pfs_pub = Vec::with_capacity(MLKEM768_PK_LEN + X25519_KEY_LEN);
        pfs_pub.extend_from_slice(pfs_mlkem_ek_bytes.as_ref());
        pfs_pub.extend_from_slice(pfs_x25519_pk.as_ref());

        let (pad_total, mut pad_lens, pad_gaps) = create_padding(&cfg.padding_lens, &cfg.padding_gaps)?;
        let pfs_exchange_len = 18 + MLKEM768_PK_LEN + X25519_KEY_LEN + AEAD_TAG_LEN;
        let mut client_hello = Vec::with_capacity(iv_and_relays_len + pfs_exchange_len + pad_total);
        client_hello.extend_from_slice(&header_prefix);
        let pfs_len_ct = nfs_aead.seal_next(&encode_len(pfs_exchange_len - 18), &[])?;
        client_hello.extend_from_slice(&pfs_len_ct);
        let pfs_pub_ct = nfs_aead.seal_next(&pfs_pub, &[])?;
        client_hello.extend_from_slice(&pfs_pub_ct);

        let pad_plain_len = pad_total.saturating_sub(18 + AEAD_TAG_LEN);
        let pad_len_ct = nfs_aead.seal_next(&encode_len(pad_total.saturating_sub(18)), &[])?;
        client_hello.extend_from_slice(&pad_len_ct);
        let pad_body = vec![0u8; pad_plain_len];
        let pad_body_ct = nfs_aead.seal_next(&pad_body, &[])?;
        client_hello.extend_from_slice(&pad_body_ct);

        if let Some(first) = pad_lens.first_mut() {
            *first = first.saturating_add(iv_and_relays_len + pfs_exchange_len);
        }
        let mut write_off = 0usize;
        for (idx, chunk_len) in pad_lens.iter().copied().enumerate() {
            if chunk_len > 0 {
                let end = write_off.saturating_add(chunk_len).min(client_hello.len());
                if let Some(slice) = client_hello.get(write_off..end) {
                    stream.write_all(slice).await?;
                    stream.flush().await?;
                }
                write_off = end;
            }
            if let Some(gap) = pad_gaps.get(idx).copied()
                && !gap.is_zero()
            {
                tokio::time::sleep(gap).await;
            }
        }
        if write_off < client_hello.len()
            && let Some(rest) = client_hello.get(write_off..)
        {
            stream.write_all(rest).await?;
            stream.flush().await?;
        }

        // Read server's encrypted PFS public key (ML-KEM-768 ct + X25519 pk + tag)
        let mut enc_server_pfs = vec![0u8; MLKEM768_CT_LEN + X25519_KEY_LEN + AEAD_TAG_LEN];
        stream.read_exact(&mut enc_server_pfs).await?;
        let server_pfs = nfs_aead.open_with_nonce(&MAX_NONCE, &enc_server_pfs, &[])?;

        let server_ct_slice = server_pfs
            .get(..MLKEM768_CT_LEN)
            .ok_or_else(|| XoError::TransportError("VLESS server ML-KEM ct truncated".into()))?;
        let server_x25519_slice = server_pfs
            .get(MLKEM768_CT_LEN..MLKEM768_CT_LEN + X25519_KEY_LEN)
            .ok_or_else(|| XoError::TransportError("VLESS server X25519 pk truncated".into()))?;

        let mlkem_ss = pfs_mlkem_dk
            .decapsulate(Ciphertext::from(server_ct_slice))
            .map_err(|_| XoError::TransportError("VLESS PFS ML-KEM-768 decap failed".into()))?;
        let peer_x25519 = UnparsedPublicKey::new(&X25519, server_x25519_slice);
        let x25519_ss: [u8; 32] = agree_ephemeral(pfs_x25519_sk, peer_x25519, Unspecified, |material| {
            let mut out = [0u8; 32];
            let copy_len = out.len().min(material.len());
            if let (Some(d), Some(s)) = (out.get_mut(..copy_len), material.get(..copy_len)) {
                d.copy_from_slice(s);
            }
            Ok(out)
        })
        .map_err(|_| XoError::TransportError("VLESS PFS X25519 agree failed".into()))?;

        let mut pfs_key = [0u8; 64];
        if let Some(d) = pfs_key.get_mut(..32) {
            d.copy_from_slice(mlkem_ss.as_ref());
        }
        if let Some(d) = pfs_key.get_mut(32..64) {
            d.copy_from_slice(&x25519_ss);
        }

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);
        nfs_key.zeroize();

        let out_aead = VlessAead::new(&pfs_pub, &united_key, cfg.use_aes)?;
        let mut peer_aead = VlessAead::new(&server_pfs, &united_key, cfg.use_aes)?;

        // Read encrypted 0-RTT ticket (16B plaintext + 16B tag = 32B)
        let mut enc_ticket = [0u8; 32];
        stream.read_exact(&mut enc_ticket).await?;
        let ticket_plain_vec = peer_aead.open_next(&enc_ticket, &[])?;
        let mut ticket_plain = [0u8; 16];
        if ticket_plain_vec.len() != 16 {
            return Err(XoError::TransportError("VLESS ticket length invalid".into()));
        }
        ticket_plain.copy_from_slice(&ticket_plain_vec);
        let ttl_secs = decode_len(&ticket_plain) as u64;
        if cfg.enable_0rtt && ttl_secs > 0 {
            store_cached_ticket(cfg.cache_key, pfs_key, ticket_plain, ttl_secs);
        }

        // Read encrypted server padding length (2B plaintext + 16B tag = 18B)
        let mut enc_pad_len = [0u8; 18];
        stream.read_exact(&mut enc_pad_len).await?;
        let pad_len_bytes = peer_aead.open_next(&enc_pad_len, &[])?;
        let peer_padding_len = decode_len(&pad_len_bytes);
        if !(AEAD_TAG_LEN..=MAX_PADDING_TOTAL).contains(&peer_padding_len) {
            return Err(XoError::TransportError(format!(
                "VLESS server padding length out of range: {peer_padding_len}"
            )));
        }

        let xor_state = if cfg.xor_mode == 2 {
            Some(XorState::new(
                Some(Aes256Ctr::new(&united_key, &iv)?),
                Some(Aes256Ctr::new(&united_key, &ticket_plain)?),
                0,
                peer_padding_len,
            ))
        } else {
            None
        };

        let wrapped = XoVlessEncStream::new(
            stream,
            united_key,
            out_aead,
            Some(peer_aead),
            None,
            Some(peer_padding_len),
            xor_state,
            cfg.use_aes,
            None,
            Arc::clone(&direct_read_bypass),
        );
        Ok((Box::new(wrapped) as Box<dyn XoStream>, false, direct_read_bypass))
    }
}

/// Encrypted `AsyncRead + AsyncWrite` stream implementing Xray-core `CommonConn` + `XorConn`.
pub struct XoVlessEncStream {
    inner: Box<dyn XoStream>,
    united_key: Vec<u8>,
    out_aead: VlessAead,
    peer_aead: Option<VlessAead>,
    pre_write: Option<Vec<u8>>,
    pending_peer_padding: Option<usize>,
    xor: Option<XorState>,
    use_aes: bool,
    zero_rtt_meta: Option<([u8; 32], [u8; 64], [u8; IV_LEN])>,
    direct_read_bypass: Arc<AtomicBool>,

    // Read state machine
    wire_rx_buf: Vec<u8>,
    wire_rx_pos: usize,
    wire_rx_len: usize,
    raw_in_buf: Vec<u8>,
    raw_in_pos: usize,
    raw_in_target: usize,
    read_stage: ReadStage,
    plaintext_buf: Vec<u8>,
    plaintext_pos: usize,
    pending_header: [u8; 5],

    // Write state machine
    write_buf: Vec<u8>,
    write_pos: usize,
}

#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadStage {
    NeedServerRandom,
    NeedPeerPadding,
    NeedHeader,
    NeedPayload,
    DirectPassthrough,
}

impl Drop for XoVlessEncStream {
    fn drop(&mut self) {
        self.united_key.zeroize();
    }
}

impl XoVlessEncStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        inner: Box<dyn XoStream>,
        united_key: Vec<u8>,
        out_aead: VlessAead,
        peer_aead: Option<VlessAead>,
        pre_write: Option<Vec<u8>>,
        pending_peer_padding: Option<usize>,
        xor: Option<XorState>,
        use_aes: bool,
        zero_rtt_meta: Option<([u8; 32], [u8; 64], [u8; IV_LEN])>,
        direct_read_bypass: Arc<AtomicBool>,
    ) -> Self {
        let initial_stage = if peer_aead.is_none() {
            ReadStage::NeedServerRandom
        } else if pending_peer_padding.is_some() {
            ReadStage::NeedPeerPadding
        } else {
            ReadStage::NeedHeader
        };
        let initial_target = match initial_stage {
            ReadStage::NeedServerRandom => 16,
            ReadStage::NeedPeerPadding => pending_peer_padding.unwrap_or(0),
            ReadStage::NeedHeader => 5,
            ReadStage::NeedPayload | ReadStage::DirectPassthrough => 0,
        };
        Self {
            inner,
            united_key,
            out_aead,
            peer_aead,
            pre_write,
            pending_peer_padding,
            xor,
            use_aes,
            zero_rtt_meta,
            direct_read_bypass,
            wire_rx_buf: vec![
                0u8;
                if cfg!(feature = "ios-low-mem") {
                    8 * 1024
                } else {
                    64 * 1024
                }
            ],
            wire_rx_pos: 0,
            wire_rx_len: 0,
            raw_in_buf: vec![0u8; initial_target],
            raw_in_pos: 0,
            raw_in_target: initial_target,
            read_stage: initial_stage,
            plaintext_buf: Vec::new(),
            plaintext_pos: 0,
            pending_header: [0u8; 5],
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    fn drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let Some(rem) = self.write_buf.get(self.write_pos..) else {
                break;
            };
            match Pin::new(&mut self.inner).poll_write(cx, rem) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS encryption underlying stream write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos = self.write_pos.saturating_add(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_fill_raw(&mut self, cx: &mut Context<'_>, allow_clean_eof: bool) -> Poll<io::Result<bool>> {
        while self.raw_in_pos < self.raw_in_target {
            // 1. Drain from the 64 KiB readahead buffer first (zero extra syscalls/H2 polls
            //    when reading 5-byte headers + 8 KiB payloads back-to-back!).
            if self.wire_rx_pos < self.wire_rx_len {
                let avail = self.wire_rx_len - self.wire_rx_pos;
                let need = self.raw_in_target - self.raw_in_pos;
                let take = avail.min(need);
                if let (Some(src), Some(dst)) = (
                    self.wire_rx_buf.get(self.wire_rx_pos..self.wire_rx_pos + take),
                    self.raw_in_buf.get_mut(self.raw_in_pos..self.raw_in_pos + take),
                ) {
                    dst.copy_from_slice(src);
                    if let Some(ref mut xor) = self.xor {
                        xor.xor_in(dst);
                    }
                }
                self.wire_rx_pos += take;
                self.raw_in_pos += take;
                if self.wire_rx_pos >= self.wire_rx_len {
                    self.wire_rx_pos = 0;
                    self.wire_rx_len = 0;
                }
                continue;
            }

            // 2. Refill the wire readahead buffer in one large read.
            let mut read_buf = ReadBuf::new(&mut self.wire_rx_buf);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        if allow_clean_eof && self.raw_in_pos == 0 {
                            return Poll::Ready(Ok(false));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VLESS encryption peer EOF",
                        )));
                    }
                    self.wire_rx_pos = 0;
                    self.wire_rx_len = n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(true))
    }

    fn set_stage(&mut self, stage: ReadStage, target: usize) {
        self.read_stage = stage;
        self.raw_in_pos = 0;
        self.raw_in_target = target;
        if self.raw_in_buf.len() < target {
            self.raw_in_buf.resize(target, 0);
        }
    }
}

impl AsyncRead for XoVlessEncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if this.plaintext_pos < this.plaintext_buf.len() {
                let avail = this.plaintext_buf.len().saturating_sub(this.plaintext_pos);
                let take = avail.min(buf.remaining());
                let end = this.plaintext_pos.saturating_add(take);
                if let Some(slice) = this.plaintext_buf.get(this.plaintext_pos..end) {
                    buf.put_slice(slice);
                }
                this.plaintext_pos = end;
                if this.plaintext_pos >= this.plaintext_buf.len() {
                    this.plaintext_buf.clear();
                    this.plaintext_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // Transition to raw downlink passthrough as soon as `XoVlessStream`
            // completes a Vision `CMD_PADDING_DIRECT` (`0x02`) block (matching
            // Xray-core's `UnwrapRawConn` bypassing `CommonConn` AEAD).
            if this.read_stage != ReadStage::DirectPassthrough
                && this.direct_read_bypass.load(Ordering::Acquire)
            {
                if this.raw_in_pos > 0 {
                    let take = this.raw_in_pos.min(buf.remaining());
                    if let Some(slice) = this.raw_in_buf.get(..take) {
                        buf.put_slice(slice);
                    }
                    if take < this.raw_in_pos {
                        this.raw_in_buf.drain(..take);
                        this.raw_in_pos -= take;
                    } else {
                        this.raw_in_pos = 0;
                    }
                    this.read_stage = ReadStage::DirectPassthrough;
                    return Poll::Ready(Ok(()));
                }
                this.read_stage = ReadStage::DirectPassthrough;
            }

            if this.read_stage == ReadStage::DirectPassthrough {
                if this.raw_in_pos > 0 {
                    let take = this.raw_in_pos.min(buf.remaining());
                    if let Some(slice) = this.raw_in_buf.get(..take) {
                        buf.put_slice(slice);
                    }
                    if take < this.raw_in_pos {
                        this.raw_in_buf.drain(..take);
                        this.raw_in_pos -= take;
                    } else {
                        this.raw_in_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                if this.wire_rx_pos < this.wire_rx_len {
                    let avail = this.wire_rx_len - this.wire_rx_pos;
                    let take = avail.min(buf.remaining());
                    let before = buf.filled().len();
                    if let Some(slice) =
                        this.wire_rx_buf.get(this.wire_rx_pos..this.wire_rx_pos + take)
                    {
                        buf.put_slice(slice);
                    }
                    let after = buf.filled().len();
                    if after > before
                        && let Some(ref mut xor) = this.xor
                        && let Some(got) = buf.filled_mut().get_mut(before..after)
                    {
                        xor.xor_in(got);
                    }
                    this.wire_rx_pos += take;
                    if this.wire_rx_pos >= this.wire_rx_len {
                        this.wire_rx_pos = 0;
                        this.wire_rx_len = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                let before = buf.filled().len();
                let res = Pin::new(&mut this.inner).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = &res {
                    let after = buf.filled().len();
                    if after > before
                        && let Some(ref mut xor) = this.xor
                        && let Some(got) = buf.filled_mut().get_mut(before..after)
                    {
                        xor.xor_in(got);
                    }
                }
                return res;
            }

            let allow_clean_eof = matches!(this.read_stage, ReadStage::NeedHeader);
            match this.poll_fill_raw(cx, allow_clean_eof) {
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }

            match this.read_stage {
                ReadStage::NeedServerRandom => {
                    let Some(sr) = this.raw_in_buf.get(..16) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "server random truncated",
                        )));
                    };
                    let peer_aead = VlessAead::new(sr, &this.united_key, this.use_aes)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if let Some(ref mut xor) = this.xor {
                        let in_ctr = Aes256Ctr::new(&this.united_key, sr)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                        xor.in_skip = 0;
                        xor.peer_ctr = Some(in_ctr);
                    }
                    this.peer_aead = Some(peer_aead);
                    if let Some(pad_len) = this.pending_peer_padding {
                        this.set_stage(ReadStage::NeedPeerPadding, pad_len);
                    } else {
                        this.set_stage(ReadStage::NeedHeader, 5);
                    }
                }
                ReadStage::NeedPeerPadding => {
                    let Some(ref mut peer_aead) = this.peer_aead else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing peer AEAD",
                        )));
                    };
                    let Some(pad_bytes) = this.raw_in_buf.get(..this.raw_in_target) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "peer padding truncated",
                        )));
                    };
                    peer_aead
                        .open_next(pad_bytes, &[])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    this.pending_peer_padding = None;
                    this.set_stage(ReadStage::NeedHeader, 5);
                }
                ReadStage::NeedHeader => {
                    let Some(hdr_slice) = this.raw_in_buf.get(..5) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "record header truncated",
                        )));
                    };
                    this.pending_header.copy_from_slice(hdr_slice);
                    match decode_header(&this.pending_header) {
                        Ok(payload_len) => {
                            this.zero_rtt_meta = None;
                            this.set_stage(ReadStage::NeedPayload, payload_len);
                        }
                        Err(msg) => {
                            if let Some((cache_key, pfs_key, _)) = this.zero_rtt_meta.take() {
                                invalidate_cached_ticket(&cache_key, &pfs_key);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "VLESS 0-RTT ticket expired; new handshake needed",
                                )));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                msg,
                            )));
                        }
                    }
                }
                ReadStage::NeedPayload => {
                    let Some(ct_slice) = this.raw_in_buf.get(..this.raw_in_target) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "record payload truncated",
                        )));
                    };
                    let Some(ref mut peer_aead) = this.peer_aead else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing peer AEAD",
                        )));
                    };
                    let need_rekey = peer_aead.nonce == MAX_NONCE;
                    let cur_nonce = peer_aead.nonce;
                    let plain = peer_aead
                        .open_next(ct_slice, &this.pending_header)
                        .map_err(|e| {
                            tracing::debug!(
                                target: "xo::proto",
                                hdr = ?this.pending_header,
                                payload_len = ct_slice.len(),
                                prev_nonce_tail = cur_nonce[11],
                                "VLESS AEAD open_next failed in NeedPayload"
                            );
                            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                        })?;
                    if need_rekey {
                        let mut ctx = Vec::with_capacity(5 + ct_slice.len());
                        ctx.extend_from_slice(&this.pending_header);
                        ctx.extend_from_slice(ct_slice);
                        let next_aead = VlessAead::new(&ctx, &this.united_key, this.use_aes)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                        this.peer_aead = Some(next_aead);
                    }
                    this.plaintext_buf = plain;
                    this.plaintext_pos = 0;
                    this.set_stage(ReadStage::NeedHeader, 5);
                }
                ReadStage::DirectPassthrough => {
                    continue;
                }
            }
        }
    }
}

impl AsyncWrite for XoVlessEncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Flush any previously sealed bytes before framing new input.
        match this.drain_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        // Batch up to 64 KiB (8 × 8 KiB AEAD records on desktop; 16 KiB on iOS) into one
        // contiguous `write_buf` to cut H2 DATA frames & syscalls by up to 8× on uploads.
        const MAX_BATCH_PLAIN: usize = if cfg!(feature = "ios-low-mem") {
            16 * 1024
        } else {
            64 * 1024
        };
        let total_take = buf.len().min(MAX_BATCH_PLAIN);
        let pre_len = this.pre_write.as_ref().map_or(0, Vec::len);
        let record_count = total_take.div_ceil(MAX_RECORD_PAYLOAD);
        let total_cap = pre_len + total_take + record_count * (5 + AEAD_TAG_LEN);
        this.write_buf.clear();
        this.write_buf.reserve(total_cap);
        if let Some(pre) = this.pre_write.take() {
            this.write_buf.extend_from_slice(&pre);
        }

        let mut offset = 0usize;
        while offset < total_take {
            let chunk_len = (total_take - offset).min(MAX_RECORD_PAYLOAD);
            let Some(plain) = buf.get(offset..offset + chunk_len) else {
                break;
            };
            let mut hdr = [0u8; 5];
            encode_header(&mut hdr, chunk_len + AEAD_TAG_LEN);
            let need_rekey = this.out_aead.nonce == MAX_NONCE;

            let rec_start = this.write_buf.len();
            this.write_buf.extend_from_slice(&hdr);
            let plain_start = this.write_buf.len();
            this.write_buf.extend_from_slice(plain);
            let tag = this
                .out_aead
                .seal_in_place_slice(&mut this.write_buf, plain_start, &hdr)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            this.write_buf.extend_from_slice(tag.as_ref());

            if need_rekey && let Some(rec_slice) = this.write_buf.get(rec_start..) {
                this.out_aead = VlessAead::new(rec_slice, &this.united_key, this.use_aes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            }
            offset += chunk_len;
        }

        if let Some(ref mut xor) = this.xor {
            xor.xor_out(&mut this.write_buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        }

        this.write_pos = 0;
        let _ = this.drain_write_buf(cx)?;
        Poll::Ready(Ok(offset))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

struct VlessAead {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl VlessAead {
    fn new(ctx: &[u8], key_material: &[u8], use_aes: bool) -> Result<Self, XoError> {
        let mut derived = blake3_derive_key_raw(ctx, key_material);
        let alg = if use_aes {
            &AES_256_GCM
        } else {
            &CHACHA20_POLY1305
        };
        let unbound = UnboundKey::new(alg, &derived)
            .map_err(|_| XoError::TransportError("VLESS AEAD key init failed".into()))?;
        derived.zeroize();
        Ok(Self {
            key: LessSafeKey::new(unbound),
            nonce: [0u8; 12],
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        inc_nonce(&mut self.nonce);
        self.nonce
    }

    fn seal_next(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, XoError> {
        let n = self.next_nonce();
        let mut buf = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut buf)
            .map_err(|_| XoError::TransportError("VLESS AEAD seal failed".into()))?;
        Ok(buf)
    }

    fn seal_in_place_slice(
        &mut self,
        buf: &mut [u8],
        plain_start: usize,
        aad: &[u8],
    ) -> Result<aws_lc_rs::aead::Tag, XoError> {
        let n = self.next_nonce();
        let target = buf
            .get_mut(plain_start..)
            .ok_or_else(|| XoError::TransportError("VLESS AEAD slice out of bounds".into()))?;
        self.key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), target)
            .map_err(|_| XoError::TransportError("VLESS AEAD seal failed".into()))
    }

    fn open_next(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, XoError> {
        let n = self.next_nonce();
        self.open_with_nonce(&n, ciphertext, aad)
    }

    fn open_with_nonce(
        &self,
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, XoError> {
        let mut buf = ciphertext.to_vec();
        let plain_len = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
            .map_err(|_| XoError::TransportError("VLESS AEAD open failed".into()))?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

fn inc_nonce(nonce: &mut [u8; 12]) {
    for i in 0..12 {
        let idx = 11 - i;
        if let Some(byte) = nonce.get_mut(idx) {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }
}

/// Streaming AES-256-CTR matching Go's `cipher.NewCTR(aes(blake3.DeriveKey("VLESS", key)), iv)`.
struct Aes256Ctr {
    ecb: EncryptingKey,
    counter: u128,
    ks: [u8; 16],
    ks_pos: usize,
}

impl Aes256Ctr {
    fn new(key_material: &[u8], iv: &[u8]) -> Result<Self, XoError> {
        if iv.len() != 16 {
            return Err(XoError::TransportError("VLESS CTR iv must be 16 bytes".into()));
        }
        let mut derived = blake3_derive_key_raw(b"VLESS", key_material);
        let unbound = UnboundCipherKey::new(&AES_256, &derived)
            .map_err(|_| XoError::TransportError("VLESS CTR key init failed".into()))?;
        derived.zeroize();
        let ecb = EncryptingKey::ecb(unbound)
            .map_err(|_| XoError::TransportError("VLESS CTR ecb init failed".into()))?;
        let mut iv_arr = [0u8; 16];
        iv_arr.copy_from_slice(iv);
        Ok(Self {
            ecb,
            counter: u128::from_be_bytes(iv_arr),
            ks: [0u8; 16],
            ks_pos: 16,
        })
    }

    fn xor_in_place(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.ks_pos >= 16 {
                let mut block = self.counter.to_be_bytes();
                let _ = self.ecb.less_safe_encrypt(&mut block, EncryptionContext::None);
                self.ks = block;
                self.counter = self.counter.wrapping_add(1);
                self.ks_pos = 0;
            }
            if let Some(k) = self.ks.get(self.ks_pos) {
                *b ^= *k;
            }
            self.ks_pos = self.ks_pos.saturating_add(1);
        }
    }
}

struct XorState {
    ctr: Option<Aes256Ctr>,
    peer_ctr: Option<Aes256Ctr>,
    out_skip: usize,
    out_header: Vec<u8>,
    in_skip: usize,
    in_header: Vec<u8>,
}

impl XorState {
    fn new(
        ctr: Option<Aes256Ctr>,
        peer_ctr: Option<Aes256Ctr>,
        out_skip: usize,
        in_skip: usize,
    ) -> Self {
        Self {
            ctr,
            peer_ctr,
            out_skip,
            out_header: Vec::with_capacity(5),
            in_skip,
            in_header: Vec::with_capacity(5),
        }
    }

    fn xor_out(&mut self, data: &mut [u8]) -> Result<(), XoError> {
        let Some(ref mut ctr) = self.ctr else {
            return Ok(());
        };
        let mut offset = 0usize;
        while offset < data.len() {
            let rem = data.len().saturating_sub(offset);
            if rem <= self.out_skip {
                self.out_skip -= rem;
                break;
            }
            offset += self.out_skip;
            self.out_skip = 0;
            let need = 5usize.saturating_sub(self.out_header.len());
            let avail = data.len().saturating_sub(offset);
            if avail < need {
                if let Some(slice) = data.get_mut(offset..offset + avail) {
                    self.out_header.extend_from_slice(slice);
                    ctr.xor_in_place(slice);
                }
                break;
            }
            if let Some(slice) = data.get_mut(offset..offset + need) {
                self.out_header.extend_from_slice(slice);
                if self.out_header.len() == 5 {
                    let mut h = [0u8; 5];
                    h.copy_from_slice(&self.out_header);
                    self.out_skip = decode_header(&h).unwrap_or(0);
                }
                self.out_header.clear();
                ctr.xor_in_place(slice);
            }
            offset += need;
        }
        Ok(())
    }

    fn xor_in(&mut self, data: &mut [u8]) {
        let Some(ref mut peer_ctr) = self.peer_ctr else {
            return;
        };
        let mut offset = 0usize;
        while offset < data.len() {
            let rem = data.len().saturating_sub(offset);
            if rem <= self.in_skip {
                self.in_skip -= rem;
                break;
            }
            offset += self.in_skip;
            self.in_skip = 0;
            let need = 5usize.saturating_sub(self.in_header.len());
            let avail = data.len().saturating_sub(offset);
            if avail < need {
                if let Some(slice) = data.get_mut(offset..offset + avail) {
                    peer_ctr.xor_in_place(slice);
                    self.in_header.extend_from_slice(slice);
                }
                break;
            }
            if let Some(slice) = data.get_mut(offset..offset + need) {
                peer_ctr.xor_in_place(slice);
                self.in_header.extend_from_slice(slice);
                if self.in_header.len() == 5 {
                    let mut h = [0u8; 5];
                    h.copy_from_slice(&self.in_header);
                    self.in_skip = decode_header(&h).unwrap_or(0);
                }
                self.in_header.clear();
            }
            offset += need;
        }
    }
}

fn encode_len(l: usize) -> [u8; 2] {
    [((l >> 8) & 0xff) as u8, (l & 0xff) as u8]
}

fn decode_len(b: &[u8]) -> usize {
    let hi = b.first().copied().unwrap_or(0) as usize;
    let lo = b.get(1).copied().unwrap_or(0) as usize;
    (hi << 8) | lo
}

fn encode_header(h: &mut [u8; 5], l: usize) {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = ((l >> 8) & 0xff) as u8;
    h[4] = (l & 0xff) as u8;
}

fn decode_header(h: &[u8; 5]) -> Result<usize, String> {
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        return Err("invalid VLESS encrypted record header".into());
    }
    let l = ((h[3] as usize) << 8) | (h[4] as usize);
    if !(MIN_RECORD_WIRE_LEN..=MAX_RECORD_WIRE_LEN).contains(&l) {
        return Err(format!("invalid VLESS encrypted record length: {l}"));
    }
    Ok(l)
}

type ParsedPadding = (Vec<[usize; 3]>, Vec<[usize; 3]>);

fn parse_padding_segments(segs: &[&str]) -> Result<ParsedPadding, XoError> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    let mut max_len = 0usize;
    for (i, s) in segs.iter().enumerate() {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() < 3 {
            return Err(XoError::InvalidConfig(format!(
                "invalid VLESS padding segment '{s}'"
            )));
        }
        let a = parts
            .first()
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| XoError::InvalidConfig("invalid VLESS padding value".into()))?;
        let b = parts
            .get(1)
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| XoError::InvalidConfig("invalid VLESS padding value".into()))?;
        let c = parts
            .get(2)
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| XoError::InvalidConfig("invalid VLESS padding value".into()))?;
        if i == 0 && (a < 100 || b < 35 || c < 35) {
            return Err(XoError::InvalidConfig(
                "first VLESS padding length must be >= 35 with probability 100".into(),
            ));
        }
        if i % 2 == 0 {
            lens.push([a, b, c]);
            max_len = max_len.saturating_add(b.max(c));
        } else {
            gaps.push([a, b, c]);
        }
    }
    if max_len > MAX_PADDING_TOTAL {
        return Err(XoError::InvalidConfig(
            "total VLESS padding length exceeds 65553".into(),
        ));
    }
    Ok((lens, gaps))
}

type PaddingSpec = (usize, Vec<usize>, Vec<Duration>);

fn create_padding(
    lens_cfg: &[[usize; 3]],
    gaps_cfg: &[[usize; 3]],
) -> Result<PaddingSpec, XoError> {
    let default_lens = [[100, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75, 0, 111]];
    let lens_src = if lens_cfg.is_empty() {
        default_lens.as_slice()
    } else {
        lens_cfg
    };
    let gaps_src = if gaps_cfg.is_empty() {
        default_gaps.as_slice()
    } else {
        gaps_cfg
    };
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_src.len());
    for y in lens_src {
        let mut l = 0usize;
        if y[0] >= rand_range(0, 100)? {
            l = rand_range(y[1].min(y[2]), y[1].max(y[2]))?;
        }
        total = total.saturating_add(l);
        lens.push(l);
    }
    let mut gaps = Vec::with_capacity(gaps_src.len());
    for y in gaps_src {
        let mut g = 0usize;
        if y[0] >= rand_range(0, 100)? {
            g = rand_range(y[1].min(y[2]), y[1].max(y[2]))?;
        }
        gaps.push(Duration::from_millis(g as u64));
    }
    Ok((total, lens, gaps))
}

fn fill_random(dst: &mut [u8]) -> Result<(), XoError> {
    getrandom::fill(dst).map_err(|e| XoError::TransportError(format!("VLESS csprng: {e}")))
}

fn rand_range(min_v: usize, max_v: usize) -> Result<usize, XoError> {
    if min_v >= max_v {
        return Ok(min_v);
    }
    let mut buf = [0u8; 8];
    fill_random(&mut buf)?;
    let span = (max_v - min_v) as u64 + 1;
    Ok(min_v + (u64::from_le_bytes(buf) % span) as usize)
}

// ============================================================================
// Pure-Rust BLAKE3 (supports arbitrary non-UTF-8 raw-byte derive_key context,
// matching Go's `lukechampine.com/blake3.DeriveKey(out, string(ctx), key)`).
// ============================================================================

const B3_IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];
const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_LEN: usize = 1024;
const B3_BLOCK_LEN: usize = 64;
const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;
const B3_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const B3_DERIVE_KEY_MATERIAL: u32 = 1 << 6;

// Fixed-size `[u32; 16]` / `[u32; 8]` array operations in BLAKE3 round function.
#[allow(clippy::indexing_slicing)]
fn b3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[allow(clippy::indexing_slicing)]
fn b3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(state, 0, 4, 8, 12, m[0], m[1]);
    b3_g(state, 1, 5, 9, 13, m[2], m[3]);
    b3_g(state, 2, 6, 10, 14, m[4], m[5]);
    b3_g(state, 3, 7, 11, 15, m[6], m[7]);
    b3_g(state, 0, 5, 10, 15, m[8], m[9]);
    b3_g(state, 1, 6, 11, 12, m[10], m[11]);
    b3_g(state, 2, 7, 8, 13, m[12], m[13]);
    b3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[allow(clippy::indexing_slicing)]
fn b3_compress(
    cv: &[u32; 8],
    block: &[u8; B3_BLOCK_LEN],
    block_len: u32,
    counter: u64,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for (i, slot) in m.iter_mut().enumerate() {
        let base = i * 4;
        *slot = u32::from_le_bytes([
            block.get(base).copied().unwrap_or(0),
            block.get(base + 1).copied().unwrap_or(0),
            block.get(base + 2).copied().unwrap_or(0),
            block.get(base + 3).copied().unwrap_or(0),
        ]);
    }
    let mut state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for r in 0..7 {
        b3_round(&mut state, &m);
        if r < 6 {
            let mut permuted = [0u32; 16];
            for (i, slot) in permuted.iter_mut().enumerate() {
                *slot = m[B3_MSG_PERM[i]];
            }
            m = permuted;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn b3_first8(out: &[u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

fn b3_words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        let b = w.to_le_bytes();
        if let Some(slot) = out.get_mut(i * 4..i * 4 + 4) {
            slot.copy_from_slice(&b);
        }
    }
    out
}

fn b3_tree_hash(input: &[u8], key: &[u32; 8], base_flags: u32) -> [u32; 8] {
    struct Output {
        input_cv: [u32; 8],
        block: [u8; B3_BLOCK_LEN],
        block_len: u32,
        counter: u64,
        flags: u32,
    }
    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            b3_first8(&b3_compress(&self.input_cv, &self.block, self.block_len, self.counter, self.flags))
        }
        fn root_words(&self) -> [u32; 8] {
            b3_first8(&b3_compress(
                &self.input_cv,
                &self.block,
                self.block_len,
                self.counter,
                self.flags | B3_ROOT,
            ))
        }
    }

    fn parent_output(left: [u32; 8], right: [u32; 8], key: &[u32; 8], base_flags: u32) -> Output {
        let mut block = [0u8; B3_BLOCK_LEN];
        if let Some(s) = block.get_mut(..32) {
            s.copy_from_slice(&b3_words_to_bytes(&left));
        }
        if let Some(s) = block.get_mut(32..64) {
            s.copy_from_slice(&b3_words_to_bytes(&right));
        }
        Output {
            input_cv: *key,
            block,
            block_len: B3_BLOCK_LEN as u32,
            counter: 0,
            flags: base_flags | B3_PARENT,
        }
    }

    let mut stack: Vec<[u32; 8]> = Vec::new();
    let mut chunk_idx = 0u64;
    let mut offset = 0usize;

    let total_chunks = if input.is_empty() {
        1
    } else {
        input.len().div_ceil(B3_CHUNK_LEN)
    };

    for ci in 0..total_chunks {
        let end = offset.saturating_add(B3_CHUNK_LEN).min(input.len());
        let chunk = input.get(offset..end).unwrap_or(&[]);
        offset = end;

        let mut cv = *key;
        let mut pos = 0usize;
        let mut blocks_in_chunk = 0usize;
        let out = loop {
            let b_end = pos.saturating_add(B3_BLOCK_LEN).min(chunk.len());
            let slice = chunk.get(pos..b_end).unwrap_or(&[]);
            let mut block = [0u8; B3_BLOCK_LEN];
            if let Some(d) = block.get_mut(..slice.len()) {
                d.copy_from_slice(slice);
            }
            let mut flags = base_flags;
            if blocks_in_chunk == 0 {
                flags |= B3_CHUNK_START;
            }
            blocks_in_chunk += 1;
            let is_last_block = b_end == chunk.len();
            if is_last_block {
                flags |= B3_CHUNK_END;
                break Output {
                    input_cv: cv,
                    block,
                    block_len: slice.len() as u32,
                    counter: chunk_idx,
                    flags,
                };
            }
            cv = b3_first8(&b3_compress(&cv, &block, slice.len() as u32, chunk_idx, flags));
            pos = b_end;
        };

        if ci + 1 == total_chunks {
            if stack.is_empty() {
                return out.root_words();
            }
            let mut cur = out.chaining_value();
            while let Some(left) = stack.pop() {
                let p = parent_output(left, cur, key, base_flags);
                if stack.is_empty() {
                    return p.root_words();
                }
                cur = p.chaining_value();
            }
        } else {
            let mut cur = out.chaining_value();
            let mut total_done = chunk_idx + 1;
            while total_done & 1 == 0 {
                if let Some(left) = stack.pop() {
                    cur = parent_output(left, cur, key, base_flags).chaining_value();
                }
                total_done >>= 1;
            }
            stack.push(cur);
            chunk_idx += 1;
        }
    }
    B3_IV
}

/// Compute BLAKE3-256 hash.
#[must_use]
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    b3_words_to_bytes(&b3_tree_hash(input, &B3_IV, 0))
}

/// Compute BLAKE3 key derivation accepting arbitrary raw byte `context`
/// (matches Go `lukechampine.com/blake3.DeriveKey(out, string(ctx), key)`).
#[must_use]
pub fn blake3_derive_key_raw(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    let context_key = b3_tree_hash(context, &B3_IV, B3_DERIVE_KEY_CONTEXT);
    b3_words_to_bytes(&b3_tree_hash(key_material, &context_key, B3_DERIVE_KEY_MATERIAL))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn blake3_matches_official_vectors() {
        // Official BLAKE3 vectors (input[i] = (i % 251) as u8)
        let ctx = b"BLAKE3 2019-12-27 16:29:52 test vectors context";
        let cases: &[(usize, &str, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
                "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d",
            ),
            (
                3,
                "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
                "440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
                "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
                "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
                "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23",
            ),
            (
                2049,
                "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
                "2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf273",
            ),
            (
                3072,
                "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
                "050df97f8c2ead654d9bb3ab8c9178edcd902a32f8495949feadcc1e0480c46b",
            ),
        ];
        for &(len, exp_hash, exp_derive) in cases {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(hex(&blake3_hash(&input)), exp_hash, "hash len={len}");
            assert_eq!(
                hex(&blake3_derive_key_raw(ctx, &input)),
                exp_derive,
                "derive len={len}"
            );
        }
        // Non-UTF-8 context derives distinct deterministic keys
        let k1 = blake3_derive_key_raw(&[0xff, 0x00, 0xfe], b"secret");
        let k2 = blake3_derive_key_raw(&[0xff, 0x00, 0xfd], b"secret");
        assert_ne!(k1, k2);
        assert_eq!(k1, blake3_derive_key_raw(&[0xff, 0x00, 0xfe], b"secret"));
    }

    #[test]
    fn redacts_encryption_spec_without_leaking_keys() {
        let raw = "mlkem768x25519plus.xorpub.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let r = redact_encryption_spec(raw);
        assert_eq!(r, "mlkem768x25519plus.xorpub.0rtt.<redacted>");
        assert!(!r.contains("AAAAAA"));
    }

    #[test]
    fn ctr_matches_chunked_xor_stream() {
        let key = [42u8; 32];
        let iv = [7u8; 16];
        let orig: Vec<u8> = (0..100).map(|i| i as u8).collect();

        let mut single = orig.clone();
        let mut c1 = Aes256Ctr::new(&key, &iv).unwrap();
        c1.xor_in_place(&mut single);

        let mut chunked = orig.clone();
        let mut c2 = Aes256Ctr::new(&key, &iv).unwrap();
        for chunk in chunked.chunks_mut(7) {
            c2.xor_in_place(chunk);
        }
        assert_eq!(single, chunked);
    }

    async fn run_test_server(
        mut conn: Box<dyn XoStream>,
        server_dk: Vec<u8>,
        server_pk: Vec<u8>,
        xor_mode: u32,
        enable_0rtt: bool,
        sessions: Arc<Mutex<HashMap<[u8; 16], [u8; 64]>>>,
    ) {
        let mut iv_and_relay = vec![0u8; IV_LEN + MLKEM768_CT_LEN];
        conn.read_exact(&mut iv_and_relay).await.unwrap();
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(&iv_and_relay[..IV_LEN]);
        let mut ct = iv_and_relay[IV_LEN..].to_vec();
        if xor_mode > 0 {
            let mut ctr = Aes256Ctr::new(&server_pk, &iv).unwrap();
            ctr.xor_in_place(&mut ct);
        }
        let dk = DecapsulationKey::new(&ML_KEM_768, &server_dk).unwrap();
        let nfs_ss = dk.decapsulate(Ciphertext::from(ct.as_slice())).unwrap();
        let mut nfs_key = [0u8; 32];
        nfs_key.copy_from_slice(nfs_ss.as_ref());

        let mut nfs_aead = VlessAead::new(&iv, &nfs_key, true).unwrap();
        let mut enc_len = [0u8; 18];
        conn.read_exact(&mut enc_len).await.unwrap();
        let len_b = nfs_aead.open_next(&enc_len, &[]).unwrap();
        let msg_len = decode_len(&len_b);

        if msg_len == 32 && enable_0rtt {
            let mut enc_ticket = [0u8; 32];
            conn.read_exact(&mut enc_ticket).await.unwrap();
            let ticket_vec = nfs_aead.open_next(&enc_ticket, &[]).unwrap();
            let mut ticket = [0u8; 16];
            ticket.copy_from_slice(&ticket_vec);
            let pfs_key = {
                let g = sessions.lock().unwrap();
                *g.get(&ticket).unwrap()
            };
            let mut united = Vec::with_capacity(96);
            united.extend_from_slice(&pfs_key);
            united.extend_from_slice(&nfs_key);
            let mut sr = [0u8; 16];
            fill_random(&mut sr).unwrap();
            let mut out_aead = VlessAead::new(&sr, &united, true).unwrap();
            let mut in_aead = VlessAead::new(&enc_ticket, &united, true).unwrap();
            let mut xor = (xor_mode == 2).then(|| {
                XorState::new(
                    Some(Aes256Ctr::new(&united, &sr).unwrap()),
                    Some(Aes256Ctr::new(&united, &iv).unwrap()),
                    16,
                    0,
                )
            });

            // Read one encrypted frame and echo back with server random prefix
            let mut hdr = [0u8; 5];
            conn.read_exact(&mut hdr).await.unwrap();
            if let Some(ref mut x) = xor {
                x.xor_in(&mut hdr);
            }
            let rlen = decode_header(&hdr).unwrap();
            let mut payload = vec![0u8; rlen];
            conn.read_exact(&mut payload).await.unwrap();
            let plain = in_aead.open_next(&payload, &hdr).unwrap();

            let mut resp_hdr = [0u8; 5];
            encode_header(&mut resp_hdr, plain.len() + AEAD_TAG_LEN);
            let resp_ct = out_aead.seal_next(&plain, &resp_hdr).unwrap();
            let mut wire = Vec::with_capacity(16 + 5 + resp_ct.len());
            wire.extend_from_slice(&sr);
            wire.extend_from_slice(&resp_hdr);
            wire.extend_from_slice(&resp_ct);
            if let Some(ref mut x) = xor {
                x.xor_out(&mut wire).unwrap();
            }
            conn.write_all(&wire).await.unwrap();
            conn.flush().await.unwrap();
            return;
        }

        let mut enc_pfs = vec![0u8; msg_len];
        conn.read_exact(&mut enc_pfs).await.unwrap();
        let client_pfs = nfs_aead.open_next(&enc_pfs, &[]).unwrap();

        let client_ek = EncapsulationKey::new(&ML_KEM_768, &client_pfs[..MLKEM768_PK_LEN]).unwrap();
        let (pfs_ct, pfs_mlkem_ss) = client_ek.encapsulate().unwrap();
        let rng = SystemRandom::new();
        let srv_x = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let srv_x_pk = srv_x.compute_public_key().unwrap();
        let cli_x_pk = UnparsedPublicKey::new(&X25519, &client_pfs[MLKEM768_PK_LEN..]);
        let pfs_x_ss: [u8; 32] = agree_ephemeral(srv_x, cli_x_pk, Unspecified, |m| {
            let mut o = [0u8; 32];
            o.copy_from_slice(&m[..32]);
            Ok(o)
        })
        .unwrap();

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(pfs_mlkem_ss.as_ref());
        pfs_key[32..].copy_from_slice(&pfs_x_ss);
        let mut srv_pfs_pub = Vec::with_capacity(MLKEM768_CT_LEN + X25519_KEY_LEN);
        srv_pfs_pub.extend_from_slice(pfs_ct.as_ref());
        srv_pfs_pub.extend_from_slice(srv_x_pk.as_ref());

        let mut united = Vec::with_capacity(96);
        united.extend_from_slice(&pfs_key);
        united.extend_from_slice(&nfs_key);
        let mut out_aead = VlessAead::new(&srv_pfs_pub, &united, true).unwrap();
        let mut in_aead = VlessAead::new(&client_pfs, &united, true).unwrap();

        let mut ticket = [0u8; 16];
        fill_random(&mut ticket).unwrap();
        let ttl = if enable_0rtt { 600usize } else { 0usize };
        ticket[..2].copy_from_slice(&encode_len(ttl));
        if ttl > 0 {
            sessions.lock().unwrap().insert(ticket, pfs_key);
        }

        // Seal server PFS public key using explicit MaxNonce matching server.go:290
        let mut nfs_buf = srv_pfs_pub.clone();
        nfs_aead
            .key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(MAX_NONCE),
                Aad::from(&[][..]),
                &mut nfs_buf,
            )
            .unwrap();
        let enc_ticket = out_aead.seal_next(&ticket, &[]).unwrap();
        let pad_plain = vec![0u8; 32];
        let enc_pad_len = out_aead.seal_next(&encode_len(pad_plain.len() + AEAD_TAG_LEN), &[]).unwrap();
        let enc_pad = out_aead.seal_next(&pad_plain, &[]).unwrap();
        conn.write_all(&nfs_buf).await.unwrap();
        conn.write_all(&enc_ticket).await.unwrap();
        conn.write_all(&enc_pad_len).await.unwrap();
        conn.write_all(&enc_pad).await.unwrap();
        conn.flush().await.unwrap();

        // Drain client padding
        let mut cli_pad_len_b = [0u8; 18];
        conn.read_exact(&mut cli_pad_len_b).await.unwrap();
        let cli_pad_len = decode_len(&nfs_aead.open_next(&cli_pad_len_b, &[]).unwrap());
        let mut cli_pad = vec![0u8; cli_pad_len];
        conn.read_exact(&mut cli_pad).await.unwrap();
        let _ = nfs_aead.open_next(&cli_pad, &[]).unwrap();

        let mut xor = (xor_mode == 2).then(|| {
            XorState::new(
                Some(Aes256Ctr::new(&united, &ticket).unwrap()),
                Some(Aes256Ctr::new(&united, &iv).unwrap()),
                0,
                0,
            )
        });

        let mut hdr = [0u8; 5];
        conn.read_exact(&mut hdr).await.unwrap();
        if let Some(ref mut x) = xor {
            x.xor_in(&mut hdr);
        }
        let rlen = decode_header(&hdr).unwrap();
        let mut payload = vec![0u8; rlen];
        conn.read_exact(&mut payload).await.unwrap();
        let plain = in_aead.open_next(&payload, &hdr).unwrap();

        let mut resp_hdr = [0u8; 5];
        encode_header(&mut resp_hdr, plain.len() + AEAD_TAG_LEN);
        let resp_ct = out_aead.seal_next(&plain, &resp_hdr).unwrap();
        let mut wire = Vec::with_capacity(5 + resp_ct.len());
        wire.extend_from_slice(&resp_hdr);
        wire.extend_from_slice(&resp_ct);
        if let Some(ref mut x) = xor {
            x.xor_out(&mut wire).unwrap();
        }
        conn.write_all(&wire).await.unwrap();
        conn.flush().await.unwrap();
    }

    #[tokio::test]
    async fn roundtrip_all_modes_1rtt_and_0rtt() {
        for (mode_name, xor_mode) in [("native", 0u32), ("xorpub", 1u32), ("random", 2u32)] {
            let dk = DecapsulationKey::generate(&ML_KEM_768).unwrap();
            let dk_bytes = dk.key_bytes().unwrap().as_ref().to_vec();
            let pk_bytes = dk.encapsulation_key().unwrap().key_bytes().unwrap().as_ref().to_vec();
            let pk_b64 = URL_SAFE_NO_PAD.encode(&pk_bytes);
            let spec = format!("mlkem768x25519plus.{mode_name}.0rtt.{pk_b64}");
            let cfg = XoVlessEncryptionConfig::parse(&spec).unwrap().unwrap();
            assert_eq!(cfg.xor_mode, xor_mode);
            assert!(cfg.enable_0rtt);

            let client = XoVlessEncryptionClient::new(cfg);
            let sessions = Arc::new(Mutex::new(HashMap::new()));

            // 1st connection: 1-RTT full handshake + caches ticket
            let (c1, s1) = tokio::io::duplex(64 * 1024);
            let srv1 = tokio::spawn(run_test_server(
                Box::new(s1),
                dk_bytes.clone(),
                pk_bytes.clone(),
                xor_mode,
                true,
                sessions.clone(),
            ));
            let (mut enc1, used_0rtt_1) = client.handshake(Box::new(c1)).await.unwrap();
            assert!(!used_0rtt_1);
            enc1.write_all(b"ping-1rtt").await.unwrap();
            enc1.flush().await.unwrap();
            let mut buf1 = [0u8; 9];
            enc1.read_exact(&mut buf1).await.unwrap();
            assert_eq!(&buf1, b"ping-1rtt");
            srv1.await.unwrap();

            // 2nd connection: 0-RTT resumption using cached ticket!
            let (c2, s2) = tokio::io::duplex(64 * 1024);
            let srv2 = tokio::spawn(run_test_server(
                Box::new(s2),
                dk_bytes,
                pk_bytes,
                xor_mode,
                true,
                sessions,
            ));
            let (mut enc2, used_0rtt_2) = client.handshake(Box::new(c2)).await.unwrap();
            assert!(used_0rtt_2);
            enc2.write_all(b"ping-0rtt").await.unwrap();
            enc2.flush().await.unwrap();
            let mut buf2 = [0u8; 9];
            enc2.read_exact(&mut buf2).await.unwrap();
            assert_eq!(&buf2, b"ping-0rtt");
            srv2.await.unwrap();
        }
    }
}
