//! VMess AEAD request header sealing (`EAuID` + `ALength` + `AHeader`) and
//! response header opening (`AD = empty`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use xo_core::XoError;

use crate::addr::XoTargetAddr;
use crate::outbound::vmess::kdf::{
    KDF_HEADER_KEY, KDF_HEADER_LEN_KEY, KDF_HEADER_LEN_NONCE, KDF_HEADER_NONCE, KDF_RESP_IV,
    KDF_RESP_KEY, KDF_RESP_LEN_IV, KDF_RESP_LEN_KEY, derive_auth_id_key, derive_cmd_key,
    encode_auth_id_plaintext, vmess_kdf,
};

/// VMess wire security cipher identifiers.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XoVmessSecurity {
    Aes128Gcm = 0x03,
    ChaCha20Poly1305 = 0x04,
    None = 0x05,
    Zero = 0x06,
}

impl XoVmessSecurity {
    /// Parse security string (`"auto"` resolves to `Aes128Gcm`).
    pub fn parse(raw: &str) -> Result<Self, XoError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            other => Err(XoError::InvalidConfig(format!(
                "unsupported vmess security cipher: {other}"
            ))),
        }
    }
}

/// Sealed AEAD request header wire bytes and session keys.
pub struct XoVmessSealedHeader {
    pub wire_bytes: Vec<u8>,
    pub req_key: [u8; 16],
    pub req_iv: [u8; 16],
    pub resp_auth_v: u8,
}

/// Build an AEAD-sealed VMess request header (`VER=1`, `Opt=0x01|0x04` standard + mask).
#[allow(clippy::too_many_arguments)]
pub fn seal_vmess_aead_header(
    uuid_bytes: &[u8; 16],
    security: XoVmessSecurity,
    target: &XoTargetAddr,
    is_udp: bool,
    timestamp_secs: i64,
    auth_rand: u32,
    conn_nonce: [u8; 8],
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_auth_v: u8,
) -> Result<XoVmessSealedHeader, XoError> {
    let cmd_key = derive_cmd_key(uuid_bytes);
    let auth_id_key = derive_auth_id_key(&cmd_key);
    let auth_id_plain = encode_auth_id_plaintext(timestamp_secs, auth_rand);

    // AES-128-ECB single block encryption of 16B auth_id using aws-lc-rs.
    let e_auth_id = aes128_encrypt_block(&auth_id_key, &auth_id_plain)?;

    let mut plain_hdr = Vec::with_capacity(64);
    plain_hdr.push(0x01); // version = 1
    plain_hdr.extend_from_slice(&req_iv);
    plain_hdr.extend_from_slice(&req_key);
    plain_hdr.push(resp_auth_v);
    plain_hdr.push(0x01 | 0x04); // Opt(S) | Opt(M)
    plain_hdr.push(security as u8); // P=0, Sec
    plain_hdr.push(0x00); // reserved
    plain_hdr.push(if is_udp { 0x02 } else { 0x01 }); // cmd
    match target {
        XoTargetAddr::Ipv4(v4, port) => {
            plain_hdr.extend_from_slice(&port.to_be_bytes());
            plain_hdr.push(0x01);
            plain_hdr.extend_from_slice(&v4.octets());
        }
        XoTargetAddr::Ipv6(v6, port) => {
            plain_hdr.extend_from_slice(&port.to_be_bytes());
            plain_hdr.push(0x03);
            plain_hdr.extend_from_slice(&v6.octets());
        }
        XoTargetAddr::Domain(host, port) => {
            plain_hdr.extend_from_slice(&port.to_be_bytes());
            plain_hdr.push(0x02);
            let h_bytes = host.as_bytes();
            let h_len = u8::try_from(h_bytes.len())
                .map_err(|_| XoError::InvalidConfig("vmess domain exceeds 255 bytes".into()))?;
            plain_hdr.push(h_len);
            plain_hdr.extend_from_slice(h_bytes);
        }
    }
    let fnv_f = fnv1a_32(&plain_hdr);
    plain_hdr.extend_from_slice(&fnv_f.to_be_bytes());

    let len_key = vmess_kdf(
        &cmd_key,
        &[
            KDF_HEADER_LEN_KEY.as_bytes(),
            &e_auth_id,
            &conn_nonce,
        ],
    );
    let len_nonce = vmess_kdf(
        &cmd_key,
        &[
            KDF_HEADER_LEN_NONCE.as_bytes(),
            &e_auth_id,
            &conn_nonce,
        ],
    );
    let hdr_key = vmess_kdf(&cmd_key, &[KDF_HEADER_KEY.as_bytes(), &e_auth_id, &conn_nonce]);
    let hdr_nonce = vmess_kdf(
        &cmd_key,
        &[KDF_HEADER_NONCE.as_bytes(), &e_auth_id, &conn_nonce],
    );

    let len_cipher = Aes128Gcm::new_from_slice(&len_key[..16])
        .map_err(|_| XoError::InvalidConfig("aes key init failed".into()))?;
    let hdr_len_bytes = u16::try_from(plain_hdr.len())
        .map_err(|_| XoError::InvalidConfig("vmess header too large".into()))?
        .to_be_bytes();
    let ln_arr: [u8; 12] = len_nonce[..12]
        .try_into()
        .map_err(|_| XoError::InvalidConfig("nonce len".into()))?;
    let a_len = len_cipher
        .encrypt(
            &Nonce::from(ln_arr),
            Payload {
                msg: &hdr_len_bytes,
                aad: &e_auth_id,
            },
        )
        .map_err(|_| XoError::TransportError("vmess ALength seal failed".into()))?;

    let hdr_cipher = Aes128Gcm::new_from_slice(&hdr_key[..16])
        .map_err(|_| XoError::InvalidConfig("aes key init failed".into()))?;
    let hn_arr: [u8; 12] = hdr_nonce[..12]
        .try_into()
        .map_err(|_| XoError::InvalidConfig("nonce len".into()))?;
    let a_hdr = hdr_cipher
        .encrypt(
            &Nonce::from(hn_arr),
            Payload {
                msg: &plain_hdr,
                aad: &e_auth_id,
            },
        )
        .map_err(|_| XoError::TransportError("vmess AHeader seal failed".into()))?;

    let mut wire = Vec::with_capacity(16 + a_len.len() + 8 + a_hdr.len());
    wire.extend_from_slice(&e_auth_id);
    wire.extend_from_slice(&a_len);
    wire.extend_from_slice(&conn_nonce);
    wire.extend_from_slice(&a_hdr);

    Ok(XoVmessSealedHeader {
        wire_bytes: wire,
        req_key,
        req_iv,
        resp_auth_v,
    })
}

/// Seal a VMess AEAD response header (note: zero/empty AD per spec!).
pub fn seal_vmess_response_header(
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
    resp_auth_v: u8,
) -> Result<Vec<u8>, XoError> {
    let r_len_key = vmess_kdf(resp_body_key, &[KDF_RESP_LEN_KEY.as_bytes()]);
    let r_len_iv = vmess_kdf(resp_body_iv, &[KDF_RESP_LEN_IV.as_bytes()]);
    let r_key = vmess_kdf(resp_body_key, &[KDF_RESP_KEY.as_bytes()]);
    let r_iv = vmess_kdf(resp_body_iv, &[KDF_RESP_IV.as_bytes()]);

    let plain_resp = [resp_auth_v, 0x00, 0x00, 0x00];
    let len_cipher = Aes128Gcm::new_from_slice(&r_len_key[..16])
        .map_err(|_| XoError::InvalidConfig("resp len key init".into()))?;
    let rli_arr: [u8; 12] = r_len_iv[..12]
        .try_into()
        .map_err(|_| XoError::InvalidConfig("nonce len".into()))?;
    let enc_len = len_cipher
        .encrypt(
            &Nonce::from(rli_arr),
            Payload {
                msg: &(plain_resp.len() as u16).to_be_bytes(),
                aad: b"", // Zero AD!
            },
        )
        .map_err(|_| XoError::TransportError("resp len seal failed".into()))?;
    let hdr_cipher = Aes128Gcm::new_from_slice(&r_key[..16])
        .map_err(|_| XoError::InvalidConfig("resp hdr key init".into()))?;
    let ri_arr: [u8; 12] = r_iv[..12]
        .try_into()
        .map_err(|_| XoError::InvalidConfig("nonce len".into()))?;
    let enc_hdr = hdr_cipher
        .encrypt(
            &Nonce::from(ri_arr),
            Payload {
                msg: &plain_resp,
                aad: b"", // Zero AD!
            },
        )
        .map_err(|_| XoError::TransportError("resp hdr seal failed".into()))?;

    let mut out = Vec::with_capacity(enc_len.len() + enc_hdr.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_hdr);
    Ok(out)
}

/// Open and authenticate a VMess AEAD response header (AD = empty).
pub fn open_vmess_response_header(
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
    enc_len_18: &[u8],
    enc_hdr: &[u8],
) -> Result<u8, XoError> {
    if enc_len_18.len() != 18 {
        return Err(XoError::TransportError("invalid vmess resp len size".into()));
    }
    let r_len_key = vmess_kdf(resp_body_key, &[KDF_RESP_LEN_KEY.as_bytes()]);
    let r_len_iv = vmess_kdf(resp_body_iv, &[KDF_RESP_LEN_IV.as_bytes()]);
    let len_cipher = Aes128Gcm::new_from_slice(&r_len_key[..16])
        .map_err(|_| XoError::InvalidConfig("resp len key init".into()))?;
    let rli_arr: [u8; 12] = r_len_iv[..12]
        .try_into()
        .map_err(|_| XoError::InvalidConfig("nonce len".into()))?;
    let dec_len = len_cipher
        .decrypt(
            &Nonce::from(rli_arr),
            Payload {
                msg: enc_len_18,
                aad: b"",
            },
        )
        .map_err(|_| XoError::ProxyAuthFailed("vmess resp len auth failed".into()))?;
    if dec_len.len() != 2 {
        return Err(XoError::TransportError("vmess resp len invalid".into()));
    }
    let r_key = vmess_kdf(resp_body_key, &[KDF_RESP_KEY.as_bytes()]);
    let r_iv = vmess_kdf(resp_body_iv, &[KDF_RESP_IV.as_bytes()]);
    let hdr_cipher = Aes128Gcm::new_from_slice(&r_key[..16])
        .map_err(|_| XoError::InvalidConfig("resp hdr key init".into()))?;
    let ri_arr: [u8; 12] = r_iv[..12]
        .try_into()
        .map_err(|_| XoError::InvalidConfig("nonce len".into()))?;
    let dec_hdr = hdr_cipher
        .decrypt(
            &Nonce::from(ri_arr),
            Payload {
                msg: enc_hdr,
                aad: b"",
            },
        )
        .map_err(|_| XoError::ProxyAuthFailed("vmess resp hdr auth failed".into()))?;
    dec_hdr
        .first()
        .copied()
        .ok_or_else(|| XoError::TransportError("empty vmess resp hdr".into()))
}

fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], XoError> {
    use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
    let unbound = UnboundCipherKey::new(&AES_128, key)
        .map_err(|_| XoError::InvalidConfig("aes128 key init".into()))?;
    let enc = EncryptingKey::ecb(unbound)
        .map_err(|_| XoError::InvalidConfig("aes128 ecb init".into()))?;
    let mut out = *block;
    let _ = enc
        .encrypt(&mut out)
        .map_err(|_| XoError::TransportError("aes128 block encrypt failed".into()))?;
    Ok(out)
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
