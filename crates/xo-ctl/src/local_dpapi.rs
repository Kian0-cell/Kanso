//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) envelope for protecting
//! local node credentials at rest inside `private_db/kanso_state.json`.
//!
//! Envelope format: `XODPAPI1:<base64(dpapi_ciphertext)>`.
//! Legacy plaintext JSON inputs pass through transparently on decrypt so existing
//! installations upgrade seamlessly on the next save.

use xo_core::XoError;

/// Prefix identifying a v2 DPAPI-encrypted local JSON payload (with app-bound entropy).
pub const DPAPI_V2_PREFIX: &str = "XODPAPI2:";
/// Legacy v1 prefix (no optional entropy) retained for seamless read migration.
pub const DPAPI_PREFIX: &str = "XODPAPI1:";

/// Protect a UTF-8 JSON string using the current Windows user's DPAPI key
/// bound with Kanso's application-specific entropy (`XODPAPI2:`).
/// On non-Windows targets, returns the input unchanged (protected by OS app sandbox).
pub fn protect_local_json(plaintext: &str) -> Result<String, XoError> {
    if plaintext.starts_with(DPAPI_V2_PREFIX) {
        return Ok(plaintext.to_owned());
    }
    #[cfg(windows)]
    {
        win_dpapi::protect_v2(plaintext.as_bytes()).map(|ct| format!("{DPAPI_V2_PREFIX}{ct}"))
    }
    #[cfg(not(windows))]
    {
        Ok(plaintext.to_owned())
    }
}

/// Unprotect a DPAPI v2 or legacy v1 envelope back to UTF-8 JSON.
/// Legacy plaintext payloads without a DPAPI prefix are returned unchanged.
pub fn unprotect_local_json(stored: &str) -> Result<String, XoError> {
    let trimmed = stored.trim_start();
    let (b64, use_entropy) = if let Some(rest) = trimmed.strip_prefix(DPAPI_V2_PREFIX) {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix(DPAPI_PREFIX) {
        (rest, false)
    } else {
        return Ok(stored.to_owned());
    };
    #[cfg(windows)]
    {
        let raw = win_dpapi::unprotect(b64.trim(), use_entropy)?;
        String::from_utf8(raw)
            .map_err(|_| XoError::Io("DPAPI decrypted payload is not valid UTF-8".into()))
    }
    #[cfg(not(windows))]
    {
        let _ = (b64, use_entropy);
        Err(XoError::Io(
            "cannot decrypt Windows DPAPI payload on non-Windows host".into(),
        ))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_dpapi {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use xo_core::XoError;

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn b64_encode(input: &[u8]) -> String {
        let mut out = String::with_capacity((input.len().saturating_add(2) / 3) * 4);
        let mut i = 0usize;
        while i < input.len() {
            let b0 = u32::from(input.get(i).copied().unwrap_or(0));
            let b1 = u32::from(input.get(i.saturating_add(1)).copied().unwrap_or(0));
            let b2 = u32::from(input.get(i.saturating_add(2)).copied().unwrap_or(0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(B64.get(((triple >> 18) & 0x3f) as usize).copied().unwrap_or(b'=') as char);
            out.push(B64.get(((triple >> 12) & 0x3f) as usize).copied().unwrap_or(b'=') as char);
            if i.saturating_add(1) < input.len() {
                out.push(B64.get(((triple >> 6) & 0x3f) as usize).copied().unwrap_or(b'=') as char);
            } else {
                out.push('=');
            }
            if i.saturating_add(2) < input.len() {
                out.push(B64.get((triple & 0x3f) as usize).copied().unwrap_or(b'=') as char);
            } else {
                out.push('=');
            }
            i = i.saturating_add(3);
        }
        out
    }

    fn b64_val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    fn b64_decode(input: &str) -> Result<Vec<u8>, XoError> {
        let bytes: Vec<u8> = input
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if !bytes.len().is_multiple_of(4) {
            return Err(XoError::Io("invalid DPAPI base64 length".into()));
        }
        let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
        let mut i = 0usize;
        while i < bytes.len() {
            let c0 = bytes.get(i).copied().unwrap_or(b'=');
            let c1 = bytes.get(i.saturating_add(1)).copied().unwrap_or(b'=');
            let c2 = bytes.get(i.saturating_add(2)).copied().unwrap_or(b'=');
            let c3 = bytes.get(i.saturating_add(3)).copied().unwrap_or(b'=');
            let v0 = b64_val(c0)
                .ok_or_else(|| XoError::Io("invalid DPAPI base64 char".into()))?;
            let v1 = b64_val(c1)
                .ok_or_else(|| XoError::Io("invalid DPAPI base64 char".into()))?;
            let v2 = if c2 == b'=' {
                0
            } else {
                b64_val(c2).ok_or_else(|| XoError::Io("invalid DPAPI base64 char".into()))?
            };
            let v3 = if c3 == b'=' {
                0
            } else {
                b64_val(c3).ok_or_else(|| XoError::Io("invalid DPAPI base64 char".into()))?
            };
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            out.push(((triple >> 16) & 0xff) as u8);
            if c2 != b'=' {
                out.push(((triple >> 8) & 0xff) as u8);
            }
            if c3 != b'=' {
                out.push((triple & 0xff) as u8);
            }
            i = i.saturating_add(4);
        }
        Ok(out)
    }

    const APP_ENTROPY: &[u8] = b"Kanso-Xo-LocalState-DPAPI-v2";

    pub fn protect_v2(data: &[u8]) -> Result<String, XoError> {
        let len = u32::try_from(data.len())
            .map_err(|_| XoError::Io("DPAPI input exceeds u32 length".into()))?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: data.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: APP_ENTROPY.len() as u32,
            pbData: APP_ENTROPY.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `in_blob` and `entropy_blob` point to valid readable memory for the
        // duration of the synchronous call; `CryptProtectData` allocates `out_blob.pbData`
        // with LocalAlloc, which we copy out and immediately release via `LocalFree`.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(XoError::Io("CryptProtectData failed".into()));
        }
        // SAFETY: On success, `out_blob.pbData` is a valid buffer of `out_blob.cbData` bytes
        // allocated by LocalAlloc; freed immediately after copying into `Vec<u8>`.
        let ct = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let copied = slice.to_vec();
            let _ = LocalFree(out_blob.pbData.cast());
            copied
        };
        Ok(b64_encode(&ct))
    }

    pub fn unprotect(b64: &str, use_entropy: bool) -> Result<Vec<u8>, XoError> {
        let ct = b64_decode(b64)?;
        let len = u32::try_from(ct.len())
            .map_err(|_| XoError::Io("DPAPI ciphertext exceeds u32 length".into()))?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: ct.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: APP_ENTROPY.len() as u32,
            pbData: APP_ENTROPY.as_ptr().cast_mut(),
        };
        let entropy_ptr = if use_entropy {
            &entropy_blob as *const CRYPT_INTEGER_BLOB
        } else {
            std::ptr::null()
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `in_blob` (and optional `entropy_blob`) point to valid readable memory;
        // `CryptUnprotectData` allocates `out_blob.pbData` with LocalAlloc, copied out and freed.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                entropy_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(XoError::Io("CryptUnprotectData failed".into()));
        }
        // SAFETY: On success, `out_blob.pbData` is a valid buffer of `out_blob.cbData` bytes
        // allocated by LocalAlloc; freed immediately after copying into `Vec<u8>`.
        let pt = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let copied = slice.to_vec();
            let _ = LocalFree(out_blob.pbData.cast());
            copied
        };
        Ok(pt)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_legacy_passthrough_and_tamper_rejected() {
        let sample = r#"{"schemaVersion":2,"nodes":[{"name":"test"}]}"#;
        let enc = protect_local_json(sample).unwrap();
        #[cfg(windows)]
        assert!(enc.starts_with(DPAPI_V2_PREFIX));
        let dec = unprotect_local_json(&enc).unwrap();
        assert_eq!(dec, sample);

        // Legacy plaintext JSON passes through cleanly.
        assert_eq!(unprotect_local_json(sample).unwrap(), sample);

        // Tampered ciphertext is rejected cleanly on Windows.
        #[cfg(windows)]
        {
            let bad = format!("{DPAPI_V2_PREFIX}AAAA");
            assert!(unprotect_local_json(&bad).is_err());
        }
    }
}
