//! `rcgen 0.14.12` (`aws_lc_rs` only, zero `ring`) ECDSA P-256 `Xo Root CA` manager.
//!
//! Public certificate export methods NEVER expose the private key PEM/DER.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use xo_core::XoError;
use zeroize::Zeroize;

/// Active `Xo Root CA` identity (private key zeroized when dropped).
pub struct XoRootCa {
    cert_der: Vec<u8>,
    cert_pem: String,
    key_pem: String,
    fingerprint_sha256: [u8; 32],
    issuer: Issuer<'static, KeyPair>,
}

impl Drop for XoRootCa {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

impl XoRootCa {
    /// Generate a fresh self-signed ECDSA P-256 `Xo Root CA`.
    pub fn generate() -> Result<Arc<Self>, XoError> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| XoError::MitmCaError(format!("ca keygen failed: {e}")))?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Xo Root CA");
        dn.push(DnType::OrganizationName, "Kanso");
        params.distinguished_name = dn;

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| XoError::MitmCaError(format!("ca self-sign failed: {e}")))?;
        let cert_der = cert.der().to_vec();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let digest = Sha256::digest(&cert_der);
        let mut fp = [0u8; 32];
        fp.copy_from_slice(digest.as_slice());

        let issuer = Issuer::new(params, key_pair);
        Ok(Arc::new(Self {
            cert_der,
            cert_pem,
            key_pem,
            fingerprint_sha256: fp,
            issuer,
        }))
    }

    /// Public certificate DER bytes (safe to export for OS trust installation).
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Public certificate PEM string (safe to export; NEVER contains private key).
    #[must_use]
    pub fn export_public_cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Hex-encoded SHA-256 fingerprint of the CA certificate DER.
    #[must_use]
    pub fn sha256_fingerprint_hex(&self) -> String {
        self.fingerprint_sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Access the `rcgen::Issuer` used internally to sign short-lived leaf certs.
    #[must_use]
    pub(crate) fn issuer(&self) -> &Issuer<'static, KeyPair> {
        &self.issuer
    }

    /// Persist `(cert_pem, key_pem)` inside the caller's private directory.
    ///
    /// - On **Windows**, the private key is encrypted at rest using DPAPI
    ///   (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN` and app-bound entropy,
    ///   envelope `XODPAPI2:<base64>`) so no plaintext PEM ever touches disk.
    /// - On **Unix**, `xo-root-ca.key.pem` is restricted to mode `0o600`.
    pub fn save_to_private_dir(&self, dir: &std::path::Path) -> Result<(), XoError> {
        use std::io::Write;
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("xo-root-ca.pem");
        let key_path = dir.join("xo-root-ca.key.pem");
        std::fs::write(&cert_path, self.cert_pem.as_bytes())?;
        let key_payload = protect_ca_key_pem(&self.key_pem)?;
        let mut key_file = std::fs::File::create(&key_path)?;
        key_file.write_all(key_payload.as_bytes())?;
        key_file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Load a persisted `Xo Root CA` from `dir` (`xo-root-ca.pem` + `xo-root-ca.key.pem`),
    /// transparently unprotecting `XODPAPI2:` envelopes on Windows.
    pub fn load_from_private_dir(dir: &std::path::Path) -> Result<Arc<Self>, XoError> {
        let cert_pem = std::fs::read_to_string(dir.join("xo-root-ca.pem"))?;
        let raw_key = std::fs::read_to_string(dir.join("xo-root-ca.key.pem"))?;
        let mut key_pem = unprotect_ca_key_pem(&raw_key)?;
        let res = Self::from_pem(&cert_pem, &key_pem);
        key_pem.zeroize();
        res
    }

    /// Load an existing `Xo Root CA` from persisted `(cert_pem, key_pem)` strings.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Arc<Self>, XoError> {
        use rustls_pki_types::pem::PemObject;
        let cert_der_obj = rustls_pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| XoError::MitmCaError(format!("invalid ca cert pem: {e}")))?;
        let cert_der = cert_der_obj.to_vec();
        let key_pair = KeyPair::from_pem(key_pem)
            .map_err(|e| XoError::MitmCaError(format!("invalid ca key pem: {e}")))?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key_pair)
            .map_err(|e| XoError::MitmCaError(format!("invalid ca cert pem: {e}")))?;
        let digest = Sha256::digest(&cert_der);
        let mut fp = [0u8; 32];
        fp.copy_from_slice(digest.as_slice());
        Ok(Arc::new(Self {
            cert_der,
            cert_pem: cert_pem.to_owned(),
            key_pem: key_pem.to_owned(),
            fingerprint_sha256: fp,
            issuer,
        }))
    }
}

/// DPAPI v2 envelope prefix for encrypted MITM Root CA private keys on Windows.
pub const CA_KEY_DPAPI_V2_PREFIX: &str = "XODPAPI2:";

fn protect_ca_key_pem(key_pem: &str) -> Result<String, XoError> {
    if key_pem.starts_with(CA_KEY_DPAPI_V2_PREFIX) {
        return Ok(key_pem.to_owned());
    }
    #[cfg(windows)]
    {
        win_ca_dpapi::protect_v2(key_pem.as_bytes())
            .map(|ct| format!("{CA_KEY_DPAPI_V2_PREFIX}{ct}"))
    }
    #[cfg(not(windows))]
    {
        Ok(key_pem.to_owned())
    }
}

fn unprotect_ca_key_pem(stored: &str) -> Result<String, XoError> {
    let trimmed = stored.trim_start();
    if let Some(rest) = trimmed.strip_prefix(CA_KEY_DPAPI_V2_PREFIX) {
        #[cfg(windows)]
        {
            let mut raw = win_ca_dpapi::unprotect_v2(rest.trim())?;
            let res = String::from_utf8(raw.clone())
                .map_err(|_| XoError::MitmCaError("DPAPI CA key is not valid UTF-8".into()));
            raw.zeroize();
            return res;
        }
        #[cfg(not(windows))]
        {
            let _ = rest;
            return Err(XoError::MitmCaError(
                "cannot decrypt Windows DPAPI CA key on non-Windows host".into(),
            ));
        }
    }
    Ok(stored.to_owned())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_ca_dpapi {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use xo_core::XoError;

    const CA_APP_ENTROPY: &[u8] = b"Kanso-Xo-MitmRootCa-DPAPI-v2";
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
        let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        if !bytes.len().is_multiple_of(4) {
            return Err(XoError::MitmCaError("invalid DPAPI CA key base64 length".into()));
        }
        let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
        let mut i = 0usize;
        while i < bytes.len() {
            let c0 = bytes.get(i).copied().unwrap_or(b'=');
            let c1 = bytes.get(i.saturating_add(1)).copied().unwrap_or(b'=');
            let c2 = bytes.get(i.saturating_add(2)).copied().unwrap_or(b'=');
            let c3 = bytes.get(i.saturating_add(3)).copied().unwrap_or(b'=');
            let v0 = b64_val(c0)
                .ok_or_else(|| XoError::MitmCaError("invalid DPAPI base64 char".into()))?;
            let v1 = b64_val(c1)
                .ok_or_else(|| XoError::MitmCaError("invalid DPAPI base64 char".into()))?;
            let v2 = if c2 == b'=' {
                0
            } else {
                b64_val(c2)
                    .ok_or_else(|| XoError::MitmCaError("invalid DPAPI base64 char".into()))?
            };
            let v3 = if c3 == b'=' {
                0
            } else {
                b64_val(c3)
                    .ok_or_else(|| XoError::MitmCaError("invalid DPAPI base64 char".into()))?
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

    pub fn protect_v2(data: &[u8]) -> Result<String, XoError> {
        let len = u32::try_from(data.len())
            .map_err(|_| XoError::MitmCaError("CA key exceeds u32 length".into()))?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: data.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: CA_APP_ENTROPY.len() as u32,
            pbData: CA_APP_ENTROPY.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `in_blob` and `entropy_blob` are valid readable slices; `out_blob.pbData`
        // is LocalAlloc-owned and immediately copied + freed via `LocalFree`.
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
            return Err(XoError::MitmCaError("CryptProtectData for CA key failed".into()));
        }
        let ct = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let copied = slice.to_vec();
            let _ = LocalFree(out_blob.pbData.cast());
            copied
        };
        Ok(b64_encode(&ct))
    }

    pub fn unprotect_v2(b64: &str) -> Result<Vec<u8>, XoError> {
        let ct = b64_decode(b64)?;
        let len = u32::try_from(ct.len())
            .map_err(|_| XoError::MitmCaError("DPAPI ciphertext exceeds u32 length".into()))?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: ct.as_ptr().cast_mut(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: CA_APP_ENTROPY.len() as u32,
            pbData: CA_APP_ENTROPY.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `in_blob` and `entropy_blob` are valid readable slices; decrypted output
        // is copied out, zeroized in-place before `LocalFree`, and returned.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(XoError::MitmCaError("CryptUnprotectData for CA key failed".into()));
        }
        let pt = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let copied = slice.to_vec();
            for b in slice.iter_mut() {
                *b = 0;
            }
            let _ = LocalFree(out_blob.pbData.cast());
            copied
        };
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_ca_private_dir_roundtrip_protects_key_on_windows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca = XoRootCa::generate().expect("generate ca");
        ca.save_to_private_dir(dir.path()).expect("save ca");

        let raw_disk = std::fs::read_to_string(dir.path().join("xo-root-ca.key.pem")).expect("read");
        #[cfg(windows)]
        {
            assert!(raw_disk.starts_with(CA_KEY_DPAPI_V2_PREFIX));
            assert!(!raw_disk.contains("BEGIN PRIVATE KEY"));
        }

        let loaded = XoRootCa::load_from_private_dir(dir.path()).expect("load ca");
        assert_eq!(loaded.sha256_fingerprint_hex(), ca.sha256_fingerprint_hex());
    }
}
