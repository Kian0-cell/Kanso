//! Windows CryptoAPI `ROOT` store integration for `Xo Root CA` (import, check, remove).
//!
//! Uses `CURRENT_USER\ROOT` by default to avoid requiring elevation; all handles
//! are wrapped in RAII guards with explicit `// SAFETY:` proofs.

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_QUERY_ENCODING_TYPE, CERT_STORE_ADD_REPLACE_EXISTING,
        CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER,
        CertAddEncodedCertificateToStore, CertCloseStore, CertDeleteCertificateFromStore,
        CertEnumCertificatesInStore, CertFreeCertificateContext, CertOpenStore,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use xo_core::XoError;

    struct CertStoreGuard(*mut c_void);

    impl Drop for CertStoreGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by a successful `CertOpenStore` call and
                // is closed exactly once when this guard drops.
                unsafe {
                    let _ = CertCloseStore(self.0, 0);
                }
            }
        }
    }

    fn open_current_user_root() -> Result<CertStoreGuard, XoError> {
        let store_name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        // SAFETY: `store_name` is a valid NUL-terminated UTF-16 string and outlives the call.
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG,
                store_name.as_ptr().cast::<c_void>(),
            )
        };
        if handle.is_null() {
            return Err(XoError::MitmTrustError("CertOpenStore(ROOT) failed".into()));
        }
        Ok(CertStoreGuard(handle))
    }

    /// Install a public DER-encoded `Xo Root CA` certificate into `CURRENT_USER\ROOT`.
    pub fn install_root_ca_der(cert_der: &[u8]) -> Result<(), XoError> {
        let store = open_current_user_root()?;
        let encoding: CERT_QUERY_ENCODING_TYPE = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        // SAFETY: `store.0` is a valid store handle; `cert_der` slice is valid for `cert_der.len()` bytes.
        let ok = unsafe {
            CertAddEncodedCertificateToStore(
                store.0,
                encoding,
                cert_der.as_ptr(),
                cert_der.len() as u32,
                CERT_STORE_ADD_REPLACE_EXISTING,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(XoError::MitmTrustError(
                "CertAddEncodedCertificateToStore failed".into(),
            ));
        }
        Ok(())
    }

    /// Check whether a DER certificate is currently present in `CURRENT_USER\ROOT`.
    pub fn is_root_ca_installed(cert_der: &[u8]) -> Result<bool, XoError> {
        let store = open_current_user_root()?;
        let mut prev: *const CERT_CONTEXT = ptr::null();
        loop {
            // SAFETY: `store.0` is valid and `prev` is either null or the previous returned context.
            let ctx = unsafe { CertEnumCertificatesInStore(store.0, prev) };
            if ctx.is_null() {
                return Ok(false);
            }
            // SAFETY: `ctx` is non-null and its encoded buffer is valid for `cbCertEncoded` bytes.
            let matched = unsafe {
                let encoded =
                    std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize);
                encoded == cert_der
            };
            if matched {
                // SAFETY: Free the matched context before returning.
                unsafe {
                    let _ = CertFreeCertificateContext(ctx);
                }
                return Ok(true);
            }
            prev = ctx;
        }
    }

    /// Remove all matching DER certificates from `CURRENT_USER\ROOT`.
    pub fn remove_root_ca_der(cert_der: &[u8]) -> Result<usize, XoError> {
        let store = open_current_user_root()?;
        let mut removed = 0usize;
        let mut prev: *const CERT_CONTEXT = ptr::null();
        loop {
            // SAFETY: `store.0` is valid and `prev` is either null or prior unfreed context.
            let ctx = unsafe { CertEnumCertificatesInStore(store.0, prev) };
            if ctx.is_null() {
                return Ok(removed);
            }
            // SAFETY: Read encoded DER bytes from valid `CERT_CONTEXT`.
            let matched = unsafe {
                let encoded =
                    std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize);
                encoded == cert_der
            };
            if matched {
                // SAFETY: `CertDeleteCertificateFromStore` takes ownership and frees `ctx`.
                let ok = unsafe { CertDeleteCertificateFromStore(ctx) };
                if ok != 0 {
                    removed += 1;
                }
                prev = ptr::null();
            } else {
                prev = ctx;
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{install_root_ca_der, is_root_ca_installed, remove_root_ca_der};

#[cfg(not(windows))]
pub fn install_root_ca_der(_cert_der: &[u8]) -> Result<(), xo_core::XoError> {
    Err(xo_core::XoError::MitmTrustError(
        "Windows CryptoAPI ROOT store unavailable on this platform".into(),
    ))
}

#[cfg(not(windows))]
pub fn is_root_ca_installed(_cert_der: &[u8]) -> Result<bool, xo_core::XoError> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn remove_root_ca_der(_cert_der: &[u8]) -> Result<usize, xo_core::XoError> {
    Ok(0)
}
