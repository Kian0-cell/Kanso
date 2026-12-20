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

    /// Persist `(cert_pem, key_pem)` inside the caller's private directory (Unix `0o600`).
    pub fn save_to_private_dir(&self, dir: &std::path::Path) -> Result<(), XoError> {
        use std::io::Write;
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("xo-root-ca.pem");
        let key_path = dir.join("xo-root-ca.key.pem");
        std::fs::write(&cert_path, self.cert_pem.as_bytes())?;
        let mut key_file = std::fs::File::create(&key_path)?;
        key_file.write_all(self.key_pem.as_bytes())?;
        key_file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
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
