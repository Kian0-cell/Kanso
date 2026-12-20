//! Standard TLS connector backed by `tokio-rustls` and the global `aws-lc-rs` provider.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls_pki_types::{EchConfigListBytes, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use xo_core::XoError;

use crate::profile::XoTlsProfile;
use crate::provider::ensure_crypto_provider;

/// Options for configuring a standard TLS connection.
#[derive(Debug, Clone)]
pub struct XoTlsConnectOptions {
    /// Target SNI hostname.
    pub sni: String,
    /// ALPN preference list.
    pub alpn: Vec<String>,
    /// Data-driven browser profile metadata.
    pub profile: XoTlsProfile,
    /// Explicit opt-in certificate verification bypass (default `false`).
    pub skip_cert_verify: bool,
    /// Optional raw ECH config list bytes reserved for dynamic ECH support.
    pub ech_config: Option<Vec<u8>>,
}

/// Result of a standard TLS handshake carrying negotiated protocol metadata.
pub struct XoStandardTlsStream<S> {
    /// Encrypted TLS stream.
    pub stream: TlsStream<S>,
    /// Negotiated ALPN protocol string (e.g. `"h2"` or `"http/1.1"`).
    pub alpn: Option<String>,
    /// Whether TLS 1.3 was negotiated.
    pub is_tls13: bool,
}

/// Build a `rustls::ClientConfig` strictly using `aws-lc-rs` (zero `ring`).
pub fn build_client_config(opts: &XoTlsConnectOptions) -> Result<Arc<ClientConfig>, XoError> {
    let provider = ensure_crypto_provider()?;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| XoError::DnsTls(format!("rustls versions: {e}")))?;

    let mut config = if opts.skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    if !opts.alpn.is_empty() {
        config.alpn_protocols = opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    } else if !opts.profile.alpn.is_empty() {
        config.alpn_protocols = opts
            .profile
            .alpn
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
    }

    if let Some(ech_bytes) = &opts.ech_config {
        let _ = EchConfigListBytes::from(ech_bytes.as_slice());
    }

    Ok(Arc::new(config))
}

/// Perform a standard TLS client handshake over any async stream.
pub async fn connect_tls<S>(
    stream: S,
    opts: &XoTlsConnectOptions,
) -> Result<XoStandardTlsStream<S>, XoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let config = build_client_config(opts)?;
    let connector = TlsConnector::from(config);
    let server_name = ServerName::try_from(opts.sni.clone())
        .map_err(|e| XoError::DnsTls(format!("invalid TLS SNI '{}': {e}", opts.sni)))?;
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| XoError::DnsTls(format!("tls handshake failed for '{}': {e}", opts.sni)))?;

    let (_, conn) = tls_stream.get_ref();
    let alpn = conn
        .alpn_protocol()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_owned);
    let is_tls13 = conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);

    Ok(XoStandardTlsStream {
        stream: tls_stream,
        alpn,
        is_tls13,
    })
}

#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}
