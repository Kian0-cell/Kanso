//! Standard TLS connector backed by `tokio-rustls` and the global `aws-lc-rs` provider.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::ClientConfig;
use rustls::client::{EchConfig, EchMode, Resumption};
use rustls_pki_types::{EchConfigListBytes, ServerName};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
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
    /// Optional raw ECH config list bytes enabling RFC 9637 Encrypted Client Hello.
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

/// Anti-SNI DPI wrapper that splits the very first TLS `ClientHello` record
/// into randomized 16..=48 byte TCP writes, then passes all subsequent traffic
/// through with zero overhead.
pub struct XoClientHelloFragmentStream<S> {
    inner: S,
    first_hello_done: bool,
    pending_chunk_cap: usize,
}

impl<S> XoClientHelloFragmentStream<S> {
    /// Wrap `inner` to fragment its initial TLS `ClientHello` write.
    #[must_use]
    pub fn new(inner: S) -> Self {
        let mut r = [0u8; 2];
        let _ = getrandom::fill(&mut r);
        let cap = 16usize.saturating_add((u16::from_le_bytes(r) as usize) % 33);
        Self {
            inner,
            first_hello_done: false,
            pending_chunk_cap: cap,
        }
    }

    /// Unwrap the inner transport stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XoClientHelloFragmentStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XoClientHelloFragmentStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.first_hello_done && buf.len() > 5 && buf.first() == Some(&0x16) {
            let split_at = self.pending_chunk_cap.min(buf.len());
            let slice = buf.get(..split_at).unwrap_or(buf);
            let res = Pin::new(&mut self.inner).poll_write(cx, slice);
            if let Poll::Ready(Ok(n)) = res
                && n >= buf.len()
            {
                self.first_hello_done = true;
            } else if let Poll::Ready(Ok(_)) = res {
                // Randomize next fragment length while still inside the first ClientHello.
                let mut r = [0u8; 1];
                let _ = getrandom::fill(&mut r);
                self.pending_chunk_cap = 16usize.saturating_add((r[0] as usize) % 33);
            }
            return res;
        }
        self.first_hello_done = true;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Build a `rustls::ClientConfig` strictly using `aws-lc-rs` (zero `ring`),
/// with PQ `X25519MLKEM768` preferred, TLS 1.3 session resumption + 0-RTT
/// early data, and real RFC 9637 ECH when `opts.ech_config` is provided.
pub fn build_client_config(opts: &XoTlsConnectOptions) -> Result<Arc<ClientConfig>, XoError> {
    let provider = ensure_crypto_provider()?;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let base_builder = ClientConfig::builder_with_provider(provider);
    let versioned = if let Some(ech_bytes) = &opts.ech_config
        && !ech_bytes.is_empty()
    {
        let ech_list = EchConfigListBytes::from(ech_bytes.as_slice());
        let ech_cfg = EchConfig::new(
            ech_list,
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .map_err(|e| XoError::DnsTls(format!("invalid ECH config list: {e}")))?;
        base_builder
            .with_ech(EchMode::Enable(ech_cfg))
            .map_err(|e| XoError::DnsTls(format!("rustls ECH setup: {e}")))?
    } else {
        base_builder
            .with_safe_default_protocol_versions()
            .map_err(|e| XoError::DnsTls(format!("rustls versions: {e}")))?
    };

    let mut config = if opts.skip_cert_verify {
        versioned
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth()
    } else {
        versioned
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    // Enable TLS 1.3 session resumption + 0-RTT early data for faster repeat handshakes.
    let session_cap = if cfg!(feature = "ios-low-mem") { 32 } else { 256 };
    config.resumption = Resumption::in_memory_sessions(session_cap);
    config.enable_early_data = true;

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

/// Perform a TLS client handshake with initial ClientHello TCP fragmentation
/// to evade stateless/SNI-based DPI middleboxes.
pub async fn connect_tls_fragmented<S>(
    stream: S,
    opts: &XoTlsConnectOptions,
) -> Result<XoStandardTlsStream<XoClientHelloFragmentStream<S>>, XoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_tls(XoClientHelloFragmentStream::new(stream), opts).await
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
