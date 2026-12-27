//! Hysteria2 outbound built on `quinn 0.11.12` (`aws-lc-rs`, zero `ring`),
//! HTTP/3 `/auth` header construction/parsing (`233`), port hopping range parsing,
//! Salamander obfuscation, and rate-limited Brutal congestion control.

pub mod brutal;
pub mod client;
pub mod obfs;
pub mod protocol;

use std::sync::Arc;

use quinn::ClientConfig;
use quinn::crypto::rustls::QuicClientConfig;
use xo_core::XoError;
use xo_tls::ensure_crypto_provider;

pub use brutal::{POLITE_DEFAULT_CAP_BPS, XoBrutalControllerFactory, negotiate_brutal_bps};
pub use client::{XoHysteria2Outbound, decode_h3_response_headers, encode_h3_auth_headers};
pub use obfs::{XoSalamanderObfs, gecko_split_long_header};
pub use protocol::{
    HY2_TCP_REQ_ID, XoHy2UdpMessage, XoHy2UdpReassembler, decode_quic_varint, decode_tcp_response,
    decode_udp_message, encode_quic_varint, encode_tcp_request, fragment_udp_message,
};

/// Hysteria2 HTTP/3 `/auth` negotiated response metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoHy2AuthResponse {
    /// Expected HTTP/3 status code (`233` = authenticated).
    pub status: u16,
    /// Whether UDP forwarding is permitted by the server.
    pub udp_enabled: bool,
    /// Server-advertised max RX rate header (`"auto"` or integer bytes/sec).
    pub cc_rx: Option<String>,
}

/// Build the HTTP/3 `POST /auth` request headers for Hysteria2.
pub fn build_hy2_auth_request(auth: &str, client_cc_rx: u64) -> Result<http::Request<()>, XoError> {
    let mut pad_len_byte = [0u8; 1];
    getrandom::fill(&mut pad_len_byte)
        .map_err(|e| XoError::TransportError(format!("hy2 auth pad csprng: {e}")))?;
    let pad_len = 64usize + (pad_len_byte[0] as usize);
    let padding = "x".repeat(pad_len);

    http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", auth)
        .header("Hysteria-CC-RX", client_cc_rx.to_string())
        .header("Hysteria-Padding", padding)
        .body(())
        .map_err(|e| XoError::TransportError(format!("hy2 auth request build: {e}")))
}

/// Parse a Hysteria2 `/auth` HTTP/3 response (`status == 233`).
pub fn parse_hy2_auth_response(status: u16, udp_hdr: Option<&str>, cc_rx_hdr: Option<&str>) -> Result<XoHy2AuthResponse, XoError> {
    if status != 233 {
        return Err(XoError::ProxyAuthFailed(format!(
            "Hysteria2 /auth expected status 233, got {status}"
        )));
    }
    let udp_enabled = udp_hdr.is_none_or(|v| v.trim().eq_ignore_ascii_case("true"));
    Ok(XoHy2AuthResponse {
        status,
        udp_enabled,
        cc_rx: cc_rx_hdr.map(|s| s.trim().to_owned()),
    })
}

/// Build a `quinn::ClientConfig` strictly bound to `aws-lc-rs`, cached WebPKI
/// roots, TLS 1.3 session resumption + 0-RTT, MTU discovery, and optional Brutal CC.
pub fn build_hy2_quic_config(
    alpn: &[String],
    skip_cert_verify: bool,
    brutal_bps: Option<u64>,
) -> Result<ClientConfig, XoError> {
    let provider = ensure_crypto_provider()?;
    let root_store = xo_tls::shared_root_store();

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| XoError::DnsTls(format!("quinn rustls TLS1.3 init: {e}")))?;

    let mut tls_cfg = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Hy2SkipVerify))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    let session_cap = if cfg!(feature = "ios-low-mem") { 16 } else { 128 };
    tls_cfg.resumption = rustls::client::Resumption::in_memory_sessions(session_cap);
    tls_cfg.enable_early_data = true;
    tls_cfg.alpn_protocols = if alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };

    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| XoError::DnsTls(format!("quinn crypto config: {e}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(XoBrutalControllerFactory::new(brutal_bps)));
    #[cfg(not(feature = "ios-low-mem"))]
    {
        transport.stream_receive_window(quinn::VarInt::from_u32(64 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::from_u32(128 * 1024 * 1024));
        transport.send_window(128 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(8 * 1024 * 1024));
        transport.datagram_send_buffer_size(8 * 1024 * 1024);
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(256));
        transport.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    }
    #[cfg(feature = "ios-low-mem")]
    {
        transport.stream_receive_window(quinn::VarInt::from_u32(2 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::from_u32(4 * 1024 * 1024));
        transport.send_window(4 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(256 * 1024));
        transport.datagram_send_buffer_size(256 * 1024);
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(32));
    }
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(60)) {
        transport.max_idle_timeout(Some(idle));
    }
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

/// Parse a Hysteria2 `mport` port-hopping specification (e.g. `"20000-40000,443"`).
#[must_use]
pub fn parse_port_hop_ranges(spec: &str) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    for seg in spec.split(',') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        if let Some((a, b)) = s.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                out.push((start.min(end), start.max(end)));
            }
        } else if let Ok(p) = s.parse::<u16>() {
            out.push((p, p));
        }
    }
    out
}

#[derive(Debug)]
struct Hy2SkipVerify;

impl rustls::client::danger::ServerCertVerifier for Hy2SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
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
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}
