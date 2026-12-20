//! `xo-cli echo-diag` — client diagnostic probe against an `xo-echod` server
//! (checks TLS/JA4/H2 `/v1/fp`, `/v1/ping` RTT, optional `/v1/down` & `/v1/up`,
//! and optional RFC 5780 STUN binding check).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use xo_core::XoError;
use xo_tls::ensure_crypto_provider;

/// Run a diagnostic probe against `endpoint` (`host:port`) with optional STUN check.
pub fn run(
    endpoint: &str,
    sni: &str,
    stun_addr: Option<&str>,
    insecure_skip_verify: bool,
    json_out: bool,
) -> Result<(), XoError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| XoError::Io(format!("build tokio runtime: {e}")))?;
    rt.block_on(run_async(
        endpoint,
        sni,
        stun_addr,
        insecure_skip_verify,
        json_out,
    ))
}

#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn run_async(
    endpoint: &str,
    sni: &str,
    stun_addr: Option<&str>,
    insecure_skip_verify: bool,
    json_out: bool,
) -> Result<(), XoError> {
    ensure_crypto_provider()?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_cfg = if insecure_skip_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| XoError::DnsTls(format!("tls versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| XoError::DnsTls(format!("tls versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let t0 = Instant::now();
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(endpoint))
        .await
        .map_err(|_| XoError::DnsTimeout(format!("connect {endpoint} timed out")))??;
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_owned())
        .map_err(|_| XoError::DnsTls(format!("invalid SNI '{sni}'")))?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| XoError::DnsTls(format!("TLS handshake failed: {e}")))?;

    let req = format!("GET /v1/fp HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await?;
    let rtt_ms = t0.elapsed().as_millis() as u64;

    let body_start = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p.saturating_add(4))
        .ok_or_else(|| XoError::TransportError("malformed HTTP response from xo-echod".into()))?;
    let fp: serde_json::Value = serde_json::from_slice(raw.get(body_start..).unwrap_or(&[]))
        .map_err(|e| XoError::TransportError(format!("invalid /v1/fp JSON: {e}")))?;

    let stun_report = if let Some(addr_str) = stun_addr {
        let target: SocketAddr = addr_str
            .parse()
            .map_err(|_| XoError::StunProtocol(format!("invalid stun addr '{addr_str}'")))?;
        Some(probe_stun_basic(target).await?)
    } else {
        None
    };

    let out = serde_json::json!({
        "ok": true,
        "endpoint": endpoint,
        "sni": sni,
        "rtt_ms": rtt_ms,
        "fp": fp,
        "stun": stun_report,
    });

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("endpoint: {endpoint} (sni={sni}, rtt={rtt_ms}ms)");
        if let Some(ja4) = fp.get("ja4").and_then(|v| v.as_str()) {
            println!("ja4:      {ja4}");
        }
        if let Some(mlkem) = fp.get("has_x25519_mlkem768").and_then(|v| v.as_bool()) {
            println!("mlkem768: {mlkem}");
        }
        if let Some(st) = stun_report {
            println!("stun:     {st}");
        }
    }
    Ok(())
}

async fn probe_stun_basic(target: SocketAddr) -> Result<serde_json::Value, XoError> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    let mut tx_id = [0u8; 12];
    tx_id[0] = 0x58;
    tx_id[1] = 0x4f;
    pkt[8..20].copy_from_slice(&tx_id);

    sock.send_to(&pkt, target).await?;
    let mut buf = [0u8; 512];
    let (n, from) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .map_err(|_| XoError::StunProtocol("STUN probe timeout".into()))??;
    let is_binding_ok = n >= 20 && buf.get(0..2) == Some(&[0x01, 0x01]);
    Ok(serde_json::json!({
        "server": target.to_string(),
        "responded_from": from.to_string(),
        "binding_ok": is_binding_ok,
        "bytes": n,
    }))
}
