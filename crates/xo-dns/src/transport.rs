//! DNS transport implementations: UDP/53, DoT (RFC 7858), and DoH (RFC 8484).
//!
//! Strictly uses `rustls` + `aws-lc-rs` (explicitly installs `aws_lc_rs::default_provider()`,
//! zero `ring` dependency).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use url::Url;
use xo_core::XoError;

use crate::config::{XoBootstrapIp, XoUpstreamSpec};
use crate::wire::{XoDnsMessage, XoQueryType, decode_response, encode_query};

static TLS_CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();

fn get_tls_connector() -> Result<TlsConnector, XoError> {
    let res = TLS_CONNECTOR.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol versions: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    });
    match res {
        Ok(conn) => Ok(conn.clone()),
        Err(msg) => Err(XoError::DnsTls(msg.clone())),
    }
}

/// Stateless DNS transport executor supporting UDP/53, DoT, DoH, and pure-IP Bootstrap.
#[derive(Debug, Clone)]
pub struct XoDnsTransport {
    bootstrap: Vec<XoBootstrapIp>,
    timeout: Duration,
}

impl XoDnsTransport {
    /// Construct a transport with validated pure-IP bootstrap servers and timeout.
    #[must_use]
    pub fn new(bootstrap: Vec<XoBootstrapIp>, timeout: Duration) -> Self {
        Self { bootstrap, timeout }
    }

    /// Execute a query against the specified upstream specification.
    pub async fn query(
        &self,
        upstream: &XoUpstreamSpec,
        domain: &str,
        qtype: XoQueryType,
    ) -> Result<XoDnsMessage, XoError> {
        let tx_id = generate_tx_id(domain);
        let wire = encode_query(tx_id, domain, qtype)?;
        match upstream {
            XoUpstreamSpec::Udp { addr } => self.query_udp(*addr, &wire, tx_id).await,
            XoUpstreamSpec::Dot { host, port } => {
                let ip = self.resolve_bootstrap_ip(host).await?;
                self.query_dot(SocketAddr::new(ip, *port), host, &wire, tx_id)
                    .await
            }
            XoUpstreamSpec::Doh { url } => self.query_doh(url, &wire, tx_id).await,
        }
    }

    async fn resolve_bootstrap_ip(&self, host: &str) -> Result<IpAddr, XoError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        let tx_id = generate_tx_id(host);
        let wire = encode_query(tx_id, host, XoQueryType::A)?;
        let mut last_err = XoError::DnsNoRecord(format!("no bootstrap servers for {host}"));
        for b in &self.bootstrap {
            match self.query_udp(b.0, &wire, tx_id).await {
                Ok(msg) => {
                    if let Some(first) = msg.answers.first() {
                        return Ok(first.ip);
                    }
                    last_err = XoError::DnsNoRecord(host.to_owned());
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Execute raw RFC 1035 UDP/53 query.
    pub async fn query_udp(
        &self,
        server: SocketAddr,
        query: &[u8],
        expected_tx_id: u16,
    ) -> Result<XoDnsMessage, XoError> {
        let bind_addr: SocketAddr = if server.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(server).await?;
        sock.send(query).await?;

        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(self.timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| XoError::DnsTimeout(format!("udp://{server}")))??;
        let slice = buf
            .get(..n)
            .ok_or_else(|| XoError::DnsProtocol("udp recv overflow".into()))?;
        decode_response(slice, Some(expected_tx_id))
    }

    /// Execute DNS-over-TLS query (2-byte big-endian length prefix per RFC 7858).
    async fn query_dot(
        &self,
        server: SocketAddr,
        sni_host: &str,
        query: &[u8],
        expected_tx_id: u16,
    ) -> Result<XoDnsMessage, XoError> {
        let connector = get_tls_connector()?;
        let server_name = ServerName::try_from(sni_host.to_owned())
            .map_err(|e| XoError::DnsTls(format!("invalid SNI '{sni_host}': {e}")))?;

        let fut = async {
            let tcp = TcpStream::connect(server).await?;
            let _ = tcp.set_nodelay(true);
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| XoError::DnsTls(format!("dot handshake: {e}")))?;
            let len_prefix = (query.len() as u16).to_be_bytes();
            tls.write_all(&len_prefix).await?;
            tls.write_all(query).await?;
            tls.flush().await?;

            let mut resp_len_buf = [0u8; 2];
            tls.read_exact(&mut resp_len_buf).await?;
            let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
            if resp_len == 0 || resp_len > 65535 {
                return Err(XoError::DnsProtocol("invalid dot response length".into()));
            }
            let mut resp = vec![0u8; resp_len];
            tls.read_exact(&mut resp).await?;
            decode_response(&resp, Some(expected_tx_id))
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| XoError::DnsTimeout(format!("tls://{sni_host}")))?
    }

    /// Execute DNS-over-HTTPS (RFC 8484 HTTP/1.1 `POST application/dns-message`).
    async fn query_doh(
        &self,
        raw_url: &str,
        query: &[u8],
        expected_tx_id: u16,
    ) -> Result<XoDnsMessage, XoError> {
        let url = Url::parse(raw_url)
            .map_err(|e| XoError::DnsProtocol(format!("invalid doh url: {e}")))?;
        let host = url
            .host_str()
            .ok_or_else(|| XoError::DnsProtocol("doh url missing host".into()))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = url.port().unwrap_or(443);
        let path = if let Some(q) = url.query() {
            format!("{}?{q}", url.path())
        } else {
            url.path().to_owned()
        };

        let ip = self.resolve_bootstrap_ip(&host).await?;
        let connector = get_tls_connector()?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| XoError::DnsTls(format!("invalid DoH SNI '{host}': {e}")))?;

        let fut = async {
            let tcp = TcpStream::connect(SocketAddr::new(ip, port)).await?;
            let _ = tcp.set_nodelay(true);
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| XoError::DnsTls(format!("doh handshake: {e}")))?;

            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                query.len()
            );
            tls.write_all(req.as_bytes()).await?;
            tls.write_all(query).await?;
            tls.flush().await?;

            let mut raw_resp = Vec::with_capacity(1024);
            tls.read_to_end(&mut raw_resp).await?;
            let body = extract_http_body(&raw_resp)?;
            decode_response(&body, Some(expected_tx_id))
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| XoError::DnsTimeout(raw_url.to_owned()))?
    }
}

fn extract_http_body(resp: &[u8]) -> Result<Vec<u8>, XoError> {
    let sep = b"\r\n\r\n";
    let pos = resp
        .windows(sep.len())
        .position(|w| w == sep)
        .ok_or_else(|| XoError::DnsProtocol("doh response missing HTTP header end".into()))?;
    let head = std::str::from_utf8(resp.get(..pos).unwrap_or(&[]))
        .map_err(|_| XoError::DnsProtocol("doh header not UTF-8".into()))?;
    let status_ok = head
        .lines()
        .next()
        .is_some_and(|l| l.contains(" 200 "));
    if !status_ok {
        return Err(XoError::DnsProtocol(format!(
            "doh returned non-200 status: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    let body = resp.get(pos + 4..).unwrap_or(&[]);
    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        decode_chunked_body(body)
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked_body(input: &[u8]) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::new();
    let mut rest = input;
    loop {
        let pos = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| XoError::DnsProtocol("malformed chunked DoH body".into()))?;
        let size_line = std::str::from_utf8(rest.get(..pos).unwrap_or(&[]))
            .map_err(|_| XoError::DnsProtocol("chunk size not UTF-8".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| XoError::DnsProtocol("invalid chunk size hex".into()))?;
        if size == 0 {
            break;
        }
        let data_start = pos
            .checked_add(2)
            .ok_or_else(|| XoError::DnsProtocol("chunk offset overflow".into()))?;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| XoError::DnsProtocol("chunk end overflow".into()))?;
        let chunk = rest
            .get(data_start..data_end)
            .ok_or_else(|| XoError::DnsProtocol("truncated chunk data".into()))?;
        out.extend_from_slice(chunk);
        rest = rest.get(data_end.saturating_add(2)..).unwrap_or(&[]);
    }
    Ok(out)
}

fn generate_tx_id(domain: &str) -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut hash = nanos as u16;
    for b in domain.bytes() {
        hash = hash.wrapping_mul(31).wrapping_add(u16::from(b));
    }
    hash
}
