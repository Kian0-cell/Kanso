//! HTTP / HTTPS CONNECT outbound supporting optional Basic authentication,
//! orthogonal `XoSecurity` wrapping (plain HTTP on private/loopback hosts or TLS),
//! strict CRLF injection rejection, and bounded header parsing.

use std::sync::Arc;

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{
    XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay,
};

/// Maximum HTTP CONNECT response header bytes accepted (`16 KiB`).
const MAX_CONNECT_RESP_BYTES: usize = 16 * 1024;

/// HTTP/HTTPS proxy client outbound using `CONNECT host:port HTTP/1.1`.
pub struct XoHttpOutbound {
    label: String,
    endpoint: XoEndpoint,
    username: Option<String>,
    password: Option<String>,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
}

impl XoHttpOutbound {
    /// Create a new HTTP/HTTPS CONNECT outbound connector.
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        username: Option<String>,
        password: Option<String>,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Self {
        Self {
            label: label.into(),
            endpoint,
            username,
            password,
            transport,
            security,
        }
    }

    fn format_authority(target: &XoTargetAddr) -> Result<String, XoError> {
        let host = target.host_string();
        if host.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(XoError::InvalidConfig(
                "HTTP CONNECT target host contains forbidden control characters".into(),
            ));
        }
        let port = target.port();
        if host.contains(':') && !host.starts_with('[') {
            Ok(format!("[{host}]:{port}"))
        } else {
            Ok(format!("{host}:{port}"))
        }
    }

    fn build_request(&self, target: &XoTargetAddr) -> Result<Vec<u8>, XoError> {
        let authority = Self::format_authority(target)?;
        let mut req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
        );
        if self.username.is_some() || self.password.is_some() {
            let u = self.username.as_deref().unwrap_or("");
            let p = self.password.as_deref().unwrap_or("");
            if u.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
                || p.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err(XoError::InvalidConfig(
                    "HTTP proxy credentials contain forbidden control characters".into(),
                ));
            }
            let raw = format!("{u}:{p}");
            let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
            req.push_str("Proxy-Authorization: Basic ");
            req.push_str(&encoded);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        Ok(req.into_bytes())
    }

    async fn read_connect_response(stream: &mut Box<dyn XoStream>) -> Result<(), XoError> {
        let mut buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            if buf.len() >= MAX_CONNECT_RESP_BYTES {
                return Err(XoError::TransportError(
                    "HTTP CONNECT response header exceeded 16 KiB limit".into(),
                ));
            }
            stream.read_exact(&mut byte).await?;
            buf.push(byte[0]);
            let len = buf.len();
            if len >= 4 && buf.get(len - 4..len) == Some(b"\r\n\r\n") {
                break;
            }
        }
        let header_str = std::str::from_utf8(&buf).map_err(|_| {
            XoError::TransportError("HTTP CONNECT response is not valid UTF-8".into())
        })?;
        let status_line = header_str.lines().next().ok_or_else(|| {
            XoError::TransportError("HTTP CONNECT response missing status line".into())
        })?;
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        let code_str = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(XoError::TransportError(
                "HTTP CONNECT response version mismatch".into(),
            ));
        }
        let status: u16 = code_str.parse().map_err(|_| {
            XoError::TransportError("HTTP CONNECT response has invalid status code".into())
        })?;
        match status {
            200..=299 => Ok(()),
            407 => Err(XoError::ProxyAuthFailed(
                "HTTP proxy authentication required (407)".into(),
            )),
            other => Err(XoError::TransportError(format!(
                "HTTP CONNECT rejected with status {other}"
            ))),
        }
    }
}

impl XoOutbound for XoHttpOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let req = self.build_request(&target)?;
            let raw = self.transport.dial(&self.endpoint, ctx).await?;
            let secured = self.security.wrap(raw, &self.endpoint.host).await?;
            let mut stream = secured.stream;
            stream.write_all(&req).await?;
            stream.flush().await?;
            Self::read_connect_response(&mut stream).await?;
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async {
            Err(XoError::InvalidConfig(
                "HTTP CONNECT proxy outbound does not support UDP relay".into(),
            ))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::security::XoPlainSecurity;
    use crate::transport::XoTcpTransport;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn http_connect_basic_auth_echo_and_rejections() {
        // 1) Local mock HTTP CONNECT proxy enforcing Basic auth and echoing payload.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"alice:s3cr3t")
        );
        let auth_clone = expected_auth.clone();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (sock, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(sock);
                let mut line = String::new();
                let mut got_auth: Option<String> = None;
                let mut req_line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).await.unwrap();
                    if n == 0 || line == "\r\n" {
                        break;
                    }
                    if req_line.is_empty() {
                        req_line = line.trim().to_owned();
                    } else if let Some(rest) = line.strip_prefix("Proxy-Authorization:") {
                        got_auth = Some(rest.trim().to_owned());
                    }
                }
                let mut sock = reader.into_inner();
                if got_auth.as_deref() != Some(auth_clone.as_str()) {
                    sock.write_all(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
                        .await
                        .unwrap();
                    continue;
                }
                assert!(req_line.starts_with("CONNECT example.com:443 HTTP/1.1"));
                sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let mut echo = [0u8; 4];
                sock.read_exact(&mut echo).await.unwrap();
                sock.write_all(&echo).await.unwrap();
            }
        });

        let make_ctx = || XoDialContext {
            target: XoTargetAddr::Domain("example.com".into(), 443),
            inbound_source: "127.0.0.1:12345".parse().unwrap(),
            network: crate::traits::XoNetwork::Tcp,
            sniffed_domain: None,
            cancel: tokio_util::sync::CancellationToken::new(),
            timing: crate::traits::XoStageTiming::default(),
        };

        let endpoint = XoEndpoint::new("127.0.0.1", addr.port());
        let ok_out = XoHttpOutbound::new(
            "http-ok",
            endpoint.clone(),
            Some("alice".into()),
            Some("s3cr3t".into()),
            Arc::new(XoTcpTransport::default()),
            Arc::new(XoPlainSecurity),
        );
        let mut ctx = make_ctx();
        let mut st = ok_out.dial_tcp(&mut ctx).await.unwrap();
        st.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        st.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping");

        // Wrong password returns ProxyAuthFailed (407).
        let bad_out = XoHttpOutbound::new(
            "http-bad",
            endpoint.clone(),
            Some("alice".into()),
            Some("wrong".into()),
            Arc::new(XoTcpTransport::default()),
            Arc::new(XoPlainSecurity),
        );
        let mut ctx2 = make_ctx();
        let err = bad_out.dial_tcp(&mut ctx2).await.err().unwrap();
        assert_eq!(err.code(), "XO_PROXY_AUTH_FAILED");

        // CRLF injection in credentials is rejected before dialing.
        let crlf_out = XoHttpOutbound::new(
            "http-crlf",
            endpoint,
            Some("alice\r\nX-Injected: 1".into()),
            Some("pw".into()),
            Arc::new(XoTcpTransport::default()),
            Arc::new(XoPlainSecurity),
        );
        let mut ctx3 = make_ctx();
        let crlf_err = crlf_out.dial_tcp(&mut ctx3).await.err().unwrap();
        assert_eq!(crlf_err.code(), "XO_INVALID_CONFIG");

        server.await.unwrap();
    }
}
