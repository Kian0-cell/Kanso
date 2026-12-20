//! HTTP/1.1 forward proxy & `CONNECT` tunnel inbound handler.
//!
//! Enforces a 64 KiB header read ceiling and strips hop-by-hop headers
//! (`Proxy-Connection`, `Proxy-Authorization`) on plain HTTP requests.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xo_core::XoError;

use crate::addr::XoTargetAddr;

/// Maximum allowed HTTP proxy request header size (64 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Result of parsing an inbound HTTP proxy request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XoHttpInboundResult {
    /// `CONNECT host:port HTTP/1.1` tunnel (leftover bytes follow `200 Connection Established`).
    Connect {
        /// Destination target.
        target: XoTargetAddr,
        /// Any buffered bytes received after `\r\n\r\n`.
        leftover: Vec<u8>,
    },
    /// Plain HTTP/1.1 proxy request rewritten with relative path and initial bytes ready to forward.
    PlainHttp {
        /// Destination target extracted from absolute URI or `Host` header.
        target: XoTargetAddr,
        /// Rewritten HTTP request bytes (headers + any body bytes already read).
        rewritten_request: Vec<u8>,
    },
}

/// Read and parse an inbound HTTP proxy request header.
pub async fn accept_http<S>(stream: &mut S) -> Result<XoHttpInboundResult, XoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(XoError::TransportError("HTTP proxy header exceeds 64 KiB".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(XoError::TransportError("EOF reading HTTP proxy header".into()));
        }
        let slice = tmp
            .get(..n)
            .ok_or_else(|| XoError::TransportError("HTTP read overflow".into()))?;
        buf.extend_from_slice(slice);
    };

    let head_bytes = buf
        .get(..header_end)
        .ok_or_else(|| XoError::TransportError("HTTP head slice overflow".into()))?;
    let leftover = buf.get(header_end + 4..).unwrap_or(&[]).to_vec();
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| XoError::TransportError("HTTP proxy header not UTF-8".into()))?;

    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| XoError::TransportError("empty HTTP request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| XoError::TransportError("HTTP missing method".into()))?;
    let uri = parts
        .next()
        .ok_or_else(|| XoError::TransportError("HTTP missing target URI".into()))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority(uri, 443)?;
        return Ok(XoHttpInboundResult::Connect { target, leftover });
    }

    // Rewrite absolute URI (`http://host[:port]/path`) to origin-form (`/path`).
    let (uri_target, rel_path) = if let Some(after_scheme) = uri.strip_prefix("http://") {
        match after_scheme.find('/') {
            Some(idx) => {
                let auth = after_scheme.get(..idx).unwrap_or(after_scheme);
                let path = after_scheme.get(idx..).unwrap_or("/");
                (Some(parse_authority(auth, 80)?), path)
            }
            None => (Some(parse_authority(after_scheme, 80)?), "/"),
        }
    } else {
        (None, uri)
    };

    let mut host_header: Option<String> = None;
    let mut rebuilt = format!("{method} {rel_path} {version}\r\n");
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if lower == "proxy-connection" || lower == "proxy-authorization" {
                continue;
            }
            if lower == "host" {
                host_header = Some(val.trim().to_owned());
            }
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("\r\n");

    let target = match uri_target {
        Some(t) => t,
        None => {
            let h = host_header
                .ok_or_else(|| XoError::TransportError("HTTP proxy request missing Host".into()))?;
            parse_authority(&h, 80)?
        }
    };

    let mut rewritten_request = rebuilt.into_bytes();
    rewritten_request.extend_from_slice(&leftover);

    Ok(XoHttpInboundResult::PlainHttp {
        target,
        rewritten_request,
    })
}

/// Reply `200 Connection Established` to a `CONNECT` client.
pub async fn send_http_connect_ok<S: AsyncWrite + Unpin>(stream: &mut S) -> Result<(), XoError> {
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    stream.flush().await?;
    Ok(())
}

/// Parse `host:port` or `[ipv6]:port` with default port fallback.
fn parse_authority(raw: &str, default_port: u16) -> Result<XoTargetAddr, XoError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(XoError::TransportError(format!("unclosed IPv6 authority: {trimmed}")));
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| XoError::TransportError(format!("invalid port in {trimmed}")))?
        } else {
            default_port
        };
        return Ok(XoTargetAddr::from_host_port(host, port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return Ok(XoTargetAddr::from_host_port(host, port));
    }
    Ok(XoTargetAddr::from_host_port(trimmed, default_port))
}
