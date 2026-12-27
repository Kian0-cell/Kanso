//! Live `quinn 0.11.12` Hysteria2 QUIC outbound (`aws-lc-rs`, zero `ring`).
//!
//! Performs real RFC 9114 HTTP/3 control stream + `POST /auth` (expecting status `233`)
//! using minimal static QPACK (`RFC 9204`), opens bidirectional `0x401` TCP streams,
//! and relays fragmented `UDPMessage` QUIC datagrams safely.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoStream, XoUdpRelay};

use super::brutal::negotiate_brutal_bps;
use super::protocol::{
    XoHy2UdpReassembler, decode_quic_varint, decode_tcp_response, decode_udp_message,
    encode_quic_varint, encode_tcp_request, fragment_udp_message,
};
use super::{build_hy2_auth_request, build_hy2_quic_config, parse_hy2_auth_response, parse_port_hop_ranges};

const H3_STREAM_CONTROL: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const HY2_MAX_TCP_RESP_BYTES: usize = 4096;

/// Live Hysteria2 QUIC outbound connector with connection reuse and port hopping.
pub struct XoHysteria2Outbound {
    label: String,
    endpoint: XoEndpoint,
    auth: String,
    sni: String,
    alpn: Vec<String>,
    skip_cert_verify: bool,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    hop_ranges: Vec<(u16, u16)>,
    conn_slot: Mutex<Option<ActiveHy2Conn>>,
    next_udp_session: std::sync::atomic::AtomicU32,
}

struct ActiveHy2Conn {
    conn: Connection,
    _endpoint: Endpoint,
    _control_send: SendStream,
    udp_enabled: bool,
}

impl XoHysteria2Outbound {
    /// Construct a Hysteria2 outbound.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        auth: String,
        sni: Option<String>,
        alpn: Vec<String>,
        skip_cert_verify: bool,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        ports: Option<&str>,
    ) -> Self {
        let sni_val = sni
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| endpoint.host.clone());
        let hop_ranges = ports.map(parse_port_hop_ranges).unwrap_or_default();
        Self {
            label: label.into(),
            endpoint,
            auth,
            sni: sni_val,
            alpn,
            skip_cert_verify,
            up_mbps,
            down_mbps,
            hop_ranges,
            conn_slot: Mutex::new(None),
            next_udp_session: std::sync::atomic::AtomicU32::new(1),
        }
    }

    fn pick_port(&self) -> u16 {
        if self.hop_ranges.is_empty() {
            return self.endpoint.port;
        }
        let mut r = [0u8; 4];
        if getrandom::fill(&mut r).is_err() {
            return self.endpoint.port;
        }
        let n = u32::from_le_bytes(r) as usize;
        let Some(&(start, end)) = self.hop_ranges.get(n % self.hop_ranges.len()) else {
            return self.endpoint.port;
        };
        let span = (end.saturating_sub(start) as usize).saturating_add(1);
        start.saturating_add((n % span) as u16)
    }

    async fn get_or_connect(&self) -> Result<(Connection, bool), XoError> {
        let mut slot = self.conn_slot.lock().await;
        if let Some(ref active) = *slot
            && active.conn.close_reason().is_none()
        {
            return Ok((active.conn.clone(), active.udp_enabled));
        }

        let target_port = self.pick_port();
        let resolved =
            crate::transport::cached_resolve_endpoint(self.endpoint.host.as_str(), target_port)
                .await?;
        let addr: SocketAddr = resolved.into_iter().next().ok_or_else(|| {
            XoError::TransportError(format!(
                "Hysteria2 DNS resolution returned no address for {}",
                self.endpoint.host
            ))
        })?;

        let bind_addr: SocketAddr = if addr.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        crate::transport::tune_udp_socket(&std_sock);
        let runtime = quinn::default_runtime()
            .ok_or_else(|| XoError::TransportError("Hysteria2 quinn runtime unavailable".into()))?;
        let mut ep = Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, runtime)?;
        let client_cc_rx = self
            .down_mbps
            .map(|m| u64::from(m).saturating_mul(125_000))
            .unwrap_or(0);
        let init_brutal = self
            .up_mbps
            .map(|m| u64::from(m).saturating_mul(125_000));
        let quic_cfg = build_hy2_quic_config(&self.alpn, self.skip_cert_verify, init_brutal)?;
        ep.set_default_client_config(quic_cfg);

        let conn = ep
            .connect(addr, &self.sni)
            .map_err(|e| XoError::TransportError(format!("Hysteria2 QUIC connect: {e}")))?
            .await
            .map_err(|e| XoError::TransportError(format!("Hysteria2 QUIC handshake: {e}")))?;

        // Open HTTP/3 unidirectional control stream and send empty SETTINGS frame.
        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| XoError::TransportError(format!("Hysteria2 H3 control open: {e}")))?;
        let mut settings = Vec::with_capacity(8);
        encode_quic_varint(H3_STREAM_CONTROL, &mut settings)?;
        encode_quic_varint(H3_FRAME_SETTINGS, &mut settings)?;
        encode_quic_varint(0, &mut settings)?;
        ctrl.write_all(&settings)
            .await
            .map_err(|e| XoError::TransportError(format!("Hysteria2 H3 settings write: {e}")))?;

        // Send HTTP/3 POST /auth request using static literal QPACK encoding.
        let auth_req = build_hy2_auth_request(&self.auth, client_cc_rx)?;
        let pad_val = auth_req
            .headers()
            .get("Hysteria-Padding")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let auth_val = auth_req
            .headers()
            .get("Hysteria-Auth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let cc_val = auth_req
            .headers()
            .get("Hysteria-CC-RX")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("0");

        let headers_frame = encode_h3_auth_headers(auth_val, cc_val, pad_val)?;
        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .map_err(|e| XoError::TransportError(format!("Hysteria2 /auth stream open: {e}")))?;
        auth_send
            .write_all(&headers_frame)
            .await
            .map_err(|e| XoError::TransportError(format!("Hysteria2 /auth write: {e}")))?;
        let _ = auth_send.finish();

        let resp_bytes = auth_recv
            .read_to_end(8192)
            .await
            .map_err(|e| XoError::TransportError(format!("Hysteria2 /auth read: {e}")))?;
        let (status, udp_hdr, cc_rx_hdr) = decode_h3_response_headers(&resp_bytes)?;
        let auth_res = parse_hy2_auth_response(status, udp_hdr.as_deref(), cc_rx_hdr.as_deref())?;
        let _ = negotiate_brutal_bps(self.up_mbps, auth_res.cc_rx.as_deref(), None);

        let conn_clone = conn.clone();
        let udp_enabled = auth_res.udp_enabled;
        *slot = Some(ActiveHy2Conn {
            conn,
            _endpoint: ep,
            _control_send: ctrl,
            udp_enabled,
        });
        Ok((conn_clone, udp_enabled))
    }
}

impl XoOutbound for XoHysteria2Outbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let target_str = ctx.target.to_string();
        Box::pin(async move {
            let (mut send, mut recv) = {
                let (conn, _) = self.get_or_connect().await?;
                match conn.open_bi().await {
                    Ok(pair) => pair,
                    Err(_) => {
                        // Evict stale QUIC connection and reconnect once transparently.
                        {
                            let mut slot = self.conn_slot.lock().await;
                            *slot = None;
                        }
                        let (fresh, _) = self.get_or_connect().await?;
                        fresh.open_bi().await.map_err(|e| {
                            XoError::TransportError(format!("Hysteria2 TCP stream open: {e}"))
                        })?
                    }
                }
            };
            let req = encode_tcp_request(&target_str, 16)?;
            send.write_all(&req)
                .await
                .map_err(|e| XoError::TransportError(format!("Hysteria2 TCP req write: {e}")))?;

            let mut buf = Vec::with_capacity(256);
            let mut tmp = [0u8; 256];
            let leftover = loop {
                if buf.len() > HY2_MAX_TCP_RESP_BYTES {
                    return Err(XoError::TransportError(
                        "Hysteria2 TCPResponse exceeds 4 KiB".into(),
                    ));
                }
                match decode_tcp_response(&buf) {
                    Ok((status, msg, consumed)) => {
                        if status != 0x00 {
                            return Err(XoError::TransportError(format!(
                                "Hysteria2 TCP connect rejected ({status}): {msg}"
                            )));
                        }
                        break buf.get(consumed..).unwrap_or(&[]).to_vec();
                    }
                    Err(_) => {
                        match recv.read(&mut tmp).await {
                            Ok(Some(n)) => {
                                if let Some(s) = tmp.get(..n) {
                                    buf.extend_from_slice(s);
                                }
                            }
                            Ok(None) => {
                                return Err(XoError::TransportError(
                                    "EOF waiting for Hysteria2 TCPResponse".into(),
                                ));
                            }
                            Err(e) => {
                                return Err(XoError::TransportError(format!(
                                    "Hysteria2 TCPResponse read: {e}"
                                )));
                            }
                        }
                    }
                }
            };

            Ok(Box::new(XoHy2Stream {
                send,
                recv,
                prefix: leftover,
                prefix_pos: 0,
            }) as Box<dyn XoStream>)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async move {
            let (conn, udp_enabled) = self.get_or_connect().await?;
            if !udp_enabled {
                return Err(XoError::TransportError(
                    "Hysteria2 server disabled UDP relay".into(),
                ));
            }
            let session_id = self
                .next_udp_session
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Box::new(XoHy2UdpRelay {
                conn,
                session_id,
                next_packet_id: std::sync::atomic::AtomicU16::new(1),
                reassembler: Mutex::new(XoHy2UdpReassembler::new(64, Duration::from_secs(10))),
            }) as Box<dyn XoUdpRelay>)
        })
    }
}

struct XoHy2Stream {
    send: SendStream,
    recv: RecvStream,
    prefix: Vec<u8>,
    prefix_pos: usize,
}

impl AsyncRead for XoHy2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.prefix_pos < this.prefix.len() {
            let rem = this.prefix.get(this.prefix_pos..).unwrap_or(&[]);
            let n = rem.len().min(buf.remaining());
            if let Some(src) = rem.get(..n) {
                buf.put_slice(src);
            }
            this.prefix_pos = this.prefix_pos.saturating_add(n);
            if this.prefix_pos >= this.prefix.len() {
                this.prefix = Vec::new();
                this.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for XoHy2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

struct XoHy2UdpRelay {
    conn: Connection,
    session_id: u32,
    next_packet_id: std::sync::atomic::AtomicU16,
    reassembler: Mutex<XoHy2UdpReassembler>,
}

impl XoUdpRelay for XoHy2UdpRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>> {
        let pid = self
            .next_packet_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let addr_str = target.to_string();
        Box::pin(async move {
            let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
            let frames = fragment_udp_message(self.session_id, pid, &addr_str, payload, max_dgram)?;
            for f in frames {
                self.conn
                    .send_datagram(Bytes::from(f))
                    .map_err(|e| XoError::TransportError(format!("Hy2 send_datagram: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>> {
        Box::pin(async move {
            loop {
                let dgram = self
                    .conn
                    .read_datagram()
                    .await
                    .map_err(|e| XoError::TransportError(format!("Hy2 read_datagram: {e}")))?;
                let msg = decode_udp_message(&dgram)?;
                if msg.session_id != self.session_id {
                    continue;
                }
                let maybe_done = {
                    let mut re = self.reassembler.lock().await;
                    re.push(msg, Instant::now())
                };
                if let Some((addr_str, payload)) = maybe_done {
                    let n = payload.len().min(buf.len());
                    if let (Some(dst), Some(src)) = (buf.get_mut(..n), payload.get(..n)) {
                        dst.copy_from_slice(src);
                    }
                    let target = parse_host_port(&addr_str);
                    return Ok((n, target));
                }
            }
        })
    }
}

fn parse_host_port(addr: &str) -> XoTargetAddr {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return match sa {
            SocketAddr::V4(v4) => XoTargetAddr::Ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => XoTargetAddr::Ipv6(*v6.ip(), v6.port()),
        };
    }
    if let Some((host, port_s)) = addr.rsplit_once(':')
        && let Ok(port) = port_s.parse::<u16>()
    {
        return XoTargetAddr::from_host_port(host.trim_matches(['[', ']']), port);
    }
    XoTargetAddr::from_host_port(addr, 0)
}

// ============================================================================
// Minimal RFC 9114 HTTP/3 + RFC 9204 QPACK literal helpers for `/auth`
// ============================================================================

fn qpack_encode_int(val: usize, prefix_bits: u8, high_bits: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(high_bits | (val as u8));
    } else {
        out.push(high_bits | (max_prefix as u8));
        let mut rem = val - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn qpack_decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), XoError> {
    let first = *buf
        .first()
        .ok_or_else(|| XoError::TransportError("QPACK truncated int".into()))?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (first & mask) as usize;
    if val < (mask as usize) {
        return Ok((val, 1));
    }
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        let b = *buf
            .get(idx)
            .ok_or_else(|| XoError::TransportError("QPACK truncated varint".into()))?;
        idx += 1;
        let add = ((b & 0x7f) as usize)
            .checked_shl(shift)
            .ok_or_else(|| XoError::TransportError("QPACK int overflow".into()))?;
        val = val
            .checked_add(add)
            .ok_or_else(|| XoError::TransportError("QPACK int add overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok((val, idx));
        }
        shift += 7;
        if shift > 28 {
            return Err(XoError::TransportError("QPACK int shift overflow".into()));
        }
    }
}

fn qpack_encode_literal(name: &str, value: &str, out: &mut Vec<u8>) {
    // RFC 9204 §4.5.6: 001 N(0) H(0) NameLen(3+) Name ValueLen(7+) Value
    qpack_encode_int(name.len(), 3, 0x20, out);
    out.extend_from_slice(name.as_bytes());
    qpack_encode_int(value.len(), 7, 0x00, out);
    out.extend_from_slice(value.as_bytes());
}

/// Encode HTTP/3 `HEADERS` frame for Hysteria2 `POST /auth`.
pub fn encode_h3_auth_headers(auth: &str, cc_rx: &str, padding: &str) -> Result<Vec<u8>, XoError> {
    let mut qpack = Vec::with_capacity(128 + auth.len() + padding.len());
    qpack.push(0x00); // Required Insert Count = 0
    qpack.push(0x00); // Delta Base = 0
    qpack_encode_literal(":method", "POST", &mut qpack);
    qpack_encode_literal(":scheme", "https", &mut qpack);
    qpack_encode_literal(":authority", "hysteria", &mut qpack);
    qpack_encode_literal(":path", "/auth", &mut qpack);
    qpack_encode_literal("hysteria-auth", auth, &mut qpack);
    qpack_encode_literal("hysteria-cc-rx", cc_rx, &mut qpack);
    qpack_encode_literal("hysteria-padding", padding, &mut qpack);

    let mut frame = Vec::with_capacity(8 + qpack.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

/// Decode HTTP/3 `HEADERS` frame from Hysteria2 `/auth` response.
/// Returns `(status_code, hysteria_udp_hdr, hysteria_cc_rx_hdr)`.
pub fn decode_h3_response_headers(
    wire: &[u8],
) -> Result<(u16, Option<String>, Option<String>), XoError> {
    let (ftype, v1) = decode_quic_varint(wire)?;
    if ftype != H3_FRAME_HEADERS {
        return Err(XoError::TransportError(format!(
            "Hysteria2 expected H3 HEADERS frame (0x01), got 0x{ftype:x}"
        )));
    }
    let (flen, v2) = decode_quic_varint(wire.get(v1..).unwrap_or(&[]))?;
    let start = v1
        .checked_add(v2)
        .ok_or_else(|| XoError::TransportError("H3 header offset overflow".into()))?;
    let end = start
        .checked_add(flen as usize)
        .ok_or_else(|| XoError::TransportError("H3 header len overflow".into()))?;
    let qpack = wire
        .get(start..end)
        .ok_or_else(|| XoError::TransportError("H3 HEADERS frame truncated".into()))?;

    let mut off = 2usize; // skip RIC + Delta Base
    let mut status: Option<u16> = None;
    let mut udp_hdr: Option<String> = None;
    let mut cc_rx_hdr: Option<String> = None;

    while off < qpack.len() {
        let rest = qpack.get(off..).unwrap_or(&[]);
        let first = *rest.first().unwrap_or(&0);
        if (first & 0x80) != 0 {
            // Indexed field line (RFC 9204 §4.5.2)
            let is_static = (first & 0x40) != 0;
            let (idx, c) = qpack_decode_int(rest, 6)?;
            off += c;
            if is_static {
                match idx {
                    24 => status = Some(103),
                    25 => status = Some(200),
                    26 => status = Some(304),
                    27 => status = Some(404),
                    28 => status = Some(503),
                    _ => {}
                }
            }
        } else if (first & 0x40) != 0 {
            // Literal with name ref (RFC 9204 §4.5.4)
            let is_static = (first & 0x10) != 0;
            let (name_idx, c1) = qpack_decode_int(rest, 4)?;
            off += c1;
            let (val, c2) = decode_qpack_str(qpack.get(off..).unwrap_or(&[]))?;
            off += c2;
            if is_static && matches!(name_idx, 24..=28 | 63..=71)
                && let Ok(code) = val.parse::<u16>()
            {
                status = Some(code);
            }
        } else if (first & 0x20) != 0 {
            // Literal with literal name (RFC 9204 §4.5.6)
            let huff_n = (first & 0x08) != 0;
            if huff_n {
                return Err(XoError::TransportError(
                    "QPACK Huffman header name unsupported in minimal H3 decoder".into(),
                ));
            }
            let (nlen, c1) = qpack_decode_int(rest, 3)?;
            off += c1;
            let name_bytes = qpack
                .get(off..off.saturating_add(nlen))
                .ok_or_else(|| XoError::TransportError("QPACK name truncated".into()))?;
            let name = String::from_utf8_lossy(name_bytes).to_ascii_lowercase();
            off += nlen;
            let (val, c2) = decode_qpack_str(qpack.get(off..).unwrap_or(&[]))?;
            off += c2;
            match name.as_str() {
                ":status" => status = val.parse::<u16>().ok(),
                "hysteria-udp" => udp_hdr = Some(val),
                "hysteria-cc-rx" => cc_rx_hdr = Some(val),
                _ => {}
            }
        } else {
            return Err(XoError::TransportError(format!(
                "unsupported QPACK line prefix 0x{first:02x}"
            )));
        }
    }

    let code = status.ok_or_else(|| XoError::ProxyAuthFailed("Hysteria2 /auth missing :status".into()))?;
    Ok((code, udp_hdr, cc_rx_hdr))
}

fn decode_qpack_str(buf: &[u8]) -> Result<(String, usize), XoError> {
    let first = *buf
        .first()
        .ok_or_else(|| XoError::TransportError("QPACK string missing len".into()))?;
    if (first & 0x80) != 0 {
        return Err(XoError::TransportError(
            "QPACK Huffman header value unsupported in minimal H3 decoder".into(),
        ));
    }
    let (len, c) = qpack_decode_int(buf, 7)?;
    let bytes = buf
        .get(c..c.saturating_add(len))
        .ok_or_else(|| XoError::TransportError("QPACK string truncated".into()))?;
    Ok((String::from_utf8_lossy(bytes).into_owned(), c + len))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn h3_qpack_auth_headers_roundtrip() {
        let wire = encode_h3_auth_headers("secret", "1250000", "xxxx").unwrap();
        assert!(decode_h3_response_headers(&wire).is_err()); // no :status in request

        let mut q = vec![0x00, 0x00];
        qpack_encode_literal(":status", "233", &mut q);
        qpack_encode_literal("hysteria-udp", "true", &mut q);
        qpack_encode_literal("hysteria-cc-rx", "auto", &mut q);
        let mut resp = Vec::new();
        encode_quic_varint(H3_FRAME_HEADERS, &mut resp).unwrap();
        encode_quic_varint(q.len() as u64, &mut resp).unwrap();
        resp.extend_from_slice(&q);

        let (status, udp, cc) = decode_h3_response_headers(&resp).unwrap();
        assert_eq!(status, 233);
        assert_eq!(udp.as_deref(), Some("true"));
        assert_eq!(cc.as_deref(), Some("auto"));
    }

    #[tokio::test]
    async fn hysteria2_loopback_quic_auth_tcp_echo() {
        let provider = xo_tls::ensure_crypto_provider().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], rustls_pki_types::PrivateKeyDer::Pkcs8(key_der))
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let srv_quic = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        let server_ep = Endpoint::server(srv_quic, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = server_ep.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            // Drain H3 control uni stream
            let _ctrl = conn.accept_uni().await.unwrap();
            // Handle /auth bi stream
            let (mut auth_tx, mut auth_rx) = conn.accept_bi().await.unwrap();
            let _req = auth_rx.read_to_end(8192).await.unwrap();
            let mut q = vec![0x00, 0x00];
            qpack_encode_literal(":status", "233", &mut q);
            qpack_encode_literal("hysteria-udp", "true", &mut q);
            qpack_encode_literal("hysteria-cc-rx", "auto", &mut q);
            let mut resp = Vec::new();
            encode_quic_varint(H3_FRAME_HEADERS, &mut resp).unwrap();
            encode_quic_varint(q.len() as u64, &mut resp).unwrap();
            resp.extend_from_slice(&q);
            auth_tx.write_all(&resp).await.unwrap();
            let _ = auth_tx.finish();

            // Handle TCPRequest bi stream and echo payload
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            let mut hdr = vec![0u8; 64];
            let n = rx.read(&mut hdr).await.unwrap().unwrap();
            assert!(n > 0);
            tx.write_all(&[0x00, 0x00, 0x00]).await.unwrap(); // status=OK, msgLen=0, padLen=0
            let mut buf = [0u8; 64];
            let m = rx.read(&mut buf).await.unwrap().unwrap();
            tx.write_all(&buf[..m]).await.unwrap();
            let _ = tx.finish();
            conn.closed().await;
        });

        let ob = XoHysteria2Outbound::new(
            "hy2-test",
            XoEndpoint::new("127.0.0.1", srv_addr.port()),
            "test-pw".to_string(),
            Some("localhost".into()),
            vec!["h3".into()],
            true,
            Some(10),
            Some(50),
            None,
        );
        let mut ctx = XoDialContext {
            target: XoTargetAddr::from_host_port("example.com", 443),
            inbound_source: "127.0.0.1:45000".parse().unwrap(),
            network: crate::traits::XoNetwork::Tcp,
            sniffed_domain: None,
            cancel: tokio_util::sync::CancellationToken::new(),
            timing: crate::traits::XoStageTiming::default(),
        };
        let mut s = ob.dial_tcp(&mut ctx).await.unwrap();
        s.write_all(b"hello-hy2-quic").await.unwrap();
        s.flush().await.unwrap();
        let mut got = [0u8; 14];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello-hy2-quic");
        drop(s);
        drop(ob);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }
}
