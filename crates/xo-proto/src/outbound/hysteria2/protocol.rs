//! Hysteria2 wire framing: TCP (`varint 0x401`) and `UDPMessage` fragmentation/reassembly.
//!
//! Includes explicit protection against the `GHSA-qh5x-rfwf-rvfv` class of
//! unsigned underflow bugs: `fragment_udp_message` returns
//! `Err(XoError::Hy2DatagramTooSmall)` whenever `max_datagram_payload_size <= header_size`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use xo_core::XoError;

/// Hysteria2 TCP request stream identifier (`varint 0x401`).
pub const HY2_TCP_REQ_ID: u64 = 0x401;

/// Encode a QUIC variable-length integer (RFC 9000 §16).
pub fn encode_quic_varint(val: u64, out: &mut Vec<u8>) -> Result<(), XoError> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 62) {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(XoError::TransportError("QUIC varint exceeds 62 bits".into()));
    }
    Ok(())
}

/// Decode a QUIC variable-length integer returning `(value, consumed)`.
pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), XoError> {
    let first = *buf
        .first()
        .ok_or_else(|| XoError::TransportError("truncated QUIC varint".into()))?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let slice = buf
        .get(..len)
        .ok_or_else(|| XoError::TransportError("incomplete QUIC varint".into()))?;
    let mut val = u64::from(first & 0x3f);
    for &b in slice.get(1..).unwrap_or(&[]) {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

/// Encode a Hysteria2 `TCPRequest` header (`[0x401][addrLen][host:port][padLen][padding]`).
pub fn encode_tcp_request(addr: &str, padding_len: usize) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(addr.len() + padding_len + 16);
    encode_quic_varint(HY2_TCP_REQ_ID, &mut out)?;
    encode_quic_varint(addr.len() as u64, &mut out)?;
    out.extend_from_slice(addr.as_bytes());
    encode_quic_varint(padding_len as u64, &mut out)?;
    if padding_len > 0 {
        let mut pad = vec![0u8; padding_len];
        getrandom::fill(&mut pad)
            .map_err(|e| XoError::TransportError(format!("hy2 padding csprng: {e}")))?;
        out.extend_from_slice(&pad);
    }
    Ok(out)
}

/// Decode a Hysteria2 `TCPResponse` (`[status][msgLen][msg][padLen][padding]`).
pub fn decode_tcp_response(buf: &[u8]) -> Result<(u8, String, usize), XoError> {
    let status = *buf
        .first()
        .ok_or_else(|| XoError::TransportError("truncated Hy2 TCPResponse status".into()))?;
    let mut off = 1usize;
    let (msg_len, v1) = decode_quic_varint(buf.get(off..).unwrap_or(&[]))?;
    off = off
        .checked_add(v1)
        .ok_or_else(|| XoError::TransportError("Hy2 msg offset overflow".into()))?;
    let msg_end = off
        .checked_add(msg_len as usize)
        .ok_or_else(|| XoError::TransportError("Hy2 msg end overflow".into()))?;
    let msg_bytes = buf
        .get(off..msg_end)
        .ok_or_else(|| XoError::TransportError("truncated Hy2 TCPResponse msg".into()))?;
    let msg = String::from_utf8_lossy(msg_bytes).into_owned();
    off = msg_end;
    let (pad_len, v2) = decode_quic_varint(buf.get(off..).unwrap_or(&[]))?;
    let total = off
        .checked_add(v2)
        .and_then(|x| x.checked_add(pad_len as usize))
        .ok_or_else(|| XoError::TransportError("Hy2 TCPResponse pad overflow".into()))?;
    if buf.len() < total {
        return Err(XoError::TransportError("truncated Hy2 TCPResponse padding".into()));
    }
    Ok((status, msg, total))
}

/// Decoded Hysteria2 `UDPMessage` datagram header + payload fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoHy2UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub payload: Vec<u8>,
}

/// Split a UDP payload safely into one or more Hysteria2 `UDPMessage` datagrams.
///
/// Explicitly returns `Err(XoError::Hy2DatagramTooSmall)` if
/// `max_datagram_payload_size <= header_size` (prevents `GHSA-qh5x-rfwf-rvfv` underflow!).
pub fn fragment_udp_message(
    session_id: u32,
    packet_id: u16,
    addr: &str,
    payload: &[u8],
    max_datagram_payload_size: usize,
) -> Result<Vec<Vec<u8>>, XoError> {
    let mut addr_len_varint = Vec::with_capacity(4);
    encode_quic_varint(addr.len() as u64, &mut addr_len_varint)?;
    // Fixed prefix: session_id(4) + packet_id(2) + frag_id(1) + frag_count(1) = 8 bytes
    let header_size = 8usize
        .checked_add(addr_len_varint.len())
        .and_then(|x| x.checked_add(addr.len()))
        .ok_or_else(|| XoError::TransportError("Hy2 UDP header size overflow".into()))?;

    if max_datagram_payload_size <= header_size {
        return Err(XoError::Hy2DatagramTooSmall {
            max_payload: max_datagram_payload_size,
            header_size,
        });
    }

    let max_chunk = max_datagram_payload_size - header_size;
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(max_chunk).collect()
    };
    if chunks.len() > u8::MAX as usize {
        return Err(XoError::TransportError("Hy2 UDP fragment count exceeds 255".into()));
    }
    let frag_count = chunks.len() as u8;
    let mut frames = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut frame = Vec::with_capacity(header_size + chunk.len());
        frame.extend_from_slice(&session_id.to_be_bytes());
        frame.extend_from_slice(&packet_id.to_be_bytes());
        frame.push(idx as u8);
        frame.push(frag_count);
        frame.extend_from_slice(&addr_len_varint);
        frame.extend_from_slice(addr.as_bytes());
        frame.extend_from_slice(chunk);
        frames.push(frame);
    }
    Ok(frames)
}

/// Decode a single Hysteria2 `UDPMessage` datagram safely.
pub fn decode_udp_message(buf: &[u8]) -> Result<XoHy2UdpMessage, XoError> {
    if buf.len() < 9 {
        return Err(XoError::TransportError("Hy2 UDPMessage shorter than 9 bytes".into()));
    }
    let sid_bytes: [u8; 4] = buf
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| XoError::TransportError("missing Hy2 session_id".into()))?;
    let pid_bytes: [u8; 2] = buf
        .get(4..6)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| XoError::TransportError("missing Hy2 packet_id".into()))?;
    let frag_id = buf.get(6).copied().unwrap_or(0);
    let frag_count = buf.get(7).copied().unwrap_or(0);
    if frag_count == 0 || frag_id >= frag_count {
        return Err(XoError::TransportError("invalid Hy2 frag_id/frag_count".into()));
    }
    let (addr_len, vlen) = decode_quic_varint(buf.get(8..).unwrap_or(&[]))?;
    let addr_start = 8usize
        .checked_add(vlen)
        .ok_or_else(|| XoError::TransportError("Hy2 addr offset overflow".into()))?;
    let addr_end = addr_start
        .checked_add(addr_len as usize)
        .ok_or_else(|| XoError::TransportError("Hy2 addr end overflow".into()))?;
    let addr_bytes = buf
        .get(addr_start..addr_end)
        .ok_or_else(|| XoError::TransportError("truncated Hy2 UDPMessage addr".into()))?;
    let addr = std::str::from_utf8(addr_bytes)
        .map_err(|_| XoError::TransportError("Hy2 UDPMessage addr not UTF-8".into()))?
        .to_owned();
    let payload = buf.get(addr_end..).unwrap_or(&[]).to_vec();

    Ok(XoHy2UdpMessage {
        session_id: u32::from_be_bytes(sid_bytes),
        packet_id: u16::from_be_bytes(pid_bytes),
        frag_id,
        frag_count,
        addr,
        payload,
    })
}

struct FragEntry {
    frag_count: u8,
    addr: String,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    created_at: Instant,
}

/// Bounded fragment reassembler dropping incomplete packets after expiry.
pub struct XoHy2UdpReassembler {
    max_entries: usize,
    ttl: Duration,
    pending: HashMap<(u32, u16), FragEntry>,
}

impl XoHy2UdpReassembler {
    /// Create a bounded reassembler.
    #[must_use]
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            pending: HashMap::new(),
        }
    }

    /// Insert one decoded fragment; returns `Some((addr, complete_payload))` once all parts arrive.
    pub fn push(&mut self, msg: XoHy2UdpMessage, now: Instant) -> Option<(String, Vec<u8>)> {
        if msg.frag_count == 1 {
            return Some((msg.addr, msg.payload));
        }
        self.pending
            .retain(|_, e| now.saturating_duration_since(e.created_at) < self.ttl);

        let key = (msg.session_id, msg.packet_id);
        if !self.pending.contains_key(&key) && self.pending.len() >= self.max_entries {
            // Bounded drop of stale fragments when full.
            if let Some(oldest_key) = self
                .pending
                .iter()
                .min_by_key(|(_, e)| e.created_at)
                .map(|(k, _)| *k)
            {
                self.pending.remove(&oldest_key);
            }
        }

        let entry = self.pending.entry(key).or_insert_with(|| FragEntry {
            frag_count: msg.frag_count,
            addr: msg.addr,
            parts: vec![None; msg.frag_count as usize],
            received: 0,
            created_at: now,
        });
        if entry.frag_count != msg.frag_count {
            self.pending.remove(&key);
            return None;
        }
        if let Some(slot) = entry.parts.get_mut(msg.frag_id as usize)
            && slot.is_none()
        {
            *slot = Some(msg.payload);
            entry.received += 1;
        }
        if entry.received == entry.frag_count as usize
            && let Some(done) = self.pending.remove(&key)
        {
            let mut full = Vec::new();
            for p in done.parts.into_iter().flatten() {
                full.extend_from_slice(&p);
            }
            return Some((done.addr, full));
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn tcp_request_udp_fragment_and_ghsa_underflow_guard() {
        let req = encode_tcp_request("example.com:443", 12).unwrap();
        let (id, v1) = decode_quic_varint(&req).unwrap();
        assert_eq!(id, HY2_TCP_REQ_ID);
        assert!(v1 > 0);

        // GHSA-qh5x-rfwf-rvfv negative check: max_datagram_payload_size <= header_size
        let err = fragment_udp_message(1, 1, "example.com:53", b"payload", 10).unwrap_err();
        assert_eq!(err.code(), "XO_HY2_DGRAM_TOO_SMALL");

        // Fragment + reassemble + missing fragment drops packet cleanly
        let big = vec![0x42u8; 250];
        let frags = fragment_udp_message(7, 99, "127.0.0.1:53", &big, 100).unwrap();
        assert!(frags.len() >= 3);
        let mut re = XoHy2UdpReassembler::new(16, Duration::from_secs(5));
        let now = Instant::now();
        let mut result = None;
        for f in frags {
            let msg = decode_udp_message(&f).unwrap();
            if let Some(done) = re.push(msg, now) {
                result = Some(done);
            }
        }
        let (addr, payload) = result.expect("reassembled payload");
        assert_eq!(addr, "127.0.0.1:53");
        assert_eq!(payload, big);

        // Missing fragment expires without returning corrupt partial data
        let frags2 = fragment_udp_message(8, 100, "127.0.0.1:53", &big, 100).unwrap();
        let m0 = decode_udp_message(&frags2[0]).unwrap();
        assert!(re.push(m0, now).is_none());
        let m_exp = decode_udp_message(&frags2[1]).unwrap();
        assert!(re.push(m_exp, now + Duration::from_secs(10)).is_none());
    }
}
