//! Minimal, panic-free RFC 1035 wire encoder/decoder with compression pointer loop protection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use xo_core::XoError;

const DNS_HEADER_LEN: usize = 12;
const MAX_COMPRESSION_JUMPS: usize = 16;

/// Supported DNS query record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum XoQueryType {
    /// IPv4 address (`A`).
    A = 1,
    /// IPv6 address (`AAAA`).
    Aaaa = 28,
}

/// Decoded DNS answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoDnsRecord {
    /// Returned IP address (`A` or `AAAA`).
    pub ip: IpAddr,
    /// TTL in seconds.
    pub ttl_secs: u32,
}

/// Decoded RFC 1035 DNS response message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoDnsMessage {
    /// Transaction ID.
    pub tx_id: u16,
    /// Truncation bit (`TC`).
    pub truncated: bool,
    /// Response code (`RCODE`, 0 = NOERROR).
    pub rcode: u8,
    /// Extracted `A`/`AAAA` answers.
    pub answers: Vec<XoDnsRecord>,
}

/// Encode a single RFC 1035 standard query packet with `RD=1`.
pub fn encode_query(tx_id: u16, domain: &str, qtype: XoQueryType) -> Result<Vec<u8>, XoError> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err(XoError::DnsProtocol(format!("invalid query domain length: {clean}")));
    }

    let mut pkt = Vec::with_capacity(DNS_HEADER_LEN + clean.len() + 6);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    // Flags: RD = 1 (0x0100)
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(XoError::DnsProtocol(format!("invalid DNS label '{label}'")));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&(qtype as u16).to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

/// Encode a minimal RFC 1035 response containing A/AAAA answers (useful for local tests).
pub fn encode_response(tx_id: u16, query_domain: &str, qtype: XoQueryType, answers: &[XoDnsRecord]) -> Result<Vec<u8>, XoError> {
    let mut pkt = encode_query(tx_id, query_domain, qtype)?;
    // Set QR=1, RD=1, RA=1 (`0x8180`)
    if let Some(flags) = pkt.get_mut(2..4) {
        flags.copy_from_slice(&0x8180u16.to_be_bytes());
    }
    if let Some(anc) = pkt.get_mut(6..8) {
        anc.copy_from_slice(&(answers.len() as u16).to_be_bytes());
    }
    for rec in answers {
        // Name pointer to question at offset 0x0c (`0xc00c`)
        pkt.extend_from_slice(&0xc00cu16.to_be_bytes());
        match rec.ip {
            IpAddr::V4(v4) => {
                pkt.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
                pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                pkt.extend_from_slice(&rec.ttl_secs.to_be_bytes());
                pkt.extend_from_slice(&4u16.to_be_bytes());
                pkt.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                pkt.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
                pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                pkt.extend_from_slice(&rec.ttl_secs.to_be_bytes());
                pkt.extend_from_slice(&16u16.to_be_bytes());
                pkt.extend_from_slice(&v6.octets());
            }
        }
    }
    Ok(pkt)
}

/// Parse an RFC 1035 response strictly checking bounds and compression pointer loops.
pub fn decode_response(pkt: &[u8], expected_tx_id: Option<u16>) -> Result<XoDnsMessage, XoError> {
    if pkt.len() < DNS_HEADER_LEN {
        return Err(XoError::DnsProtocol("dns packet shorter than 12-byte header".into()));
    }
    let tx_id = read_u16_be(pkt, 0)?;
    if let Some(exp) = expected_tx_id
        && tx_id != exp
    {
        return Err(XoError::DnsProtocol(format!(
            "dns tx_id mismatch: expected {exp}, got {tx_id}"
        )));
    }
    let flags = read_u16_be(pkt, 2)?;
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = read_u16_be(pkt, 4)? as usize;
    let ancount = read_u16_be(pkt, 6)? as usize;

    let mut off = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        off = off
            .checked_add(4) // QTYPE + QCLASS
            .ok_or_else(|| XoError::DnsProtocol("question section overflow".into()))?;
        if off > pkt.len() {
            return Err(XoError::DnsProtocol("truncated dns question".into()));
        }
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off)?;
        let rtype = read_u16_be(pkt, off)?;
        let rclass = read_u16_be(pkt, off + 2)?;
        let ttl_secs = read_u32_be(pkt, off + 4)?;
        let rdlen = read_u16_be(pkt, off + 8)? as usize;
        off = off
            .checked_add(10)
            .ok_or_else(|| XoError::DnsProtocol("answer header overflow".into()))?;
        let rdata_end = off
            .checked_add(rdlen)
            .ok_or_else(|| XoError::DnsProtocol("answer rdata overflow".into()))?;
        let rdata = pkt
            .get(off..rdata_end)
            .ok_or_else(|| XoError::DnsProtocol("truncated answer rdata".into()))?;

        if rclass == 1 {
            match (rtype, rdata.len()) {
                (1, 4) => {
                    let ip = Ipv4Addr::new(
                        rdata.first().copied().unwrap_or(0),
                        rdata.get(1).copied().unwrap_or(0),
                        rdata.get(2).copied().unwrap_or(0),
                        rdata.get(3).copied().unwrap_or(0),
                    );
                    answers.push(XoDnsRecord {
                        ip: IpAddr::V4(ip),
                        ttl_secs,
                    });
                }
                (28, 16) => {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(rdata);
                    answers.push(XoDnsRecord {
                        ip: IpAddr::V6(Ipv6Addr::from(arr)),
                        ttl_secs,
                    });
                }
                _ => {}
            }
        }
        off = rdata_end;
    }

    Ok(XoDnsMessage {
        tx_id,
        truncated,
        rcode,
        answers,
    })
}

/// Skip a DNS name from `start`, validating compression pointers against loops and truncation.
pub fn skip_dns_name(pkt: &[u8], start: usize) -> Result<usize, XoError> {
    let mut cur = start;
    let mut jumps = 0usize;
    loop {
        let len = *pkt
            .get(cur)
            .ok_or_else(|| XoError::DnsProtocol("truncated dns name".into()))?;
        if len == 0 {
            return cur
                .checked_add(1)
                .ok_or_else(|| XoError::DnsProtocol("dns name offset overflow".into()));
        }
        if (len & 0xc0) == 0xc0 {
            // Compression pointer consumes 2 bytes in the current stream position.
            let lo = *pkt
                .get(cur.checked_add(1).ok_or_else(|| XoError::DnsProtocol("ptr overflow".into()))?)
                .ok_or_else(|| XoError::DnsProtocol("truncated compression pointer".into()))?;
            let target = (usize::from(len & 0x3f) << 8) | usize::from(lo);
            if target >= pkt.len() {
                return Err(XoError::DnsProtocol("compression pointer out of bounds".into()));
            }
            jumps = jumps.saturating_add(1);
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err(XoError::DnsProtocol("dns compression pointer loop detected".into()));
            }
            // Validate target chain does not loop before returning stream position after pointer.
            validate_pointer_chain(pkt, target, jumps)?;
            return cur
                .checked_add(2)
                .ok_or_else(|| XoError::DnsProtocol("ptr end overflow".into()));
        }
        if (len & 0xc0) != 0 {
            return Err(XoError::DnsProtocol("reserved dns label length bits set".into()));
        }
        cur = cur
            .checked_add(1)
            .and_then(|x| x.checked_add(usize::from(len)))
            .ok_or_else(|| XoError::DnsProtocol("dns label overflow".into()))?;
        if cur > pkt.len() {
            return Err(XoError::DnsProtocol("dns label exceeds packet length".into()));
        }
    }
}

fn validate_pointer_chain(pkt: &[u8], mut cur: usize, mut jumps: usize) -> Result<(), XoError> {
    loop {
        let len = *pkt
            .get(cur)
            .ok_or_else(|| XoError::DnsProtocol("truncated pointer target".into()))?;
        if len == 0 {
            return Ok(());
        }
        if (len & 0xc0) == 0xc0 {
            let lo = *pkt
                .get(cur.checked_add(1).ok_or_else(|| XoError::DnsProtocol("ptr overflow".into()))?)
                .ok_or_else(|| XoError::DnsProtocol("truncated nested pointer".into()))?;
            let target = (usize::from(len & 0x3f) << 8) | usize::from(lo);
            if target >= pkt.len() {
                return Err(XoError::DnsProtocol("nested pointer out of bounds".into()));
            }
            jumps = jumps.saturating_add(1);
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err(XoError::DnsProtocol("dns compression pointer loop detected".into()));
            }
            cur = target;
            continue;
        }
        cur = cur
            .checked_add(1)
            .and_then(|x| x.checked_add(usize::from(len)))
            .ok_or_else(|| XoError::DnsProtocol("pointer label overflow".into()))?;
        if cur > pkt.len() {
            return Err(XoError::DnsProtocol("pointer label exceeds packet length".into()));
        }
    }
}

fn read_u16_be(bytes: &[u8], off: usize) -> Result<u16, XoError> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| XoError::DnsProtocol("u16 offset overflow".into()))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| XoError::DnsProtocol("truncated u16".into()))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| XoError::DnsProtocol("invalid u16 slice".into()))?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32_be(bytes: &[u8], off: usize) -> Result<u32, XoError> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| XoError::DnsProtocol("u32 offset overflow".into()))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| XoError::DnsProtocol("truncated u32".into()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| XoError::DnsProtocol("invalid u32 slice".into()))?;
    Ok(u32::from_be_bytes(arr))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects_compression_loop_and_truncation() {
        let recs = vec![XoDnsRecord {
            ip: "1.2.3.4".parse().unwrap(),
            ttl_secs: 60,
        }];
        let pkt = encode_response(0x4242, "example.com", XoQueryType::A, &recs).unwrap();
        let decoded = decode_response(&pkt, Some(0x4242)).unwrap();
        assert_eq!(decoded.answers, recs);

        // Self-referencing compression pointer loop at offset 12 -> 0x0c
        let mut loop_pkt = vec![0u8; 16];
        loop_pkt[5] = 1; // QDCOUNT = 1
        loop_pkt[12] = 0xc0;
        loop_pkt[13] = 0x0c;
        let err = decode_response(&loop_pkt, None).unwrap_err();
        assert_eq!(err.code(), "XO_DNS_PROTOCOL");

        // Truncated packet
        assert_eq!(
            decode_response(&[0u8; 4], None).unwrap_err().code(),
            "XO_DNS_PROTOCOL"
        );
    }
}
