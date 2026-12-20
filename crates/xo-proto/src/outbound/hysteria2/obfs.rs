//! Hysteria2 Salamander obfuscation (`[8B random salt][payload ^ BLAKE2b-256(key + salt)]`)
//! and optional Gecko long-header packet splitting helper.

use blake2::{Blake2b, Digest, digest::consts::U32};
use xo_core::XoError;

type Blake2b256 = Blake2b<U32>;

/// Salamander obfuscator keyed by user `obfs-password`.
#[derive(Debug, Clone)]
pub struct XoSalamanderObfs {
    key: Vec<u8>,
}

impl XoSalamanderObfs {
    /// Construct a Salamander obfuscator.
    #[must_use]
    pub fn new(password: &str) -> Self {
        Self {
            key: password.as_bytes().to_vec(),
        }
    }

    /// Obfuscate a datagram with an 8-byte random salt and cyclic BLAKE2b-256 XOR mask.
    pub fn encode(&self, payload: &[u8]) -> Result<Vec<u8>, XoError> {
        let mut salt = [0u8; 8];
        getrandom::fill(&mut salt)
            .map_err(|e| XoError::TransportError(format!("salamander csprng: {e}")))?;
        Ok(self.encode_with_salt(&salt, payload))
    }

    /// Deterministic encode helper taking an explicit 8-byte salt.
    #[must_use]
    pub fn encode_with_salt(&self, salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
        let mask = self.compute_mask(salt);
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(salt);
        for (i, &b) in payload.iter().enumerate() {
            let m = mask.get(i % 32).copied().unwrap_or(0);
            out.push(b ^ m);
        }
        out
    }

    /// De-obfuscate a received datagram. Silently drops malformed packets shorter than 8 bytes
    /// by returning `None`.
    #[must_use]
    pub fn decode(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 8 {
            return None;
        }
        let salt = packet.get(..8)?;
        let body = packet.get(8..)?;
        let mask = self.compute_mask(salt);
        let mut out = Vec::with_capacity(body.len());
        for (i, &b) in body.iter().enumerate() {
            let m = mask.get(i % 32).copied().unwrap_or(0);
            out.push(b ^ m);
        }
        Some(out)
    }

    fn compute_mask(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(&self.key);
        h.update(salt);
        let digest = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_slice());
        out
    }
}

/// Optional Gecko long-header splitter (`0x80` bit marks split chunk frames).
pub fn gecko_split_long_header(packet: &[u8], msg_id: u8, chunks_count: u8) -> Vec<Vec<u8>> {
    let is_long = packet.first().is_some_and(|b| (b & 0x80) != 0);
    if !is_long || chunks_count < 2 {
        return vec![packet.to_vec()];
    }
    let count = (chunks_count.min(8)) as usize;
    let chunk_size = packet.len().div_ceil(count).max(1);
    let parts: Vec<&[u8]> = packet.chunks(chunk_size).collect();
    let total = parts.len() as u8;
    parts
        .into_iter()
        .enumerate()
        .map(|(idx, part)| {
            let mut out = Vec::with_capacity(5 + part.len());
            out.push(0x80);
            out.push(msg_id);
            out.push(((idx as u8) << 4) | (total & 0x0f));
            out.extend_from_slice(&0u16.to_be_bytes()); // padLen = 0
            out.extend_from_slice(part);
            out
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn salamander_roundtrip_and_drops_short_packets() {
        let obfs = XoSalamanderObfs::new("secret-obfs-pw");
        let enc = obfs.encode(b"quic-initial-payload").unwrap();
        assert_eq!(enc.len(), 8 + 20);
        assert_ne!(&enc[8..], b"quic-initial-payload");
        assert_eq!(obfs.decode(&enc).as_deref(), Some(b"quic-initial-payload".as_slice()));

        // Short malformed packet (< 8B) silently dropped
        assert_eq!(obfs.decode(&[1, 2, 3]), None);
        assert_eq!(obfs.decode(&[]), None);

        // Gecko splits only long-header packets (0x80 set)
        assert_eq!(gecko_split_long_header(b"\x40short", 1, 3).len(), 1);
        assert!(gecko_split_long_header(&[0xc0u8; 60], 7, 3).len() >= 2);
    }
}
