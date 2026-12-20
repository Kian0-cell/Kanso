//! Minimal zero-dependency Wireshark-compatible `.pcapng` writer
//! (SHB + IDB + EPB) that strips application payloads by default.

use std::io::Write;

/// Standard PCAPNG block type identifiers.
pub const PCAPNG_SHB_TYPE: u32 = 0x0A0D_0D0A;
pub const PCAPNG_BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
pub const PCAPNG_IDB_TYPE: u32 = 0x0000_0001;
pub const PCAPNG_EPB_TYPE: u32 = 0x0000_0006;

/// Redacted packet record written into an Enhanced Packet Block.
#[derive(Debug, Clone)]
pub struct XoRedactedPacket {
    pub ts_micros: u64,
    /// Packet header bytes only (application payload stripped or zeroed).
    pub header_bytes: Vec<u8>,
    /// Original wire packet length before payload stripping.
    pub original_len: u32,
}

/// Write a valid Little-Endian `.pcapng` byte stream (`LINKTYPE_RAW = 101`).
#[must_use]
pub fn encode_pcapng(packets: &[XoRedactedPacket]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + packets.len() * 96);

    // 1) Section Header Block (SHB): total len = 28 bytes
    out.extend_from_slice(&PCAPNG_SHB_TYPE.to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&PCAPNG_BYTE_ORDER_MAGIC.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // major
    out.extend_from_slice(&0u16.to_le_bytes()); // minor
    out.extend_from_slice(&(-1i64).to_le_bytes()); // unspecified section len
    out.extend_from_slice(&28u32.to_le_bytes());

    // 2) Interface Description Block (IDB): LINKTYPE_RAW (101), total len = 20 bytes
    out.extend_from_slice(&PCAPNG_IDB_TYPE.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&101u16.to_le_bytes()); // LINKTYPE_RAW (IPv4/IPv6)
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&20u32.to_le_bytes());

    // 3) Enhanced Packet Blocks (EPB)
    for pkt in packets {
        // Hard cap captured header slice at 128 bytes so application body never leaks.
        let cap_slice = pkt
            .header_bytes
            .get(..pkt.header_bytes.len().min(128))
            .unwrap_or(&[]);
        let cap_len = cap_slice.len();
        let pad_len = (4 - (cap_len % 4)) % 4;
        let block_len = (32usize + cap_len + pad_len) as u32;
        let ts_hi = (pkt.ts_micros >> 32) as u32;
        let ts_lo = pkt.ts_micros as u32;

        out.extend_from_slice(&PCAPNG_EPB_TYPE.to_le_bytes());
        out.extend_from_slice(&block_len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // interface_id = 0
        out.extend_from_slice(&ts_hi.to_le_bytes());
        out.extend_from_slice(&ts_lo.to_le_bytes());
        out.extend_from_slice(&(cap_len as u32).to_le_bytes());
        out.extend_from_slice(&pkt.original_len.to_le_bytes());
        let _ = out.write_all(cap_slice);
        out.extend(std::iter::repeat_n(0u8, pad_len));
        out.extend_from_slice(&block_len.to_le_bytes());
    }

    out
}
