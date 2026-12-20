//! Safe TLS record cross-packet reassembler and ClientHello metadata parser.
//!
//! Hybrid post-quantum `X25519MLKEM768` ClientHello packets regularly exceed a single
//! TCP MTU (~1360-1400 bytes). `XoTlsRecordReassembler` safely buffers fragmented
//! chunks up to a hard 64 KiB cap without panicking or allocating unboundedly.

use xo_core::XoError;

use crate::profile::is_grease;
use crate::provider::GROUP_X25519_MLKEM768;

/// Hard upper bound for a single reassembled TLS handshake record (64 KiB).
pub const MAX_TLS_RECORD_BYTES: usize = 65_536;

/// Parsed high-level ClientHello inspection fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoParsedClientHello {
    /// Whether SNI extension (`0x0000`) carried a hostname.
    pub sni: Option<String>,
    /// Negotiated ALPN protocol list (`0x0010`).
    pub alpn: Vec<String>,
    /// Non-GREASE cipher suites.
    pub cipher_suites: Vec<u16>,
    /// Non-GREASE extension IDs in wire order.
    pub extensions: Vec<u16>,
    /// Non-GREASE `supported_groups` (`0x000a`).
    pub supported_groups: Vec<u16>,
    /// Whether `X25519MLKEM768` (`0x11ec`) appeared in `supported_groups` or `key_share`.
    pub has_x25519_mlkem768: bool,
    /// ClientHello 32-byte random field.
    pub random: [u8; 32],
    /// SessionID bytes (up to 32B).
    pub session_id: Vec<u8>,
}

/// Incremental reassembler that collects arbitrary TCP chunks into one complete TLS record.
#[derive(Debug, Default)]
pub struct XoTlsRecordReassembler {
    buf: Vec<u8>,
    expected_total: Option<usize>,
}

impl XoTlsRecordReassembler {
    /// Create an empty reassembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a TCP chunk. Returns `Ok(Some(complete_record))` once the full TLS record
    /// (`5 + body_len` bytes) is assembled, `Ok(None)` when more bytes are needed, or
    /// `Err(XoError::TlsMalformedRecord)` on invalid/oversized headers.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, XoError> {
        let new_len = self
            .buf
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| XoError::TlsMalformedRecord("record buffer length overflow".into()))?;
        if new_len > MAX_TLS_RECORD_BYTES {
            return Err(XoError::TlsMalformedRecord(format!(
                "tls record exceeds {MAX_TLS_RECORD_BYTES} byte limit"
            )));
        }
        self.buf.extend_from_slice(chunk);

        if self.expected_total.is_none() && self.buf.len() >= 5 {
            let content_type = self.buf.first().copied().unwrap_or(0);
            let major = self.buf.get(1).copied().unwrap_or(0);
            let minor = self.buf.get(2).copied().unwrap_or(0);
            let len_hi = self.buf.get(3).copied().unwrap_or(0);
            let len_lo = self.buf.get(4).copied().unwrap_or(0);
            if content_type != 0x16 {
                return Err(XoError::TlsMalformedRecord(format!(
                    "expected TLS handshake record (0x16), got 0x{content_type:02x}"
                )));
            }
            if major != 0x03 || minor > 0x04 {
                return Err(XoError::TlsMalformedRecord(format!(
                    "unsupported TLS record version {major}.{minor}"
                )));
            }
            let body_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
            let total = 5usize
                .checked_add(body_len)
                .ok_or_else(|| XoError::TlsMalformedRecord("record total overflow".into()))?;
            if total > MAX_TLS_RECORD_BYTES || body_len < 4 {
                return Err(XoError::TlsMalformedRecord(format!(
                    "invalid TLS record body length {body_len}"
                )));
            }
            self.expected_total = Some(total);
        }

        if let Some(total) = self.expected_total
            && self.buf.len() >= total
        {
            let record = self
                .buf
                .get(..total)
                .ok_or_else(|| XoError::TlsMalformedRecord("slice out of bounds".into()))?
                .to_vec();
            self.buf.clear();
            self.expected_total = None;
            return Ok(Some(record));
        }

        Ok(None)
    }
}

/// Safely parse a complete TLS handshake record containing a ClientHello.
pub fn parse_client_hello(tls_record: &[u8]) -> Result<XoParsedClientHello, XoError> {
    if tls_record.len() < 9 {
        return Err(XoError::TlsMalformedRecord("record too short for ClientHello".into()));
    }
    if tls_record.first().copied() != Some(0x16) {
        return Err(XoError::TlsMalformedRecord("not a handshake record".into()));
    }
    let rec_len = read_u16_be(tls_record, 3)? as usize;
    let rec_end = 5usize
        .checked_add(rec_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("record length overflow".into()))?;
    let hs = tls_record
        .get(5..rec_end)
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated TLS record body".into()))?;
    if hs.first().copied() != Some(0x01) {
        return Err(XoError::TlsMalformedRecord("handshake message is not ClientHello".into()));
    }
    let hs_len = (usize::from(hs.get(1).copied().unwrap_or(0)) << 16)
        | (usize::from(hs.get(2).copied().unwrap_or(0)) << 8)
        | usize::from(hs.get(3).copied().unwrap_or(0));
    let hs_end = 4usize
        .checked_add(hs_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("handshake len overflow".into()))?;
    let body = hs
        .get(4..hs_end)
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated ClientHello body".into()))?;

    // legacy_version (2) + random (32)
    let random_slice = body
        .get(2..34)
        .ok_or_else(|| XoError::TlsMalformedRecord("missing ClientHello random".into()))?;
    let mut random = [0u8; 32];
    random.copy_from_slice(random_slice);
    let mut off = 34usize;

    // session_id
    let sid_len = *body
        .get(off)
        .ok_or_else(|| XoError::TlsMalformedRecord("missing session_id len".into()))?
        as usize;
    off = off
        .checked_add(1)
        .ok_or_else(|| XoError::TlsMalformedRecord("sid offset overflow".into()))?;
    let sid_end = off
        .checked_add(sid_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("sid end overflow".into()))?;
    let session_id = body
        .get(off..sid_end)
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated session_id".into()))?
        .to_vec();
    off = sid_end;

    // cipher_suites
    let cs_len = read_u16_be(body, off)? as usize;
    if !cs_len.is_multiple_of(2) {
        return Err(XoError::TlsMalformedRecord("cipher_suites len not even".into()));
    }
    off = off
        .checked_add(2)
        .ok_or_else(|| XoError::TlsMalformedRecord("cs offset overflow".into()))?;
    let cs_end = off
        .checked_add(cs_len)
        .ok_or_else(|| XoError::TlsMalformedRecord("cs end overflow".into()))?;
    let mut cipher_suites = Vec::new();
    let mut ci = off;
    while ci < cs_end {
        let cs = read_u16_be(body, ci)?;
        if !is_grease(cs) {
            cipher_suites.push(cs);
        }
        ci = ci
            .checked_add(2)
            .ok_or_else(|| XoError::TlsMalformedRecord("cs iter overflow".into()))?;
    }
    off = cs_end;

    // compression_methods
    let comp_len = *body
        .get(off)
        .ok_or_else(|| XoError::TlsMalformedRecord("missing compression len".into()))?
        as usize;
    off = off
        .checked_add(1)
        .and_then(|x| x.checked_add(comp_len))
        .ok_or_else(|| XoError::TlsMalformedRecord("compression overflow".into()))?;
    if off > body.len() {
        return Err(XoError::TlsMalformedRecord("truncated compression methods".into()));
    }

    let mut sni = None;
    let mut alpn = Vec::new();
    let mut extensions = Vec::new();
    let mut supported_groups = Vec::new();
    let mut has_x25519_mlkem768 = false;

    if off < body.len() {
        let ext_len = read_u16_be(body, off)? as usize;
        off = off
            .checked_add(2)
            .ok_or_else(|| XoError::TlsMalformedRecord("ext offset overflow".into()))?;
        let ext_end = off
            .checked_add(ext_len)
            .ok_or_else(|| XoError::TlsMalformedRecord("ext end overflow".into()))?;
        if ext_end > body.len() {
            return Err(XoError::TlsMalformedRecord("extensions exceed ClientHello body".into()));
        }

        while off < ext_end {
            let ext_type = read_u16_be(body, off)?;
            let elen = read_u16_be(body, off + 2)? as usize;
            let data_start = off
                .checked_add(4)
                .ok_or_else(|| XoError::TlsMalformedRecord("ext data start overflow".into()))?;
            let data_end = data_start
                .checked_add(elen)
                .ok_or_else(|| XoError::TlsMalformedRecord("ext data end overflow".into()))?;
            if data_end > ext_end {
                return Err(XoError::TlsMalformedRecord("extension payload out of bounds".into()));
            }
            let data = body
                .get(data_start..data_end)
                .ok_or_else(|| XoError::TlsMalformedRecord("missing extension data".into()))?;

            if !is_grease(ext_type) {
                extensions.push(ext_type);
            }
            match ext_type {
                // SNI
                0x0000 => {
                    sni = parse_sni_ext(data);
                }
                // supported_groups
                0x000a => {
                    if let Ok(list_len) = read_u16_be(data, 0) {
                        let mut gi = 2usize;
                        let g_end = 2usize.saturating_add(list_len as usize).min(data.len());
                        while gi + 2 <= g_end {
                            if let Ok(g) = read_u16_be(data, gi) {
                                if g == GROUP_X25519_MLKEM768 {
                                    has_x25519_mlkem768 = true;
                                }
                                if !is_grease(g) {
                                    supported_groups.push(g);
                                }
                            }
                            gi += 2;
                        }
                    }
                }
                // ALPN
                0x0010 => {
                    if let Ok(list_len) = read_u16_be(data, 0) {
                        let mut ai = 2usize;
                        let a_end = 2usize.saturating_add(list_len as usize).min(data.len());
                        while ai < a_end {
                            let plen = *data.get(ai).unwrap_or(&0) as usize;
                            ai += 1;
                            if let Some(p_bytes) = data.get(ai..ai.saturating_add(plen))
                                && let Ok(p_str) = std::str::from_utf8(p_bytes)
                            {
                                alpn.push(p_str.to_owned());
                            }
                            ai = ai.saturating_add(plen);
                        }
                    }
                }
                // key_share (0x0033)
                0x0033 => {
                    if let Ok(ks_len) = read_u16_be(data, 0) {
                        let mut ki = 2usize;
                        let k_end = 2usize.saturating_add(ks_len as usize).min(data.len());
                        while ki + 4 <= k_end {
                            let group = read_u16_be(data, ki).unwrap_or(0);
                            let entry_len = read_u16_be(data, ki + 2).unwrap_or(0) as usize;
                            if group == GROUP_X25519_MLKEM768 {
                                has_x25519_mlkem768 = true;
                            }
                            ki = ki.saturating_add(4).saturating_add(entry_len);
                        }
                    }
                }
                _ => {}
            }
            off = data_end;
        }
    }

    Ok(XoParsedClientHello {
        sni,
        alpn,
        cipher_suites,
        extensions,
        supported_groups,
        has_x25519_mlkem768,
        random,
        session_id,
    })
}

fn parse_sni_ext(data: &[u8]) -> Option<String> {
    let list_len = read_u16_be(data, 0).ok()? as usize;
    let end = 2usize.checked_add(list_len)?.min(data.len());
    let mut off = 2usize;
    while off + 3 <= end {
        let name_type = *data.get(off)?;
        let nlen = read_u16_be(data, off + 1).ok()? as usize;
        let ns = off.checked_add(3)?;
        let ne = ns.checked_add(nlen)?;
        if name_type == 0 {
            let bytes = data.get(ns..ne)?;
            return std::str::from_utf8(bytes).ok().map(str::to_owned);
        }
        off = ne;
    }
    None
}

fn read_u16_be(bytes: &[u8], off: usize) -> Result<u16, XoError> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| XoError::TlsMalformedRecord("u16 offset overflow".into()))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| XoError::TlsMalformedRecord("truncated u16".into()))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| XoError::TlsMalformedRecord("invalid u16 slice".into()))?;
    Ok(u16::from_be_bytes(arr))
}
