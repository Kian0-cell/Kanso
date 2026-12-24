//! `xtls-rprx-vision` and `xtls-rprx-vision-udp443` framing, configurable
//! random padding (`testseed`), and passthrough transition.
//!
//! Verified against `XTLS/Xray-core` `proxy/proxy.go`:
//! - First outgoing block prefixes `16B user_UUID`.
//! - Framed block: `[1B command][2B content_len BE][2B padding_len BE][content][padding]`.
//! - Command constants:
//!   - `0x00` = `CMD_PADDING_CONTINUE`
//!   - `0x01` = `CMD_PADDING_END`
//!   - `0x02` = `CMD_PADDING_DIRECT`

use xo_core::XoError;

/// Continue reading framed Vision blocks.
pub const CMD_PADDING_CONTINUE: u8 = 0x00;
/// End padding on this direction (raw bytes follow).
pub const CMD_PADDING_END: u8 = 0x01;
/// Switch directly to passthrough copy after draining current block.
pub const CMD_PADDING_DIRECT: u8 = 0x02;

/// Configurable Vision padding parameters matching Xray's `testseed: [u32; 4]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XoVisionPaddingConfig {
    /// Content length threshold distinguishing long vs short padding (`testseed[0]`).
    pub threshold: usize,
    /// Minimum padding length added to handshake/short packets below threshold (`testseed[1]`).
    pub long_base: usize,
    /// Random span added on top of `long_base` (`testseed[2]`).
    pub long_rand: usize,
    /// Random span for standard packets above threshold (`testseed[3]`).
    pub short_rand: usize,
}

impl Default for XoVisionPaddingConfig {
    fn default() -> Self {
        Self {
            threshold: 900,
            long_base: 500,
            long_rand: 900,
            short_rand: 256,
        }
    }
}

/// Enforce `xtls-rprx-vision` vs `xtls-rprx-vision-udp443` policy for UDP port 443.
#[must_use]
pub fn allow_udp_443(flow: Option<&str>, dst_port: u16) -> bool {
    if dst_port != 443 {
        return true;
    }
    match flow.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("xtls-rprx-vision") => false,
        Some("xtls-rprx-vision-udp443") => true,
        _ => true,
    }
}

/// Compute randomized padding length within the configured `XoVisionPaddingConfig` bounds.
pub fn compute_padding_len(
    content_len: usize,
    is_tls_handshake: bool,
    cfg: &XoVisionPaddingConfig,
) -> Result<usize, XoError> {
    let mut r = [0u8; 4];
    getrandom::fill(&mut r)
        .map_err(|e| XoError::TransportError(format!("vision padding csprng: {e}")))?;
    let rand_val = u32::from_le_bytes(r) as usize;

    let pad = if is_tls_handshake && content_len < cfg.threshold {
        let extra = if cfg.long_rand > 0 {
            rand_val % cfg.long_rand
        } else {
            0
        };
        cfg.long_base
            .saturating_add(extra)
            .saturating_sub(content_len)
    } else if cfg.short_rand > 0 {
        rand_val % cfg.short_rand
    } else {
        0
    };
    Ok(pad.min(u16::MAX as usize))
}

/// Detect an inner TLS 1.3 Application Data record header (`0x17 0x03 0x03`).
#[must_use]
pub fn is_tls13_app_data(chunk: &[u8]) -> bool {
    chunk.len() >= 3 && chunk.first() == Some(&0x17) && chunk.get(1) == Some(&0x03) && chunk.get(2) == Some(&0x03)
}

/// Stateful encoder/decoder for `xtls-rprx-vision` framing.
#[derive(Debug, Clone)]
pub struct XoVisionCodec {
    uuid: [u8; 16],
    sent_uuid: bool,
    padding_active: bool,
    direct_mode: bool,
    is_tls: bool,
    packets_to_filter: u8,
    cfg: XoVisionPaddingConfig,
}

impl XoVisionCodec {
    /// Construct a Vision codec with configurable padding parameters.
    #[must_use]
    pub fn new(uuid: [u8; 16], cfg: XoVisionPaddingConfig) -> Self {
        Self {
            uuid,
            sent_uuid: false,
            padding_active: true,
            direct_mode: false,
            is_tls: false,
            packets_to_filter: 8,
            cfg,
        }
    }

    /// Returns `true` while outgoing writes must still be wrapped in Vision padding frames.
    /// Flips to `false` once `CMD_PADDING_END` or `CMD_PADDING_DIRECT` is emitted.
    #[must_use]
    pub const fn is_padding_active(&self) -> bool {
        self.padding_active && !self.direct_mode
    }

    /// Returns `true` once `CMD_PADDING_DIRECT` has transitioned to passthrough.
    #[must_use]
    pub const fn is_direct(&self) -> bool {
        self.direct_mode
    }

    /// Choose the next Vision command (`CONTINUE` / `END`) and `long_padding` flag
    /// for an outgoing chunk, aligned with `XTLS/Xray-core` `proxy/proxy.go`.
    #[must_use]
    pub fn classify_outgoing(&mut self, content: &[u8]) -> (u8, bool) {
        if self.packets_to_filter > 0 {
            self.packets_to_filter = self.packets_to_filter.saturating_sub(1);
            if content.len() >= 6
                && content.first() == Some(&0x16)
                && content.get(1) == Some(&0x03)
                && content.get(5) == Some(&0x01)
            {
                self.is_tls = true;
            }
        }

        if !self.is_tls {
            return (CMD_PADDING_END, false);
        }

        // TLS 1.3 Application Data record (`0x17 0x03 0x03`) ends Vision padding cleanly.
        if is_tls13_app_data(content) {
            return (CMD_PADDING_END, true);
        }

        // Coalesced TLS 1.3 ChangeCipherSpec (6B) + Application Data (`0x17 0x03 0x03`).
        if content.len() >= 9
            && content.get(..6) == Some(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
            && content.get(6..9) == Some(&[0x17, 0x03, 0x03])
        {
            return (CMD_PADDING_END, true);
        }

        if self.packets_to_filter == 0 {
            return (CMD_PADDING_END, true);
        }

        (CMD_PADDING_CONTINUE, true)
    }

    /// Encode one outgoing Vision block (injecting UUID on first frame, ending padding
    /// on `CMD_PADDING_END` or switching to direct mode on `CMD_PADDING_DIRECT`).
    pub fn encode_block(&mut self, content: &[u8], command: u8) -> Result<Vec<u8>, XoError> {
        self.encode_block_with_hint(content, command, command == CMD_PADDING_CONTINUE)
    }

    /// Encode one outgoing Vision block with an explicit `long_padding` hint.
    pub fn encode_block_with_hint(
        &mut self,
        content: &[u8],
        command: u8,
        long_padding: bool,
    ) -> Result<Vec<u8>, XoError> {
        if !self.padding_active || self.direct_mode {
            return Ok(content.to_vec());
        }
        let content_len = content.len().min(u16::MAX as usize);
        let pad_len = compute_padding_len(content_len, long_padding, &self.cfg)?;
        let prefix_len = if self.sent_uuid { 0 } else { 16 };
        let mut out = Vec::with_capacity(prefix_len + 5 + content_len + pad_len);
        if !self.sent_uuid {
            out.extend_from_slice(&self.uuid);
            self.sent_uuid = true;
        }
        out.push(command);
        out.extend_from_slice(&(content_len as u16).to_be_bytes());
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        if let Some(slice) = content.get(..content_len) {
            out.extend_from_slice(slice);
        }
        if pad_len > 0 {
            let pad_start = out.len();
            out.resize(pad_start + pad_len, 0);
            if let Some(pad_slice) = out.get_mut(pad_start..) {
                getrandom::fill(pad_slice)
                    .map_err(|e| XoError::TransportError(format!("vision pad fill: {e}")))?;
            }
        }
        if command == CMD_PADDING_END {
            self.padding_active = false;
        } else if command == CMD_PADDING_DIRECT {
            self.padding_active = false;
            self.direct_mode = true;
        }
        Ok(out)
    }

    /// Decode a framed Vision block, returning `(command, content, bytes_consumed)`.
    pub fn decode_block(
        buf: &[u8],
        expect_uuid: Option<&[u8; 16]>,
    ) -> Result<Option<(u8, Vec<u8>, usize)>, XoError> {
        let mut off = 0usize;
        if let Some(exp) = expect_uuid {
            if buf.len() < 16 + 5 {
                return Ok(None);
            }
            let got = buf.get(..16).unwrap_or(&[]);
            if got != exp {
                return Err(XoError::ProxyAuthFailed("Vision UUID prefix mismatch".into()));
            }
            off = 16;
        } else if buf.len() < 5 {
            return Ok(None);
        }

        let cmd = *buf
            .get(off)
            .ok_or_else(|| XoError::TransportError("missing Vision cmd".into()))?;
        let clen = u16::from_be_bytes([
            buf.get(off + 1).copied().unwrap_or(0),
            buf.get(off + 2).copied().unwrap_or(0),
        ]) as usize;
        let plen = u16::from_be_bytes([
            buf.get(off + 3).copied().unwrap_or(0),
            buf.get(off + 4).copied().unwrap_or(0),
        ]) as usize;

        let content_start = off
            .checked_add(5)
            .ok_or_else(|| XoError::TransportError("Vision header overflow".into()))?;
        let content_end = content_start
            .checked_add(clen)
            .ok_or_else(|| XoError::TransportError("Vision content overflow".into()))?;
        let total = content_end
            .checked_add(plen)
            .ok_or_else(|| XoError::TransportError("Vision padding overflow".into()))?;
        if buf.len() < total {
            return Ok(None);
        }
        let content = buf
            .get(content_start..content_end)
            .ok_or_else(|| XoError::TransportError("Vision content slice error".into()))?
            .to_vec();
        Ok(Some((cmd, content, total)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn vision_udp443_policy_random_padding_and_direct_transition() {
        assert!(!allow_udp_443(Some("xtls-rprx-vision"), 443));
        assert!(allow_udp_443(Some("xtls-rprx-vision-udp443"), 443));
        assert!(allow_udp_443(Some("xtls-rprx-vision"), 8443));

        let uuid = [0x11u8; 16];
        let mut codec = XoVisionCodec::new(uuid, XoVisionPaddingConfig::default());
        let b1 = codec.encode_block(b"clienthello", CMD_PADDING_CONTINUE).unwrap();
        let (cmd1, content1, consumed1) = XoVisionCodec::decode_block(&b1, Some(&uuid)).unwrap().unwrap();
        assert_eq!(cmd1, CMD_PADDING_CONTINUE);
        assert_eq!(content1, b"clienthello");
        assert_eq!(consumed1, b1.len());
        assert!(!codec.is_direct());

        // Subsequent block transitions to direct passthrough
        let b2 = codec.encode_block(b"app-data", CMD_PADDING_DIRECT).unwrap();
        let (cmd2, content2, _) = XoVisionCodec::decode_block(&b2, None).unwrap().unwrap();
        assert_eq!(cmd2, CMD_PADDING_DIRECT);
        assert_eq!(content2, b"app-data");
        assert!(codec.is_direct());

        // Once direct, bytes pass through raw without framing overhead
        assert_eq!(codec.encode_block(b"raw!", CMD_PADDING_DIRECT).unwrap(), b"raw!");
    }

    #[test]
    fn vision_tls_and_non_tls_end_padding_without_double_framing() {
        let uuid = [0x22u8; 16];
        // TLS flow: ClientHello -> CONTINUE, CCS+AppData -> END, subsequent write -> raw
        let mut tls_codec = XoVisionCodec::new(uuid, XoVisionPaddingConfig::default());
        let ch = [0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00];
        let (cmd1, long1) = tls_codec.classify_outgoing(&ch);
        assert_eq!(cmd1, CMD_PADDING_CONTINUE);
        assert!(long1);
        assert!(tls_codec.is_padding_active());
        let f1 = tls_codec.encode_block_with_hint(&ch, cmd1, long1).unwrap();
        let (dcmd1, dc1, _) = XoVisionCodec::decode_block(&f1, Some(&uuid)).unwrap().unwrap();
        assert_eq!(dcmd1, CMD_PADDING_CONTINUE);
        assert_eq!(dc1, ch);
        assert!(tls_codec.is_padding_active());

        let ccs_app = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb];
        let (cmd2, long2) = tls_codec.classify_outgoing(&ccs_app);
        assert_eq!(cmd2, CMD_PADDING_END);
        assert!(long2);
        let f2 = tls_codec.encode_block_with_hint(&ccs_app, cmd2, long2).unwrap();
        let (dcmd2, dc2, _) = XoVisionCodec::decode_block(&f2, None).unwrap().unwrap();
        assert_eq!(dcmd2, CMD_PADDING_END);
        assert_eq!(dc2, ccs_app);
        assert!(!tls_codec.is_padding_active());

        // Subsequent TLS app data passes through completely unframed
        let raw_next = b"\x17\x03\x03\x00\x03xyz";
        assert_eq!(
            tls_codec.encode_block_with_hint(raw_next, CMD_PADDING_END, false).unwrap(),
            raw_next
        );

        // Non-TLS flow: first HTTP write -> END, second write -> raw
        let mut http_codec = XoVisionCodec::new(uuid, XoVisionPaddingConfig::default());
        let req1 = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (hcmd1, hlong1) = http_codec.classify_outgoing(req1);
        assert_eq!(hcmd1, CMD_PADDING_END);
        assert!(!hlong1);
        let hf1 = http_codec.encode_block_with_hint(req1, hcmd1, hlong1).unwrap();
        let (hd1, hc1, _) = XoVisionCodec::decode_block(&hf1, Some(&uuid)).unwrap().unwrap();
        assert_eq!(hd1, CMD_PADDING_END);
        assert_eq!(hc1, req1);
        assert!(!http_codec.is_padding_active());
    }
}
