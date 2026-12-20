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
    direct_mode: bool,
    cfg: XoVisionPaddingConfig,
}

impl XoVisionCodec {
    /// Construct a Vision codec with configurable padding parameters.
    #[must_use]
    pub fn new(uuid: [u8; 16], cfg: XoVisionPaddingConfig) -> Self {
        Self {
            uuid,
            sent_uuid: false,
            direct_mode: false,
            cfg,
        }
    }

    /// Returns `true` once `CMD_PADDING_DIRECT` has transitioned to passthrough.
    #[must_use]
    pub const fn is_direct(&self) -> bool {
        self.direct_mode
    }

    /// Encode one outgoing Vision block (injecting UUID on first frame, switching to direct when told).
    pub fn encode_block(&mut self, content: &[u8], command: u8) -> Result<Vec<u8>, XoError> {
        if self.direct_mode {
            return Ok(content.to_vec());
        }
        let content_len = content.len().min(u16::MAX as usize);
        let pad_len = compute_padding_len(
            content_len,
            command == CMD_PADDING_CONTINUE,
            &self.cfg,
        )?;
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
        let mut padding = vec![0u8; pad_len];
        if pad_len > 0 {
            getrandom::fill(&mut padding)
                .map_err(|e| XoError::TransportError(format!("vision pad fill: {e}")))?;
            out.extend_from_slice(&padding);
        }
        if command == CMD_PADDING_DIRECT {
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
}
