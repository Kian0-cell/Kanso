//! Compact binary statistics delta batch (`xo-stat-{boot_id}-{batch_seq}.bin`)
//! with 64-byte header (`XOSTAT` magic + SHA-256 payload integrity verification).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xo_core::XoError;

/// Fixed magic bytes identifying a `xo-stat-*.bin` batch file.
pub const XO_STAT_MAGIC: &[u8; 6] = b"XOSTAT";
/// Current batch format version.
pub const XO_STAT_FORMAT_VERSION: u16 = 1;
/// Fixed header size in bytes (64B).
pub const XO_STAT_HEADER_LEN: usize = 64;

/// Single incremental traffic counter row flushed by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStatDeltaRow {
    /// Unix epoch hour bucket (`unix_secs / 3600`).
    pub hour_bucket: i64,
    /// Network type (`1` = TCP, `2` = UDP).
    pub net_type: u8,
    /// Normalized eTLD+1 or host key.
    pub domain_key: String,
    /// Optional executable name (Windows only; `None` on iOS).
    pub process_name: Option<String>,
    /// Stable outbound node key/label.
    pub node_key: String,
    /// Group key/label.
    pub group_key: String,
    /// Action code (`0` = DIRECT, `1` = PROXY, `2` = REJECT, `3` = REWRITE).
    pub action: u8,
    /// Uploaded bytes delta.
    pub bytes_up: u64,
    /// Downloaded bytes delta.
    pub bytes_down: u64,
    /// Connection count delta.
    pub conn_count: u64,
    /// Blocked connection count delta.
    pub blocked_count: u64,
    /// Rewritten request count delta.
    pub rewritten_count: u64,
}

/// Decoded `xo-stat-{boot_id}-{batch_seq}.bin` file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoStatBatch {
    /// Monotonic daemon boot session identifier.
    pub boot_id: u64,
    /// Monotonic batch sequence number within `boot_id`.
    pub batch_seq: u64,
    /// Delta rows verified against SHA-256 checksum.
    pub rows: Vec<XoStatDeltaRow>,
}

impl XoStatBatch {
    /// Canonical batch filename (`xo-stat-{boot_id}-{batch_seq}.bin`).
    #[must_use]
    pub fn filename(&self) -> String {
        format!("xo-stat-{}-{}.bin", self.boot_id, self.batch_seq)
    }

    /// Encode header + SHA-256 + `postcard` payload into bytes.
    pub fn encode(&self) -> Result<Vec<u8>, XoError> {
        let payload = postcard::to_allocvec(&self.rows)
            .map_err(|e| XoError::IpcProtocol(format!("encode stat batch: {e}")))?;
        let count_u32 = u32::try_from(self.rows.len())
            .map_err(|_| XoError::IpcProtocol("stat batch row count > u32::MAX".into()))?;
        let digest = Sha256::digest(&payload);

        // 64B header layout:
        // [0..6]   magic ("XOSTAT")
        // [6..8]   format_version (u16 LE)
        // [8..16]  boot_id (u64 LE)
        // [16..24] batch_seq (u64 LE)
        // [24..28] entry_count (u32 LE)
        // [28..32] reserved (0)
        // [32..64] payload_sha256
        let mut out = Vec::with_capacity(XO_STAT_HEADER_LEN.saturating_add(payload.len()));
        out.extend_from_slice(XO_STAT_MAGIC);
        out.extend_from_slice(&XO_STAT_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.boot_id.to_le_bytes());
        out.extend_from_slice(&self.batch_seq.to_le_bytes());
        out.extend_from_slice(&count_u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&digest);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Strictly validate header magic, version, SHA-256, and row count before returning.
    pub fn decode(raw: &[u8]) -> Result<Self, XoError> {
        let hdr = raw
            .get(..XO_STAT_HEADER_LEN)
            .ok_or_else(|| XoError::BinCorrupt("xo-stat file smaller than 64B header".into()))?;
        if hdr.get(..6) != Some(XO_STAT_MAGIC.as_slice()) {
            return Err(XoError::BinMagic);
        }
        let &[v0, v1] = hdr.get(6..8).ok_or_else(|| XoError::BinCorrupt("missing version".into()))? else {
            return Err(XoError::BinCorrupt("invalid version slice".into()));
        };
        let ver = u16::from_le_bytes([v0, v1]);
        if ver != XO_STAT_FORMAT_VERSION {
            return Err(XoError::BinVersion(ver));
        }
        let &[b0, b1, b2, b3, b4, b5, b6, b7] =
            hdr.get(8..16).ok_or_else(|| XoError::BinCorrupt("missing boot_id".into()))?
        else {
            return Err(XoError::BinCorrupt("invalid boot_id slice".into()));
        };
        let boot_id = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);

        let &[s0, s1, s2, s3, s4, s5, s6, s7] =
            hdr.get(16..24).ok_or_else(|| XoError::BinCorrupt("missing batch_seq".into()))?
        else {
            return Err(XoError::BinCorrupt("invalid batch_seq slice".into()));
        };
        let batch_seq = u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);

        let &[c0, c1, c2, c3] =
            hdr.get(24..28).ok_or_else(|| XoError::BinCorrupt("missing entry_count".into()))?
        else {
            return Err(XoError::BinCorrupt("invalid entry_count slice".into()));
        };
        let expected_count = u32::from_le_bytes([c0, c1, c2, c3]) as usize;

        let expected_hash = hdr
            .get(32..64)
            .ok_or_else(|| XoError::BinCorrupt("missing sha256".into()))?;
        let payload = raw
            .get(XO_STAT_HEADER_LEN..)
            .ok_or_else(|| XoError::BinCorrupt("missing payload".into()))?;

        let actual_hash = Sha256::digest(payload);
        if actual_hash.as_slice() != expected_hash {
            return Err(XoError::BinChecksum);
        }

        let rows: Vec<XoStatDeltaRow> = postcard::from_bytes(payload)
            .map_err(|e| XoError::BinCorrupt(format!("decode stat rows: {e}")))?;
        if rows.len() != expected_count {
            return Err(XoError::BinCorrupt(format!(
                "stat batch row count mismatch: header={expected_count}, actual={}",
                rows.len()
            )));
        }

        Ok(Self {
            boot_id,
            batch_seq,
            rows,
        })
    }
}
