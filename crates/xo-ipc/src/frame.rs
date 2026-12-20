//! Compact binary frame codec:
//! `[u32 LE body_len][u16 LE msg_type][u64 LE req_id][postcard payload]`
//!
//! `body_len` equals `HEADER_AFTER_LEN (10) + payload.len()`. Both endpoints
//! enforce `XO_IPC_MAX_CONTROL_FRAME` (256 KiB payload cap) **before** allocating
//! to neutralize oversized-length OOM attacks.

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xo_core::XoError;

/// Fixed bytes after the 4-byte length prefix (`u16 msg_type` + `u64 req_id`).
pub const XO_IPC_SUBHEADER_LEN: usize = 10;
/// Total frame header length (`u32 body_len` + `u16 msg_type` + `u64 req_id`).
pub const XO_IPC_HEADER_LEN: usize = 14;
/// Maximum allowed control-frame payload size (256 KiB).
pub const XO_IPC_MAX_CONTROL_FRAME: usize = 256 * 1024;

/// Decoded raw IPC frame prior to typed payload deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoIpcRawFrame {
    /// Numeric message type identifier.
    pub msg_type: u16,
    /// `0` for server-initiated push events; `> 0` for RPC request/response correlation.
    pub req_id: u64,
    /// `postcard`-encoded payload bytes.
    pub payload: Vec<u8>,
}

impl XoIpcRawFrame {
    /// Serialize a typed payload with `postcard 1.2.0` (`alloc`, zero `heapless` v0.7).
    pub fn encode_typed<T: Serialize>(msg_type: u16, req_id: u64, value: &T) -> Result<Self, XoError> {
        let payload = postcard::to_allocvec(value)
            .map_err(|e| XoError::IpcProtocol(format!("postcard encode: {e}")))?;
        if payload.len() > XO_IPC_MAX_CONTROL_FRAME {
            return Err(XoError::IpcFrameTooLarge {
                size: payload.len(),
                max: XO_IPC_MAX_CONTROL_FRAME,
            });
        }
        Ok(Self {
            msg_type,
            req_id,
            payload,
        })
    }

    /// Deserialize the payload bytes into `T` strictly using `postcard`.
    pub fn decode_typed<T: DeserializeOwned>(&self) -> Result<T, XoError> {
        postcard::from_bytes(&self.payload)
            .map_err(|e| XoError::IpcProtocol(format!("postcard decode: {e}")))
    }

    /// Serialize header + payload into a single contiguous wire buffer.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, XoError> {
        if self.payload.len() > XO_IPC_MAX_CONTROL_FRAME {
            return Err(XoError::IpcFrameTooLarge {
                size: self.payload.len(),
                max: XO_IPC_MAX_CONTROL_FRAME,
            });
        }
        let body_len = XO_IPC_SUBHEADER_LEN
            .checked_add(self.payload.len())
            .ok_or_else(|| XoError::IpcProtocol("frame length overflow".into()))?;
        let body_u32 = u32::try_from(body_len)
            .map_err(|_| XoError::IpcProtocol("frame length > u32::MAX".into()))?;

        let mut out = Vec::with_capacity(
            XO_IPC_HEADER_LEN.saturating_add(self.payload.len()),
        );
        out.extend_from_slice(&body_u32.to_le_bytes());
        out.extend_from_slice(&self.msg_type.to_le_bytes());
        out.extend_from_slice(&self.req_id.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode a single complete frame from an in-memory slice (strict bounds checks).
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, XoError> {
        let len_bytes = raw
            .get(0..4)
            .ok_or_else(|| XoError::IpcProtocol("truncated frame length".into()))?;
        let &[l0, l1, l2, l3] = len_bytes else {
            return Err(XoError::IpcProtocol("invalid frame length slice".into()));
        };
        let body_len = usize::try_from(u32::from_le_bytes([l0, l1, l2, l3]))
            .map_err(|_| XoError::IpcProtocol("frame len overflow".into()))?;
        if body_len < XO_IPC_SUBHEADER_LEN {
            return Err(XoError::IpcProtocol(format!(
                "frame body_len {body_len} < {XO_IPC_SUBHEADER_LEN}"
            )));
        }
        let payload_len = body_len
            .checked_sub(XO_IPC_SUBHEADER_LEN)
            .ok_or_else(|| XoError::IpcProtocol("payload length underflow".into()))?;
        if payload_len > XO_IPC_MAX_CONTROL_FRAME {
            return Err(XoError::IpcFrameTooLarge {
                size: payload_len,
                max: XO_IPC_MAX_CONTROL_FRAME,
            });
        }
        let total = 4usize
            .checked_add(body_len)
            .ok_or_else(|| XoError::IpcProtocol("frame total overflow".into()))?;
        if raw.len() < total {
            return Err(XoError::IpcProtocol(format!(
                "truncated frame: got {} bytes, need {total}",
                raw.len()
            )));
        }

        let &[t0, t1] = raw
            .get(4..6)
            .ok_or_else(|| XoError::IpcProtocol("truncated msg_type".into()))?
        else {
            return Err(XoError::IpcProtocol("invalid msg_type slice".into()));
        };
        let &[r0, r1, r2, r3, r4, r5, r6, r7] = raw
            .get(6..14)
            .ok_or_else(|| XoError::IpcProtocol("truncated req_id".into()))?
        else {
            return Err(XoError::IpcProtocol("invalid req_id slice".into()));
        };
        let payload = raw
            .get(XO_IPC_HEADER_LEN..total)
            .ok_or_else(|| XoError::IpcProtocol("payload slice out of bounds".into()))?
            .to_vec();

        Ok(Self {
            msg_type: u16::from_le_bytes([t0, t1]),
            req_id: u64::from_le_bytes([r0, r1, r2, r3, r4, r5, r6, r7]),
            payload,
        })
    }
}

/// Read one framed message from an async reader, enforcing `XO_IPC_MAX_CONTROL_FRAME`
/// **before** allocating the payload buffer.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<XoIpcRawFrame, XoError> {
    let mut hdr = [0u8; XO_IPC_HEADER_LEN];
    if let Err(e) = reader.read_exact(&mut hdr).await {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(XoError::IpcDisconnected("eof reading frame header".into()));
        }
        return Err(XoError::Io(format!("read ipc frame header: {e}")));
    }

    let body_len = usize::try_from(u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]))
        .map_err(|_| XoError::IpcProtocol("frame len overflow".into()))?;
    if body_len < XO_IPC_SUBHEADER_LEN {
        return Err(XoError::IpcProtocol(format!(
            "invalid ipc body_len {body_len} < {XO_IPC_SUBHEADER_LEN}"
        )));
    }
    let payload_len = body_len
        .checked_sub(XO_IPC_SUBHEADER_LEN)
        .ok_or_else(|| XoError::IpcProtocol("payload len underflow".into()))?;
    if payload_len > XO_IPC_MAX_CONTROL_FRAME {
        return Err(XoError::IpcFrameTooLarge {
            size: payload_len,
            max: XO_IPC_MAX_CONTROL_FRAME,
        });
    }

    let msg_type = u16::from_le_bytes([hdr[4], hdr[5]]);
    let req_id = u64::from_le_bytes([
        hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13],
    ]);

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0
        && let Err(e) = reader.read_exact(&mut payload).await
    {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(XoError::IpcDisconnected("eof reading frame payload".into()));
        }
        return Err(XoError::Io(format!("read ipc frame payload: {e}")));
    }

    Ok(XoIpcRawFrame {
        msg_type,
        req_id,
        payload,
    })
}

/// Write a framed message atomically to an async writer and flush.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &XoIpcRawFrame,
) -> Result<(), XoError> {
    let bytes = frame.to_wire_bytes()?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| XoError::IpcDisconnected(format!("write ipc frame: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| XoError::IpcDisconnected(format!("flush ipc frame: {e}")))?;
    Ok(())
}
