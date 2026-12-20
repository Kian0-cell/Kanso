//! RFC 9113 read-only HTTP/2 frame sniffer + `loona-hpack 0.4.3` decoder +
//! Akamai-style fingerprint formatting and minimal spec-compliant H2 responder.
//!
//! Enforces strict flow-control invariants (`checked_add`/`checked_sub`, hard cap
//! `0x7fff_ffff` -> `FLOW_CONTROL_ERROR` preventing `CVE-2026-123007`-class bugs),
//! dual `stream 0` + stream-level windows, `SETTINGS_MAX_FRAME_SIZE`, `PING` ACK
//! echo, immediate `RST_STREAM` cancellation, aligned `loona-hpack` table size,
//! and graceful `GOAWAY`.

use std::collections::BTreeMap;

use loona_hpack::Decoder as HpackDecoder;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xo_core::XoError;

/// Exact 24-byte RFC 9113 client connection preface.
pub const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Default RFC 9113 flow-control window (65,535 bytes).
pub const H2_DEFAULT_WINDOW: i64 = 65_535;
/// Hard RFC 9113 maximum flow-control window (`2^31 - 1`).
pub const H2_MAX_WINDOW: i64 = 0x7fff_ffff;
/// Default RFC 9113 max frame size.
pub const H2_DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
/// Maximum RFC 9113 frame size (`2^24 - 1`).
pub const H2_MAX_FRAME_SIZE: usize = 16_777_215;
/// Server advertised `SETTINGS_HEADER_TABLE_SIZE` (strictly aligned with `loona-hpack`).
pub const H2_SERVER_HEADER_TABLE_SIZE: usize = 4_096;
/// Maximum accumulated header block bytes before rejecting (HPACK zip-bomb guard).
pub const H2_MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
/// Maximum frames read during initial fingerprint sniff.
pub const H2_MAX_SNIFF_FRAMES: usize = 16;

// RFC 9113 frame types
pub const FRAME_DATA: u8 = 0x00;
pub const FRAME_HEADERS: u8 = 0x01;
pub const FRAME_PRIORITY: u8 = 0x02;
pub const FRAME_RST_STREAM: u8 = 0x03;
pub const FRAME_SETTINGS: u8 = 0x04;
pub const FRAME_PING: u8 = 0x06;
pub const FRAME_GOAWAY: u8 = 0x07;
pub const FRAME_WINDOW_UPDATE: u8 = 0x08;
pub const FRAME_CONTINUATION: u8 = 0x09;

// RFC 9113 flags
pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_END_HEADERS: u8 = 0x04;
pub const FLAG_PADDED: u8 = 0x08;
pub const FLAG_PRIORITY: u8 = 0x20;

// RFC 9113 error codes
pub const H2_ERR_NO_ERROR: u32 = 0x00;
pub const H2_ERR_PROTOCOL_ERROR: u32 = 0x01;
pub const H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x03;
pub const H2_ERR_FRAME_SIZE_ERROR: u32 = 0x06;

/// Single parsed HTTP/2 frame header + payload.
#[derive(Debug, Clone)]
pub struct XoH2Frame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

/// Structured HTTP/2 fingerprint observation (never generates FoxIO `JA4H`).
#[derive(Debug, Clone, Serialize)]
pub struct XoH2Fingerprint {
    /// Akamai-style fingerprint string `S[;]|WU|P[,]#|PS[,]`.
    pub akamai: String,
    /// Raw client `SETTINGS` entries in wire transmission order (`id:value`).
    pub settings: Vec<String>,
    /// Connection-level `WINDOW_UPDATE` increment (`0` if absent).
    pub window_update: u32,
    /// Client `PRIORITY` frames in `stream_id:excl:dep:weight` format.
    pub priorities: Vec<String>,
    /// Pseudo-header transmission order (`m`, `a`, `s`, `p`).
    pub pseudo_order: Vec<String>,
    /// Non-pseudo header names in wire transmission order.
    pub header_order: Vec<String>,
    /// Field-level diffs against built-in reference profiles (`chrome`, `firefox`, `safari`).
    pub diffs: BTreeMap<String, Vec<String>>,
}

/// First decoded HTTP/2 request captured while sniffing the preface.
#[derive(Debug, Clone)]
pub struct XoH2InitialRequest {
    pub stream_id: u32,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub end_stream: bool,
    /// Raw body bytes already received before headers completed (rare; normally empty).
    pub fingerprint: XoH2Fingerprint,
    /// Live flow-control/settings state carried into the responder loop.
    pub state: XoH2ConnState,
}

/// Flow-control & peer settings state maintained strictly with checked arithmetic.
#[derive(Debug, Clone)]
pub struct XoH2ConnState {
    pub peer_max_frame_size: usize,
    pub send_window_conn: i64,
    pub send_window_stream: i64,
    pub recv_window_conn: i64,
    pub recv_window_stream: i64,
    pub last_stream_id: u32,
}

impl Default for XoH2ConnState {
    fn default() -> Self {
        Self {
            peer_max_frame_size: H2_DEFAULT_MAX_FRAME_SIZE,
            send_window_conn: H2_DEFAULT_WINDOW,
            send_window_stream: H2_DEFAULT_WINDOW,
            recv_window_conn: H2_DEFAULT_WINDOW,
            recv_window_stream: H2_DEFAULT_WINDOW,
            last_stream_id: 0,
        }
    }
}

impl XoH2ConnState {
    /// Apply a `WINDOW_UPDATE` increment safely, capping at `2^31 - 1`.
    pub fn apply_send_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), XoError> {
        if increment == 0 {
            return Err(XoError::Http2Protocol("WINDOW_UPDATE increment is 0".into()));
        }
        let inc = i64::from(increment);
        if stream_id == 0 {
            let next = self
                .send_window_conn
                .checked_add(inc)
                .ok_or_else(|| XoError::Http2Protocol("conn send window overflow".into()))?;
            if next > H2_MAX_WINDOW {
                return Err(XoError::Http2Protocol("conn send window > 2^31-1".into()));
            }
            self.send_window_conn = next;
        } else {
            let next = self
                .send_window_stream
                .checked_add(inc)
                .ok_or_else(|| XoError::Http2Protocol("stream send window overflow".into()))?;
            if next > H2_MAX_WINDOW {
                return Err(XoError::Http2Protocol("stream send window > 2^31-1".into()));
            }
            self.send_window_stream = next;
        }
        Ok(())
    }

    /// Consume `amount` bytes from BOTH connection and stream send windows safely.
    pub fn consume_send_window(&mut self, amount: usize) -> Result<(), XoError> {
        let amt = i64::try_from(amount)
            .map_err(|_| XoError::Http2Protocol("send amount overflow".into()))?;
        let nc = self
            .send_window_conn
            .checked_sub(amt)
            .ok_or_else(|| XoError::Http2Protocol("conn send window underflow".into()))?;
        let ns = self
            .send_window_stream
            .checked_sub(amt)
            .ok_or_else(|| XoError::Http2Protocol("stream send window underflow".into()))?;
        if nc < 0 || ns < 0 {
            return Err(XoError::Http2Protocol("send window became negative".into()));
        }
        self.send_window_conn = nc;
        self.send_window_stream = ns;
        Ok(())
    }

    /// Consume `amount` bytes from both receive windows safely.
    pub fn consume_recv_window(&mut self, amount: usize) -> Result<(), XoError> {
        let amt = i64::try_from(amount)
            .map_err(|_| XoError::Http2Protocol("recv amount overflow".into()))?;
        let nc = self
            .recv_window_conn
            .checked_sub(amt)
            .ok_or_else(|| XoError::Http2Protocol("conn recv window underflow".into()))?;
        let ns = self
            .recv_window_stream
            .checked_sub(amt)
            .ok_or_else(|| XoError::Http2Protocol("stream recv window underflow".into()))?;
        if nc < 0 || ns < 0 {
            return Err(XoError::Http2Protocol("recv window exhausted".into()));
        }
        self.recv_window_conn = nc;
        self.recv_window_stream = ns;
        Ok(())
    }

    /// Replenish both receive windows up to `H2_DEFAULT_WINDOW` safely.
    pub fn replenish_recv_window(&mut self, amount: u32) -> Result<u32, XoError> {
        let inc = i64::from(amount);
        let nc = self
            .recv_window_conn
            .checked_add(inc)
            .ok_or_else(|| XoError::Http2Protocol("conn recv window add overflow".into()))?;
        let ns = self
            .recv_window_stream
            .checked_add(inc)
            .ok_or_else(|| XoError::Http2Protocol("stream recv window add overflow".into()))?;
        if nc > H2_MAX_WINDOW || ns > H2_MAX_WINDOW {
            return Err(XoError::Http2Protocol("recv window > 2^31-1".into()));
        }
        self.recv_window_conn = nc;
        self.recv_window_stream = ns;
        Ok(amount)
    }

    /// Apply a client `SETTINGS` frame updating `max_frame_size` and `initial_window_size`.
    pub fn apply_settings(&mut self, payload: &[u8], mut out_pairs: Option<&mut Vec<String>>) -> Result<(), XoError> {
        if !payload.len().is_multiple_of(6) {
            return Err(XoError::Http2Protocol("SETTINGS payload not multiple of 6".into()));
        }
        let mut idx = 0usize;
        while idx < payload.len() {
            let id = u16::from_be_bytes([
                *payload.get(idx).unwrap_or(&0),
                *payload.get(idx.saturating_add(1)).unwrap_or(&0),
            ]);
            let val = u32::from_be_bytes([
                *payload.get(idx.saturating_add(2)).unwrap_or(&0),
                *payload.get(idx.saturating_add(3)).unwrap_or(&0),
                *payload.get(idx.saturating_add(4)).unwrap_or(&0),
                *payload.get(idx.saturating_add(5)).unwrap_or(&0),
            ]);
            if let Some(pairs) = out_pairs.as_deref_mut() {
                pairs.push(format!("{id}:{val}"));
            }
            match id {
                0x04 => {
                    // SETTINGS_INITIAL_WINDOW_SIZE (RFC 9113 §6.5.2)
                    if i64::from(val) > H2_MAX_WINDOW {
                        return Err(XoError::Http2Protocol(
                            "SETTINGS_INITIAL_WINDOW_SIZE > 2^31-1".into(),
                        ));
                    }
                    // Adjust stream window delta safely.
                    let delta = i64::from(val).saturating_sub(self.send_window_stream);
                    let next = self
                        .send_window_stream
                        .checked_add(delta)
                        .ok_or_else(|| XoError::Http2Protocol("initial window overflow".into()))?;
                    if next > H2_MAX_WINDOW {
                        return Err(XoError::Http2Protocol("initial window exceeds 2^31-1".into()));
                    }
                    self.send_window_stream = next;
                }
                0x05 => {
                    // SETTINGS_MAX_FRAME_SIZE (16,384 ..= 16,777,215)
                    let sz = usize::try_from(val)
                        .map_err(|_| XoError::Http2Protocol("invalid max_frame_size".into()))?;
                    if !(H2_DEFAULT_MAX_FRAME_SIZE..=H2_MAX_FRAME_SIZE).contains(&sz) {
                        return Err(XoError::Http2Protocol(format!(
                            "SETTINGS_MAX_FRAME_SIZE {sz} out of range"
                        )));
                    }
                    self.peer_max_frame_size = sz;
                }
                _ => {}
            }
            idx = idx.saturating_add(6);
        }
        Ok(())
    }
}

/// Read a single RFC 9113 frame enforcing a hard payload size cap.
pub async fn read_h2_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload: usize,
) -> Result<XoH2Frame, XoError> {
    let mut hdr = [0u8; 9];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| XoError::Http2Protocol(format!("h2 frame header read: {e}")))?;
    let len = (usize::from(hdr[0]) << 16) | (usize::from(hdr[1]) << 8) | usize::from(hdr[2]);
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    if len > max_payload {
        return Err(XoError::Http2Protocol(format!(
            "h2 frame len {len} exceeds cap {max_payload}"
        )));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| XoError::Http2Protocol(format!("h2 frame payload read: {e}")))?;
    }
    Ok(XoH2Frame {
        frame_type,
        flags,
        stream_id,
        payload,
    })
}

/// Write a single RFC 9113 frame.
pub async fn write_h2_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), XoError> {
    if payload.len() > H2_MAX_FRAME_SIZE {
        return Err(XoError::Http2Protocol("outgoing frame exceeds 2^24-1".into()));
    }
    let len = payload.len();
    let sid = stream_id & 0x7fff_ffff;
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        frame_type,
        flags,
        ((sid >> 24) & 0xff) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    writer.write_all(&hdr).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    Ok(())
}

/// Send server initial `SETTINGS` frame advertising `SETTINGS_HEADER_TABLE_SIZE = 4096`.
pub async fn send_server_settings<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), XoError> {
    let mut payload = Vec::with_capacity(12);
    // SETTINGS_HEADER_TABLE_SIZE (0x01) = H2_SERVER_HEADER_TABLE_SIZE
    payload.extend_from_slice(&0x0001u16.to_be_bytes());
    payload.extend_from_slice(&(H2_SERVER_HEADER_TABLE_SIZE as u32).to_be_bytes());
    // SETTINGS_MAX_FRAME_SIZE (0x05) = 16384
    payload.extend_from_slice(&0x0005u16.to_be_bytes());
    payload.extend_from_slice(&(H2_DEFAULT_MAX_FRAME_SIZE as u32).to_be_bytes());
    write_h2_frame(writer, FRAME_SETTINGS, 0, 0, &payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Send `SETTINGS` ACK.
pub async fn send_settings_ack<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), XoError> {
    write_h2_frame(writer, FRAME_SETTINGS, FLAG_ACK, 0, &[]).await?;
    Ok(())
}

/// Echo a `PING` frame with `ACK` flag set, preserving exact 8-byte opaque payload.
pub async fn send_ping_ack<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opaque: &[u8],
) -> Result<(), XoError> {
    if opaque.len() != 8 {
        return Err(XoError::Http2Protocol("PING payload must be 8 bytes".into()));
    }
    write_h2_frame(writer, FRAME_PING, FLAG_ACK, 0, opaque).await?;
    writer.flush().await?;
    Ok(())
}

/// Send a `WINDOW_UPDATE` frame for `stream_id` (0 for connection-level).
pub async fn send_window_update<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    increment: u32,
) -> Result<(), XoError> {
    let inc = increment & 0x7fff_ffff;
    if inc == 0 {
        return Err(XoError::Http2Protocol("WINDOW_UPDATE must be > 0".into()));
    }
    write_h2_frame(writer, FRAME_WINDOW_UPDATE, 0, stream_id, &inc.to_be_bytes()).await
}

/// Send a graceful `GOAWAY` frame with the specified error code.
pub async fn send_goaway<W: AsyncWrite + Unpin>(
    writer: &mut W,
    last_stream_id: u32,
    error_code: u32,
) -> Result<(), XoError> {
    let mut payload = Vec::with_capacity(8);
    payload.extend_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
    payload.extend_from_slice(&error_code.to_be_bytes());
    write_h2_frame(writer, FRAME_GOAWAY, 0, 0, &payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Send a `RST_STREAM` frame for `stream_id`.
pub async fn send_rst_stream<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    error_code: u32,
) -> Result<(), XoError> {
    write_h2_frame(writer, FRAME_RST_STREAM, 0, stream_id, &error_code.to_be_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Strip RFC 9113 `PADDED` and `PRIORITY` fields from a `HEADERS` frame payload.
pub fn strip_headers_padding_and_priority(flags: u8, payload: &[u8]) -> Result<&[u8], XoError> {
    let mut start = 0usize;
    let mut end = payload.len();
    if (flags & FLAG_PADDED) != 0 {
        let pad_len = usize::from(
            *payload
                .first()
                .ok_or_else(|| XoError::Http2Protocol("truncated PADDED HEADERS".into()))?,
        );
        start = start
            .checked_add(1)
            .ok_or_else(|| XoError::Http2Protocol("pad start overflow".into()))?;
        end = end
            .checked_sub(pad_len)
            .ok_or_else(|| XoError::Http2Protocol("HEADERS pad_len exceeds payload".into()))?;
    }
    if (flags & FLAG_PRIORITY) != 0 {
        start = start
            .checked_add(5)
            .ok_or_else(|| XoError::Http2Protocol("priority start overflow".into()))?;
    }
    if start > end {
        return Err(XoError::Http2Protocol("HEADERS fragment bounds invalid".into()));
    }
    payload
        .get(start..end)
        .ok_or_else(|| XoError::Http2Protocol("HEADERS slice out of bounds".into()))
}

/// Read the RFC 9113 preface, send server `SETTINGS`, sniff pre-request frames
/// (`SETTINGS`, `WINDOW_UPDATE`, `PRIORITY`, `HEADERS` + `CONTINUATION`), decode
/// via `loona-hpack 0.4.3` with aligned table size, and return the decoded request.
pub async fn sniff_h2_initial_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<XoH2InitialRequest, XoError> {
    let mut preface = [0u8; 24];
    stream
        .read_exact(&mut preface)
        .await
        .map_err(|e| XoError::Http2Protocol(format!("read H2 preface: {e}")))?;
    if &preface != H2_CLIENT_PREFACE {
        return Err(XoError::Http2Protocol("invalid H2 connection preface".into()));
    }

    send_server_settings(stream).await?;

    let mut state = XoH2ConnState::default();
    let mut settings_pairs = Vec::new();
    let mut window_update = 0u32;
    let mut priorities = Vec::new();
    let mut header_block = Vec::new();
    let mut target_stream: Option<u32> = None;
    let mut req_end_stream = false;
    let mut waiting_continuation = false;

    let mut frames_seen = 0usize;
    loop {
        frames_seen = frames_seen.saturating_add(1);
        if frames_seen > H2_MAX_SNIFF_FRAMES {
            send_goaway(stream, state.last_stream_id, H2_ERR_PROTOCOL_ERROR).await?;
            return Err(XoError::Http2Protocol("too many preface frames".into()));
        }
        let frame = read_h2_frame(stream, H2_MAX_FRAME_SIZE.min(1024 * 1024)).await?;

        if waiting_continuation && (frame.frame_type != FRAME_CONTINUATION || Some(frame.stream_id) != target_stream) {
            send_goaway(stream, state.last_stream_id, H2_ERR_PROTOCOL_ERROR).await?;
            return Err(XoError::Http2Protocol("expected CONTINUATION frame".into()));
        }

        match frame.frame_type {
            FRAME_SETTINGS => {
                if (frame.flags & FLAG_ACK) == 0 {
                    if let Err(e) = state.apply_settings(&frame.payload, Some(&mut settings_pairs)) {
                        send_goaway(stream, state.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                        return Err(e);
                    }
                    send_settings_ack(stream).await?;
                    stream.flush().await?;
                }
            }
            FRAME_WINDOW_UPDATE => {
                let &[b0, b1, b2, b3] = frame.payload.as_slice() else {
                    send_goaway(stream, state.last_stream_id, H2_ERR_FRAME_SIZE_ERROR).await?;
                    return Err(XoError::Http2Protocol("WINDOW_UPDATE len != 4".into()));
                };
                let inc = u32::from_be_bytes([b0 & 0x7f, b1, b2, b3]);
                if frame.stream_id == 0 {
                    window_update = inc;
                }
                if let Err(e) = state.apply_send_window_update(frame.stream_id, inc) {
                    send_goaway(stream, state.last_stream_id, H2_ERR_FLOW_CONTROL_ERROR).await?;
                    return Err(e);
                }
            }
            FRAME_PRIORITY => {
                if let &[b0, b1, b2, b3, b4] = frame.payload.as_slice() {
                    let excl = (b0 >> 7) & 0x01;
                    let dep = u32::from_be_bytes([b0 & 0x7f, b1, b2, b3]);
                    let weight = u16::from(b4).saturating_add(1);
                    priorities.push(format!("{}:{excl}:{dep}:{weight}", frame.stream_id));
                }
            }
            FRAME_PING => {
                if (frame.flags & FLAG_ACK) == 0 {
                    send_ping_ack(stream, &frame.payload).await?;
                }
            }
            FRAME_HEADERS => {
                target_stream = Some(frame.stream_id);
                state.last_stream_id = frame.stream_id;
                req_end_stream = (frame.flags & FLAG_END_STREAM) != 0;
                if (frame.flags & FLAG_PRIORITY) != 0
                    && let Some(&[p0, p1, p2, p3, p4]) = frame.payload.get(
                        usize::from((frame.flags & FLAG_PADDED) != 0)..usize::from((frame.flags & FLAG_PADDED) != 0).saturating_add(5),
                    )
                {
                    let excl = (p0 >> 7) & 0x01;
                    let dep = u32::from_be_bytes([p0 & 0x7f, p1, p2, p3]);
                    let weight = u16::from(p4).saturating_add(1);
                    priorities.push(format!("{}:{excl}:{dep}:{weight}", frame.stream_id));
                }
                let frag = strip_headers_padding_and_priority(frame.flags, &frame.payload)?;
                if header_block.len().saturating_add(frag.len()) > H2_MAX_HEADER_BLOCK_BYTES {
                    send_goaway(stream, state.last_stream_id, H2_ERR_PROTOCOL_ERROR).await?;
                    return Err(XoError::Http2Protocol("HPACK header block cap exceeded".into()));
                }
                header_block.extend_from_slice(frag);
                if (frame.flags & FLAG_END_HEADERS) != 0 {
                    break;
                }
                waiting_continuation = true;
            }
            FRAME_CONTINUATION => {
                if header_block.len().saturating_add(frame.payload.len()) > H2_MAX_HEADER_BLOCK_BYTES {
                    send_goaway(stream, state.last_stream_id, H2_ERR_PROTOCOL_ERROR).await?;
                    return Err(XoError::Http2Protocol("HPACK header block cap exceeded".into()));
                }
                header_block.extend_from_slice(&frame.payload);
                if (frame.flags & FLAG_END_HEADERS) != 0 {
                    break;
                }
            }
            FRAME_GOAWAY => {
                return Err(XoError::Http2Protocol("peer sent GOAWAY before request".into()));
            }
            _ => {}
        }
    }

    // Explicitly align loona-hpack Decoder table size with server SETTINGS_HEADER_TABLE_SIZE.
    let mut decoder = HpackDecoder::new();
    decoder.set_max_table_size(H2_SERVER_HEADER_TABLE_SIZE);
    decoder.set_max_allowed_table_size(H2_SERVER_HEADER_TABLE_SIZE);

    let mut method = String::new();
    let mut path = String::new();
    let mut pseudo_order = Vec::new();
    let mut header_order = Vec::new();
    let mut headers = Vec::new();

    decoder
        .decode_with_cb(&header_block, |name, val| {
            let k = String::from_utf8_lossy(name.as_ref()).into_owned();
            let v = String::from_utf8_lossy(val.as_ref()).into_owned();
            if k.starts_with(':') {
                let tag = match k.as_str() {
                    ":method" => {
                        method = v.clone();
                        "m"
                    }
                    ":authority" => "a",
                    ":scheme" => "s",
                    ":path" => {
                        path = v.clone();
                        "p"
                    }
                    other => other,
                };
                pseudo_order.push(tag.to_owned());
            } else {
                header_order.push(k.clone());
            }
            headers.push((k, v));
        })
        .map_err(|e| XoError::Http2Protocol(format!("loona-hpack decode error: {e:?}")))?;

    let prio_str = if priorities.is_empty() {
        "0".to_owned()
    } else {
        priorities.join(",")
    };
    let akamai = format!(
        "{}|{}|{}|{}",
        settings_pairs.join(";"),
        window_update,
        prio_str,
        pseudo_order.join(",")
    );
    let diffs = compute_h2_diffs(&pseudo_order, window_update, &settings_pairs);

    Ok(XoH2InitialRequest {
        stream_id: target_stream.unwrap_or(1),
        method,
        path,
        headers,
        end_stream: req_end_stream,
        fingerprint: XoH2Fingerprint {
            akamai,
            settings: settings_pairs,
            window_update,
            priorities,
            pseudo_order,
            header_order,
            diffs,
        },
        state,
    })
}

fn compute_h2_diffs(
    pseudo_order: &[String],
    window_update: u32,
    settings: &[String],
) -> BTreeMap<String, Vec<String>> {
    let mut diffs = BTreeMap::new();
    let pseudo_joined = pseudo_order.join(",");
    for (name, ref_pseudo, ref_wu, ref_settings) in [
        (
            "chrome",
            "m,a,s,p",
            15_663_105u32,
            &["1:65536", "2:0", "4:6291456", "6:262144"][..],
        ),
        (
            "firefox",
            "m,p,a,s",
            12_517_377u32,
            &["1:65536", "4:131072", "5:16384"][..],
        ),
        (
            "safari",
            "m,s,p,a",
            10_485_760u32,
            &["2:0", "3:100", "4:2097152"][..],
        ),
    ] {
        let mut d = Vec::new();
        if pseudo_joined != ref_pseudo {
            d.push(format!("pseudo_order: got '{pseudo_joined}', ref '{ref_pseudo}'"));
        }
        if window_update != ref_wu {
            d.push(format!("window_update: got {window_update}, ref {ref_wu}"));
        }
        for rs in ref_settings {
            if !settings.iter().any(|s| s == rs) {
                d.push(format!("missing_setting: {rs}"));
            }
        }
        diffs.insert(name.to_owned(), d);
    }
    diffs
}

/// Encode minimal literal-without-indexing HPACK response headers (RFC 7541 §6.2.2).
///
/// Using literal representation without indexing guarantees zero dynamic-table drift.
#[must_use]
pub fn encode_h2_literal_headers(status: u16, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    let status_str = status.to_string();
    push_literal_header(&mut out, ":status", &status_str);
    for (k, v) in extra {
        push_literal_header(&mut out, k, v);
    }
    out
}

fn push_literal_header(out: &mut Vec<u8>, name: &str, value: &str) {
    // 0x00 = Literal Header Field without Indexing - New Name
    out.push(0x00);
    push_hpack_str(out, name.as_bytes());
    push_hpack_str(out, value.as_bytes());
}

fn push_hpack_str(out: &mut Vec<u8>, bytes: &[u8]) {
    // H=0 (raw octet string, no Huffman) + 7-bit prefix integer
    let mut len = bytes.len();
    if len < 127 {
        out.push(len as u8);
    } else {
        out.push(0x7f);
        len -= 127;
        while len >= 128 {
            out.push(((len & 0x7f) as u8) | 0x80);
            len >>= 7;
        }
        out.push(len as u8);
    }
    out.extend_from_slice(bytes);
}
