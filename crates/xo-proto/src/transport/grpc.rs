//! Xray gRPC (`gun` / `multiMode`) transport over `h2 >= 0.4.21` (`RUSTSEC-2026-0258` patched).
//!
//! Verified wire layout:
//! - HTTP/2 path: `/{serviceName}/Tun` (single) or `/{serviceName}/TunMulti` (`multiMode`).
//! - Headers: `:method = POST`, `content-type: application/grpc`, `te: trailers`.
//! - Frame: `[1B compressed=0x00][4B msg_len BE][protobuf Hunk]`, where `Hunk` encodes
//!   field 1 (`tag = 0x0a`, wire type 2) + `varint(data.len())` + raw data bytes.

use bytes::Bytes;
use xo_core::XoError;

/// Encode raw stream bytes into a 5-byte gRPC frame wrapping protobuf `Hunk { bytes data = 1; }`
/// using a single heap allocation.
#[must_use]
pub fn encode_grpc_gun_frame(data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len().saturating_add(17));
    frame.push(0x00); // uncompressed flag
    frame.extend_from_slice(&0u32.to_be_bytes()); // length placeholder
    frame.push(0x0a); // field 1, wire type 2 (length-delimited)
    encode_varint(data.len() as u64, &mut frame);
    frame.extend_from_slice(data);
    let proto_len = frame.len().saturating_sub(5) as u32;
    if let Some(len_slot) = frame.get_mut(1..5) {
        len_slot.copy_from_slice(&proto_len.to_be_bytes());
    }
    frame
}

/// Decode one complete 5-byte gRPC gun frame from `buf`.
/// Returns `Ok(Some((payload, bytes_consumed)))`, `Ok(None)` if incomplete, or `Err` on corruption.
pub fn decode_grpc_gun_frame(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, XoError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let comp = buf.first().copied().unwrap_or(0);
    if comp != 0x00 {
        return Err(XoError::TransportError(format!(
            "unsupported gRPC compression flag 0x{comp:02x}"
        )));
    }
    let len_bytes = buf.get(1..5).unwrap_or(&[]);
    let msg_len = u32::from_be_bytes([
        len_bytes.first().copied().unwrap_or(0),
        len_bytes.get(1).copied().unwrap_or(0),
        len_bytes.get(2).copied().unwrap_or(0),
        len_bytes.get(3).copied().unwrap_or(0),
    ]) as usize;
    let total = 5usize
        .checked_add(msg_len)
        .ok_or_else(|| XoError::TransportError("gRPC frame len overflow".into()))?;
    if buf.len() < total {
        return Ok(None);
    }
    let proto = buf
        .get(5..total)
        .ok_or_else(|| XoError::TransportError("truncated gRPC protobuf payload".into()))?;
    let payload = decode_hunk_field1(proto)?;
    Ok(Some((payload, total)))
}

/// Build the canonical Xray gRPC request path.
#[must_use]
pub fn grpc_tun_path(service_name: &str, multi_mode: bool) -> String {
    let svc = service_name.trim().trim_matches('/');
    let method = if multi_mode { "TunMulti" } else { "Tun" };
    format!("/{svc}/{method}")
}

/// Configuration for live gRPC (`gun` / `multiMode`) client streams.
#[derive(Debug, Clone)]
pub struct XoGrpcConfig {
    /// gRPC service name (e.g. `"GunService"`).
    pub service_name: String,
    /// Optional `:authority` override.
    pub authority: Option<String>,
    /// Use `TunMulti` path when `true`, `Tun` otherwise.
    pub multi_mode: bool,
}

const GRPC_DUPLEX_BUF: usize = if cfg!(feature = "ios-low-mem") {
    32 * 1024
} else {
    2 * 1024 * 1024
};
const GRPC_CHUNK_BUF: usize = if cfg!(feature = "ios-low-mem") {
    16 * 1024
} else {
    256 * 1024
};
const GRPC_H2_STREAM_WINDOW: u32 = if cfg!(feature = "ios-low-mem") {
    2 * 1024 * 1024
} else {
    32 * 1024 * 1024
};
const GRPC_H2_CONN_WINDOW: u32 = if cfg!(feature = "ios-low-mem") {
    4 * 1024 * 1024
} else {
    64 * 1024 * 1024
};
const GRPC_H2_MAX_FRAME_SIZE: u32 = if cfg!(feature = "ios-low-mem") {
    16 * 1024
} else {
    512 * 1024
};
const GRPC_H2_MAX_SEND_BUF: usize = if cfg!(feature = "ios-low-mem") {
    128 * 1024
} else {
    4 * 1024 * 1024
};

/// Dial an `XoStream` tunnelled over HTTP/2 gRPC (`gun` / `multiMode`).
pub async fn dial_grpc_stream(
    endpoint: &crate::addr::XoEndpoint,
    transport: &std::sync::Arc<dyn crate::traits::XoTransport>,
    security: &std::sync::Arc<dyn crate::traits::XoSecurity>,
    cfg: &XoGrpcConfig,
    ctx: &mut crate::traits::XoDialContext,
) -> Result<Box<dyn crate::traits::XoStream>, XoError> {
    let authority = cfg
        .authority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&endpoint.host)
        .to_owned();
    let raw = transport.dial(endpoint, ctx).await?;
    let secured = security.wrap(raw, &authority).await?;
    dial_grpc_over_io(secured.stream, &authority, cfg).await
}

/// Perform HTTP/2 handshake over an already-secured `XoStream` and pump gRPC `gun` frames.
pub async fn dial_grpc_over_io(
    io: Box<dyn crate::traits::XoStream>,
    authority: &str,
    cfg: &XoGrpcConfig,
) -> Result<Box<dyn crate::traits::XoStream>, XoError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (h2_send, conn) = h2::client::Builder::new()
        .initial_window_size(GRPC_H2_STREAM_WINDOW)
        .initial_connection_window_size(GRPC_H2_CONN_WINDOW)
        .max_frame_size(GRPC_H2_MAX_FRAME_SIZE)
        .max_send_buffer_size(GRPC_H2_MAX_SEND_BUF)
        .handshake(io)
        .await
        .map_err(|e| XoError::TransportError(format!("gRPC h2 handshake: {e}")))?;

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(target: "xo::proto", error = %err, "gRPC h2 connection closed");
        }
    });

    let mut sender = h2_send
        .ready()
        .await
        .map_err(|e| XoError::TransportError(format!("gRPC h2 ready: {e}")))?;
    let req = build_grpc_request(authority, &cfg.service_name, cfg.multi_mode)?;
    let (resp_fut, mut send_stream) = sender
        .send_request(req, false)
        .map_err(|e| XoError::TransportError(format!("gRPC send_request: {e}")))?;

    let (client_io, bridge_io) = tokio::io::duplex(GRPC_DUPLEX_BUF);
    let (mut bridge_rx, mut bridge_tx) = tokio::io::split(bridge_io);

    // Uplink pump: raw bytes -> 5B gRPC gun frame -> h2 DATA
    tokio::spawn(async move {
        let mut buf = vec![0u8; GRPC_CHUNK_BUF];
        loop {
            let n = match bridge_rx.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = send_stream.send_data(Bytes::new(), true);
                    break;
                }
                Ok(n) => n,
            };
            let Some(slice) = buf.get(..n) else {
                break;
            };
            let mut frame = Bytes::from(encode_grpc_gun_frame(slice));
            while !frame.is_empty() {
                send_stream.reserve_capacity(frame.len());
                let granted = match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                    Some(Ok(cap)) if cap > 0 => cap,
                    _ => return,
                };
                let take = frame.len().min(granted);
                let chunk = frame.split_to(take);
                if send_stream.send_data(chunk, false).is_err() {
                    return;
                }
            }
        }
    });

    // Downlink pump: h2 DATA -> decode 5B gRPC gun frame -> raw bytes
    tokio::spawn(async move {
        let resp = match resp_fut.await {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(target: "xo::proto", error = %err, "gRPC response error");
                let _ = bridge_tx.shutdown().await;
                return;
            }
        };
        if !resp.status().is_success() {
            tracing::warn!(
                target: "xo::proto",
                status = %resp.status(),
                "gRPC server returned non-2xx status"
            );
            let _ = bridge_tx.shutdown().await;
            return;
        }
        let mut body = resp.into_body();
        let mut pending = Vec::new();
        while let Some(frame) = body.data().await {
            let Ok(data) = frame else {
                break;
            };
            let len = data.len();
            pending.extend_from_slice(&data);
            let _ = body.flow_control().release_capacity(len);
            loop {
                match decode_grpc_gun_frame(&pending) {
                    Ok(Some((payload, consumed))) => {
                        pending.drain(..consumed);
                        if !payload.is_empty() && bridge_tx.write_all(&payload).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::debug!(target: "xo::proto", error = %err, "gRPC frame decode error");
                        let _ = bridge_tx.shutdown().await;
                        return;
                    }
                }
            }
        }
        let _ = bridge_tx.shutdown().await;
    });

    Ok(Box::new(client_io) as Box<dyn crate::traits::XoStream>)
}

/// Verify `h2` version compatibility at runtime using `http::Request`.
pub fn build_grpc_request(authority: &str, service_name: &str, multi_mode: bool) -> Result<http::Request<()>, XoError> {
    let path = grpc_tun_path(service_name, multi_mode);
    http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())
        .map_err(|e| XoError::TransportError(format!("gRPC request build error: {e}")))
}

/// Encode a `u64` as protobuf unsigned varint.
pub fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Decode a protobuf unsigned varint returning `(value, consumed)`.
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), XoError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if shift >= 64 {
            return Err(XoError::TransportError("protobuf varint overflow".into()));
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
        shift += 7;
    }
    Err(XoError::TransportError("truncated protobuf varint".into()))
}

fn decode_hunk_field1(proto: &[u8]) -> Result<Vec<u8>, XoError> {
    if proto.is_empty() {
        return Ok(Vec::new());
    }
    let tag = proto.first().copied().unwrap_or(0);
    if tag != 0x0a {
        return Err(XoError::TransportError(format!(
            "unexpected protobuf Hunk tag 0x{tag:02x}"
        )));
    }
    let rest = proto.get(1..).unwrap_or(&[]);
    let (data_len_u64, vlen) = decode_varint(rest)?;
    let data_len = usize::try_from(data_len_u64)
        .map_err(|_| XoError::TransportError("Hunk data_len exceeds usize".into()))?;
    let start = 1usize
        .checked_add(vlen)
        .ok_or_else(|| XoError::TransportError("Hunk start overflow".into()))?;
    let end = start
        .checked_add(data_len)
        .ok_or_else(|| XoError::TransportError("Hunk end overflow".into()))?;
    let payload = proto
        .get(start..end)
        .ok_or_else(|| XoError::TransportError("truncated Hunk field 1".into()))?;
    Ok(Bytes::copy_from_slice(payload).to_vec())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn grpc_gun_frame_roundtrip_and_path() {
        assert_eq!(grpc_tun_path("myservice", false), "/myservice/Tun");
        assert_eq!(grpc_tun_path("/myservice/", true), "/myservice/TunMulti");

        let frame = encode_grpc_gun_frame(b"hello-xray-grpc");
        assert_eq!(frame.first().copied(), Some(0x00));
        let (decoded, consumed) = decode_grpc_gun_frame(&frame).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(decoded, b"hello-xray-grpc");

        // Incomplete frame returns None without panicking
        assert!(decode_grpc_gun_frame(&frame[..4]).unwrap().is_none());
    }

    #[tokio::test]
    async fn grpc_gun_h2_echo_roundtrip() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                assert_eq!(req.uri().path(), "/myservice/Tun");
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut send = respond
                        .send_response(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap(),
                            false,
                        )
                        .unwrap();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        if send.send_data(chunk, false).is_err() {
                            break;
                        }
                    }
                    let _ = send.send_data(Bytes::new(), true);
                });
            }
        });
        let cfg = XoGrpcConfig {
            service_name: "myservice".into(),
            authority: Some("example.com".into()),
            multi_mode: false,
        };
        let mut s = dial_grpc_over_io(Box::new(client_io), "example.com", &cfg)
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"hello-grpc-gun").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 14];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-grpc-gun");
    }
}
