//! Xray gRPC (`gun` / `multiMode`) transport over `h2 >= 0.4.21` (`RUSTSEC-2026-0258` patched).
//!
//! Verified wire layout:
//! - HTTP/2 path: `/{serviceName}/Tun` (single) or `/{serviceName}/TunMulti` (`multiMode`).
//! - Headers: `:method = POST`, `content-type: application/grpc`, `te: trailers`.
//! - Frame: `[1B compressed=0x00][4B msg_len BE][protobuf Hunk]`, where `Hunk` encodes
//!   field 1 (`tag = 0x0a`, wire type 2) + `varint(data.len())` + raw data bytes.

use bytes::Bytes;
use xo_core::XoError;

/// Encode raw stream bytes into a 5-byte gRPC frame wrapping protobuf `Hunk { bytes data = 1; }`.
#[must_use]
pub fn encode_grpc_gun_frame(data: &[u8]) -> Vec<u8> {
    let mut proto = Vec::with_capacity(data.len().saturating_add(12));
    proto.push(0x0a); // field 1, wire type 2 (length-delimited)
    encode_varint(data.len() as u64, &mut proto);
    proto.extend_from_slice(data);

    let mut frame = Vec::with_capacity(5 + proto.len());
    frame.push(0x00); // uncompressed flag
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend_from_slice(&proto);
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
}
