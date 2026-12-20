//! Decompression-bomb-resistant HTTP body decoder (`gzip` / `deflate` / `br` / `zstd`).
//!
//! Uses streaming `.take(max_bytes + 1)` so any zip/brotli/zstd bomb stops immediately
//! without exhausting memory, returning `XoError::MitmBodyTooLarge`.

use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder};
use xo_core::XoError;

/// Decompress `raw` according to `content_encoding` while enforcing `max_bytes`.
pub fn decompress_bounded(
    raw: &[u8],
    content_encoding: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, XoError> {
    let Some(enc) = content_encoding else {
        if raw.len() > max_bytes {
            return Err(XoError::MitmBodyTooLarge {
                limit: max_bytes,
                actual: Some(raw.len()),
            });
        }
        return Ok(raw.to_vec());
    };

    let norm = enc.trim().to_ascii_lowercase();
    if norm.is_empty() || norm == "identity" {
        if raw.len() > max_bytes {
            return Err(XoError::MitmBodyTooLarge {
                limit: max_bytes,
                actual: Some(raw.len()),
            });
        }
        return Ok(raw.to_vec());
    }

    match norm.as_str() {
        "gzip" | "x-gzip" => read_limited(GzDecoder::new(raw), max_bytes),
        "deflate" => read_limited(DeflateDecoder::new(raw), max_bytes),
        "br" => read_limited(brotli::Decompressor::new(raw, 4096), max_bytes),
        "zstd" => {
            let dec = zstd::stream::read::Decoder::new(raw)
                .map_err(|e| XoError::Io(format!("zstd decoder init: {e}")))?;
            read_limited(dec, max_bytes)
        }
        other => Err(XoError::Io(format!("unsupported content-encoding: {other}"))),
    }
}

fn read_limited<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, XoError> {
    let cap = max_bytes
        .checked_add(1)
        .ok_or(XoError::MitmBodyTooLarge {
            limit: max_bytes,
            actual: None,
        })?;
    let mut out = Vec::new();
    let mut limited = reader.take(cap as u64);
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(XoError::MitmBodyTooLarge {
            limit: max_bytes,
            actual: Some(out.len()),
        });
    }
    Ok(out)
}
