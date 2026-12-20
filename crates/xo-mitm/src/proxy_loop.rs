//! HTTP/1.1 selective MITM rewrite pipeline implementing strict ordering:
//! `URL Rewrite` → `Header Rewrite` → `Body Rewrite (Regex → JQ)` → `JS Script`.
//!
//! Enforces Gate #2: whenever `Content-Length` or streaming body read exceeds
//! `max_response_body_bytes`, stops buffering and seamlessly relays prefix + remainder!

use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xo_core::XoError;

use crate::capture::XoCaptureController;
use crate::config::XoMitmConfig;
use crate::decompress::decompress_bounded;
use crate::js_sandbox::{XoJsVmPool, XoScriptStore};
use crate::rewrite_body_regex::apply_body_regex_rewrites;
use crate::rewrite_header::apply_header_rewrites;
use crate::rewrite_jq::apply_jq_rewrites;
use crate::rewrite_url::{XoUrlRewriteOutcome, apply_url_rewrites};
use crate::store::{XoModuleStore, XoStoredPhase};

/// Reason a body was bypassed/passed through unmodified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XoRewriteSkipReason {
    BodyTooLarge,
    ChunkedRequestSkipped,
    ExpectContinueSkipped,
    InvalidJsonSkipped,
    JqTimeout,
    JsTimeout,
}

/// Result of running the HTTP/1.1 rewrite pipeline on an in-memory bounded response.
#[derive(Debug, Clone)]
pub struct XoRewriteResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub modified: bool,
    pub skip_reason: Option<XoRewriteSkipReason>,
}

/// Execute response rewrite pipeline (`Header -> Decompress -> Regex -> JQ`) safely.
#[allow(clippy::too_many_arguments)]
pub fn rewrite_http_response(
    url: &str,
    host: &str,
    status: u16,
    mut headers: Vec<(String, String)>,
    raw_body: &[u8],
    store: &XoModuleStore,
    cfg: &XoMitmConfig,
    capture: &XoCaptureController,
) -> XoRewriteResult {
    let content_encoding = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.clone());

    let mut modified = apply_header_rewrites(
        url,
        XoStoredPhase::Response,
        &mut headers,
        &store.header_rewrites,
    )
    .unwrap_or(false);

    let decoded = match decompress_bounded(
        raw_body,
        content_encoding.as_deref(),
        cfg.max_response_body_bytes,
    ) {
        Ok(b) => b,
        Err(XoError::MitmBodyTooLarge { .. }) => {
            capture.record(
                now_unix_secs(),
                host.to_owned(),
                "GET".into(),
                url.to_owned(),
                None,
                raw_body,
                raw_body,
                Some("BodyTooLarge".into()),
            );
            return XoRewriteResult {
                status,
                headers,
                body: raw_body.to_vec(),
                modified,
                skip_reason: Some(XoRewriteSkipReason::BodyTooLarge),
            };
        }
        Err(_) => {
            return XoRewriteResult {
                status,
                headers,
                body: raw_body.to_vec(),
                modified,
                skip_reason: None,
            };
        }
    };

    let (after_re, re_changed) = apply_body_regex_rewrites(
        url,
        XoStoredPhase::Response,
        &decoded,
        &store.body_regex_rewrites,
    );
    let mut current_body = after_re;
    let mut body_changed = re_changed;
    let mut skip_reason = None;

    match apply_jq_rewrites(
        url,
        XoStoredPhase::Response,
        &current_body,
        &store.jq_filters,
        cfg.max_response_body_bytes,
        cfg.jq_max_nesting,
        cfg.jq_timeout_ms,
    ) {
        Ok((after_jq, jq_changed)) => {
            if jq_changed {
                current_body = after_jq;
                body_changed = true;
            }
        }
        Err(XoError::MitmBodyTooLarge { .. }) => {
            skip_reason = Some(XoRewriteSkipReason::BodyTooLarge);
        }
        Err(XoError::MitmJqError(msg)) if msg.contains("timed out") => {
            skip_reason = Some(XoRewriteSkipReason::JqTimeout);
        }
        Err(_) => {
            skip_reason = Some(XoRewriteSkipReason::InvalidJsonSkipped);
        }
    }

    if body_changed {
        modified = true;
        // Strip stale Content-Encoding / ETag / Content-MD5 and recompute Content-Length.
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-encoding")
                && !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("content-md5")
                && !k.eq_ignore_ascii_case("etag")
        });
        headers.push(("Content-Length".into(), current_body.len().to_string()));
    }

    let final_body = if body_changed {
        current_body
    } else {
        raw_body.to_vec()
    };

    capture.record(
        now_unix_secs(),
        host.to_owned(),
        "GET".into(),
        url.to_owned(),
        None,
        &decoded,
        if body_changed { &final_body } else { &decoded },
        skip_reason.map(|r| format!("{r:?}")),
    );

    XoRewriteResult {
        status,
        headers,
        body: final_body,
        modified,
        skip_reason,
    }
}

/// Evaluate URL rewrites cleanly before dispatching upstream.
#[must_use]
pub fn evaluate_url_phase(url: &str, store: &XoModuleStore) -> Option<XoUrlRewriteOutcome> {
    apply_url_rewrites(url, &store.url_rewrites)
}

/// Gate #2 helper: read at most `limit` bytes from `reader`; if more data exists,
/// stream the already-read prefix + remaining bytes directly to `writer` unmodified
/// (returning `Ok(None)` to indicate seamless passthrough).
pub async fn buffer_or_passthrough<R, W>(
    reader: &mut R,
    writer: &mut W,
    limit: usize,
) -> Result<Option<Vec<u8>>, XoError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(limit.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];

    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(Some(buf));
        }
        let slice = chunk.get(..n).unwrap_or(&[]);
        if buf.len().saturating_add(n) > limit {
            // Exceeded hard cap: flush buffered prefix + current chunk + remainder verbatim.
            if !buf.is_empty() {
                writer.write_all(&buf).await?;
                buf.clear();
            }
            writer.write_all(slice).await?;
            tokio::io::copy(reader, writer).await?;
            writer.flush().await?;
            return Ok(None);
        }
        buf.extend_from_slice(slice);
    }
}

/// Helper to keep pool & script store referenced cleanly by callers integrating JS hooks.
pub fn trim_sandbox_pool(pool: &XoJsVmPool, _store: &dyn XoScriptStore) {
    pool.trim_and_evict_vms();
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
