//! Async HTTP transport layer for `xo-sync` supporting:
//! - **WebDAV** (`GET` / `PUT` with HTTP Basic Auth)
//! - **S3 / Cloudflare R2** (`GET` / `PUT` signed with AWS SigV4 via `sign_s3_sigv4`)

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use reqwest::Client;
use xo_core::XoError;

use crate::crypto::XoEncryptedBlob;
use crate::s3_sigv4::{payload_sha256_hex, sign_s3_sigv4};

/// WebDAV remote endpoint credentials for E2EE sync.
#[derive(Debug, Clone)]
pub struct XoWebDavConfig {
    /// Full HTTPS URL to the encrypted sync blob (e.g. `https://dav.example.com/kanso/sync.json`).
    pub blob_url: String,
    /// Optional HTTP Basic Auth username.
    pub username: Option<String>,
    /// Optional HTTP Basic Auth password.
    pub password: Option<String>,
    /// Request timeout.
    pub timeout: Duration,
}

/// S3 / Cloudflare R2 remote endpoint credentials for E2EE sync.
#[derive(Debug, Clone)]
pub struct XoS3Config {
    /// Endpoint base URL (e.g. `https://<account>.r2.cloudflarestorage.com`).
    pub endpoint_url: String,
    /// Bucket name.
    pub bucket: String,
    /// Object key (e.g. `kanso/sync.json`).
    pub object_key: String,
    /// Region (`auto` for Cloudflare R2, `us-east-1`, etc.).
    pub region: String,
    /// Access Key ID.
    pub access_key_id: String,
    /// Secret Access Key.
    pub secret_access_key: String,
    /// Request timeout.
    pub timeout: Duration,
}

/// WebDAV `GET` / `PUT` E2EE sync transport client.
pub struct XoWebDavClient {
    config: XoWebDavConfig,
    http: Client,
}

impl XoWebDavClient {
    /// Build a WebDAV sync client.
    pub fn new(config: XoWebDavConfig) -> Result<Self, XoError> {
        let http = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| XoError::TransportError(format!("build webdav http client: {e}")))?;
        Ok(Self { config, http })
    }

    /// Pull the remote encrypted blob (`None` if 404 Not Found).
    pub async fn pull_blob(&self) -> Result<Option<XoEncryptedBlob>, XoError> {
        let mut req = self.http.get(&self.config.blob_url);
        if let Some(auth) = build_basic_auth_header(
            self.config.username.as_deref(),
            self.config.password.as_deref(),
        ) {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| XoError::TransportError(format!("webdav GET failed: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(XoError::TransportError(format!(
                "webdav GET returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let blob: XoEncryptedBlob = resp
            .json()
            .await
            .map_err(|e| XoError::InvalidConfig(format!("decode webdav sync blob: {e}")))?;
        Ok(Some(blob))
    }

    /// Push an encrypted sync blob via HTTP `PUT`.
    pub async fn push_blob(&self, blob: &XoEncryptedBlob) -> Result<(), XoError> {
        let body = serde_json::to_vec(blob)
            .map_err(|e| XoError::InvalidConfig(format!("encode sync blob: {e}")))?;
        let mut req = self
            .http
            .put(&self.config.blob_url)
            .header("Content-Type", "application/json")
            .body(body);
        if let Some(auth) = build_basic_auth_header(
            self.config.username.as_deref(),
            self.config.password.as_deref(),
        ) {
            req = req.header("Authorization", auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| XoError::TransportError(format!("webdav PUT failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(XoError::TransportError(format!(
                "webdav PUT returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        Ok(())
    }
}

/// S3 / Cloudflare R2 SigV4 `GET` / `PUT` E2EE sync transport client.
pub struct XoS3Client {
    config: XoS3Config,
    http: Client,
}

impl XoS3Client {
    /// Build an S3/R2 sync client.
    pub fn new(config: XoS3Config) -> Result<Self, XoError> {
        let http = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| XoError::TransportError(format!("build s3 http client: {e}")))?;
        Ok(Self { config, http })
    }

    fn object_url_and_host(&self) -> Result<(String, String, String), XoError> {
        let base = self.config.endpoint_url.trim_end_matches('/');
        let key = self.config.object_key.trim_start_matches('/');
        let path = format!("/{}/{}", self.config.bucket.trim_matches('/'), key);
        let full_url = format!("{base}{path}");
        let parsed = url::Url::parse(&full_url)
            .map_err(|e| XoError::InvalidConfig(format!("invalid S3 URL '{full_url}': {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| XoError::InvalidConfig("S3 URL missing host".into()))?
            .to_owned();
        let host_hdr = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host,
        };
        Ok((full_url, host_hdr, path))
    }

    /// Pull the remote encrypted blob (`None` if 404 Not Found).
    pub async fn pull_blob(&self) -> Result<Option<XoEncryptedBlob>, XoError> {
        let (url, host, canonical_uri) = self.object_url_and_host()?;
        let (amz_date, date_stamp) = utc_amz_timestamps();
        let payload_hash = payload_sha256_hex(b"");
        let auth = build_s3_authorization(
            "GET",
            &canonical_uri,
            &host,
            &amz_date,
            &date_stamp,
            &payload_hash,
            &self.config,
        );
        let resp = self
            .http
            .get(&url)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| XoError::TransportError(format!("S3 GET failed: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(XoError::TransportError(format!(
                "S3 GET returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let blob: XoEncryptedBlob = resp
            .json()
            .await
            .map_err(|e| XoError::InvalidConfig(format!("decode S3 sync blob: {e}")))?;
        Ok(Some(blob))
    }

    /// Push an encrypted sync blob via SigV4-signed `PUT`.
    pub async fn push_blob(&self, blob: &XoEncryptedBlob) -> Result<(), XoError> {
        let body = serde_json::to_vec(blob)
            .map_err(|e| XoError::InvalidConfig(format!("encode sync blob: {e}")))?;
        let (url, host, canonical_uri) = self.object_url_and_host()?;
        let (amz_date, date_stamp) = utc_amz_timestamps();
        let payload_hash = payload_sha256_hex(&body);
        let auth = build_s3_authorization(
            "PUT",
            &canonical_uri,
            &host,
            &amz_date,
            &date_stamp,
            &payload_hash,
            &self.config,
        );
        let resp = self
            .http
            .put(&url)
            .header("Content-Type", "application/json")
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("Authorization", auth)
            .body(body)
            .send()
            .await
            .map_err(|e| XoError::TransportError(format!("S3 PUT failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(XoError::TransportError(format!(
                "S3 PUT returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        Ok(())
    }
}

/// Format an HTTP Basic Authorization header if username is configured.
#[must_use]
pub fn build_basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    let user = username?.trim();
    if user.is_empty() {
        return None;
    }
    let pass = password.unwrap_or("");
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Basic {encoded}"))
}

/// Build the AWS SigV4 `Authorization` header value for an S3/R2 request.
#[must_use]
pub fn build_s3_authorization(
    method: &str,
    canonical_uri: &str,
    host: &str,
    amz_date: &str,
    date_stamp: &str,
    payload_hash: &str,
    cfg: &XoS3Config,
) -> String {
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_req_hash = payload_sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}"
    );
    let sig = sign_s3_sigv4(
        &cfg.secret_access_key,
        date_stamp,
        &cfg.region,
        "s3",
        &string_to_sign,
    );
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig}",
        cfg.access_key_id
    )
}

fn utc_amz_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date from Unix days (Howard Hinnant algorithm, zero external chrono crate).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_and_sigv4_authorization_headers_format_cleanly() {
        assert_eq!(
            build_basic_auth_header(Some("alice"), Some("s3cr3t")).as_deref(),
            Some("Basic YWxpY2U6czNjcjN0")
        );
        assert!(build_basic_auth_header(None, None).is_none());

        let cfg = XoS3Config {
            endpoint_url: "https://example.r2.cloudflarestorage.com".into(),
            bucket: "kanso".into(),
            object_key: "sync.json".into(),
            region: "auto".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "SECRETEXAMPLE".into(),
            timeout: Duration::from_secs(10),
        };
        let auth = build_s3_authorization(
            "PUT",
            "/kanso/sync.json",
            "example.r2.cloudflarestorage.com",
            "20261226T000000Z",
            "20261226",
            &payload_sha256_hex(b"{}"),
            &cfg,
        );
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261226/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
    }
}
