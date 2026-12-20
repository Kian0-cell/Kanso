//! `XoAnyTlsOutbound` — Tier 2 AnyTLS v1/v2 framing (`cmdWaste(0)..=cmdServerSettings(10)`),
//! unsplit initial auth write `[32B SHA256(password)][u16 BE pad0_len][pad0]`,
//! and `ios-low-mem` `min_idle_session = 0` clamp.

pub mod padding;

use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use xo_core::XoError;

use crate::addr::XoEndpoint;
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay};
use padding::XoAnyTlsPaddingScheme;

pub const ANYTLS_CMD_WASTE: u8 = 0;
pub const ANYTLS_CMD_SYN: u8 = 1;
pub const ANYTLS_CMD_PSH: u8 = 2;
pub const ANYTLS_CMD_FIN: u8 = 3;
pub const ANYTLS_CMD_SETTINGS: u8 = 4;
pub const ANYTLS_CMD_ALERT: u8 = 5;
pub const ANYTLS_CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const ANYTLS_CMD_SYNACK: u8 = 7;
pub const ANYTLS_CMD_HEART_REQUEST: u8 = 8;
pub const ANYTLS_CMD_HEART_RESPONSE: u8 = 9;
pub const ANYTLS_CMD_SERVER_SETTINGS: u8 = 10;

/// Encode a single AnyTLS frame: `[cmd: u8][sid: u32 BE][len: u16 BE][payload]`.
pub fn encode_anytls_frame(cmd: u8, sid: u32, payload: &[u8]) -> Result<Vec<u8>, XoError> {
    let len = u16::try_from(payload.len())
        .map_err(|_| XoError::InvalidConfig("anytls frame payload exceeds u16".into()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(7));
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Build the mandatory unsplit initial write (index 0): `[32B SHA256(password)][u16 BE pad_len][pad]`.
#[must_use]
pub fn encode_anytls_initial_auth(password: &str, padding0: &[u8]) -> Vec<u8> {
    let hash = Sha256::digest(password.as_bytes());
    let pad_len = padding0.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(32 + 2 + pad_len);
    out.extend_from_slice(hash.as_slice());
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    if let Some(p) = padding0.get(..pad_len) {
        out.extend_from_slice(p);
    }
    out
}

/// AnyTLS outbound connector with hot-updatable padding scheme (from `cmdUpdatePaddingScheme`).
pub struct XoAnyTlsOutbound {
    label: String,
    endpoint: XoEndpoint,
    password: String,
    pub min_idle_session: u32,
    scheme: RwLock<XoAnyTlsPaddingScheme>,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
}

impl XoAnyTlsOutbound {
    #[must_use]
    pub fn new(
        label: String,
        endpoint: XoEndpoint,
        password: String,
        min_idle_session: u32,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Self {
        let effective_idle = if cfg!(feature = "ios-low-mem") {
            0
        } else {
            min_idle_session
        };
        Self {
            label,
            endpoint,
            password,
            min_idle_session: effective_idle,
            scheme: RwLock::new(XoAnyTlsPaddingScheme::default()),
            transport,
            security,
        }
    }

    /// Safely apply a server-pushed `cmdUpdatePaddingScheme` for future sessions.
    pub fn update_padding_scheme(&self, raw: &str) -> bool {
        let Some(parsed) = XoAnyTlsPaddingScheme::parse(raw) else {
            return false;
        };
        if let Ok(mut g) = self.scheme.write() {
            *g = parsed;
            return true;
        }
        false
    }
}

impl XoOutbound for XoAnyTlsOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        Box::pin(async move {
            let raw = self.transport.dial(&self.endpoint, ctx).await?;
            let secured = self.security.wrap(raw, &self.endpoint.host).await?;
            let mut stream = secured.stream;

            let mut seed = [0u8; 1];
            let _ = getrandom::fill(&mut seed);
            let pad0 = self
                .scheme
                .read()
                .map(|g| g.padding0_bytes(seed[0]))
                .unwrap_or_default();
            // Index 0 write: single contiguous write (never split).
            let auth = encode_anytls_initial_auth(&self.password, &pad0);
            stream.write_all(&auth).await?;

            // Send cmdSettings with empty client_metadata to avoid leaking client name.
            let settings = encode_anytls_frame(ANYTLS_CMD_SETTINGS, 0, b"")?;
            stream.write_all(&settings).await?;

            let syn = encode_anytls_frame(ANYTLS_CMD_SYN, 1, b"")?;
            stream.write_all(&syn).await?;
            stream.flush().await?;
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async {
            Err(XoError::InvalidConfig(
                "AnyTLS UDP-over-TCP requires active multiplexed session".into(),
            ))
        })
    }
}
