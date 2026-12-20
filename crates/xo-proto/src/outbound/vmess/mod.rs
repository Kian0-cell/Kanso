//! `XoVmessOutbound` — Tier 2 VMess AEAD client (strictly enforces `alterId == 0`).

pub mod header;
pub mod kdf;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;
use uuid::Uuid;
use xo_core::XoError;

use crate::addr::XoEndpoint;
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay};
use header::{XoVmessSecurity, seal_vmess_aead_header};

/// VMess AEAD outbound connector.
pub struct XoVmessOutbound {
    label: String,
    endpoint: XoEndpoint,
    uuid_bytes: [u8; 16],
    security_cipher: XoVmessSecurity,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
}

impl XoVmessOutbound {
    /// Construct a validated VMess AEAD outbound; explicitly rejects legacy `alterId > 0`.
    pub fn new(
        label: String,
        endpoint: XoEndpoint,
        uuid_str: &str,
        alter_id: u16,
        security_cipher_str: &str,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Result<Self, XoError> {
        if alter_id != 0 {
            return Err(XoError::InvalidConfig(
                "Legacy VMess MD5 alterId > 0 is unsupported; use AEAD alterId=0".into(),
            ));
        }
        let parsed = Uuid::parse_str(uuid_str.trim())
            .map_err(|_| XoError::InvalidConfig("invalid VMess UUID".into()))?;
        let security_cipher = XoVmessSecurity::parse(security_cipher_str)?;
        Ok(Self {
            label,
            endpoint,
            uuid_bytes: *parsed.as_bytes(),
            security_cipher,
            transport,
            security,
        })
    }
}

impl XoOutbound for XoVmessOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        Box::pin(async move {
            let raw = self.transport.dial(&self.endpoint, ctx).await?;
            let secured = self
                .security
                .wrap(raw, &self.endpoint.host)
                .await?;
            let mut stream = secured.stream;

            let mut rng_buf = [0u8; 45];
            getrandom::fill(&mut rng_buf)
                .map_err(|e| XoError::TransportError(format!("vmess rng: {e}")))?;
            let mut rand_bytes = [0u8; 4];
            rand_bytes.copy_from_slice(&rng_buf[0..4]);
            let mut conn_nonce = [0u8; 8];
            conn_nonce.copy_from_slice(&rng_buf[4..12]);
            let mut req_key = [0u8; 16];
            req_key.copy_from_slice(&rng_buf[12..28]);
            let mut req_iv = [0u8; 16];
            req_iv.copy_from_slice(&rng_buf[28..44]);
            let resp_auth_v = rng_buf[44];
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let sealed = seal_vmess_aead_header(
                &self.uuid_bytes,
                self.security_cipher,
                &ctx.target,
                false,
                ts,
                u32::from_be_bytes(rand_bytes),
                conn_nonce,
                req_key,
                req_iv,
                resp_auth_v,
            )?;
            stream.write_all(&sealed.wire_bytes).await?;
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
                "VMess UDP relay requires session codec binding".into(),
            ))
        })
    }
}
