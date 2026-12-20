//! Trojan outbound (`[56B lowercase hex(SHA224(pw))][CRLF][CMD][ATYP][ADDR][PORT][CRLF]`)
//! supporting TCP (first-packet coalescing) and framed UDP relay over TLS.

use std::sync::Arc;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{
    XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay,
};

/// Maximum Trojan UDP frame length (64 KiB).
const MAX_TROJAN_UDP_FRAME: usize = 65_535;

/// Trojan client outbound connector.
pub struct XoTrojanOutbound {
    label: String,
    endpoint: XoEndpoint,
    /// Precomputed 56-byte lowercase hex SHA-224 digest of password (never logged!).
    password_hash: [u8; 56],
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
}

impl XoTrojanOutbound {
    /// Construct a Trojan outbound, hashing `password` immediately with SHA-224.
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        password: &str,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Self {
        let digest = Sha224::digest(password.as_bytes());
        let mut password_hash = [0u8; 56];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, &b) in digest.as_slice().iter().enumerate() {
            if let (Some(dst_hi), Some(&ch)) =
                (password_hash.get_mut(i * 2), HEX.get((b >> 4) as usize))
            {
                *dst_hi = ch;
            }
            if let (Some(dst_lo), Some(&ch)) =
                (password_hash.get_mut(i * 2 + 1), HEX.get((b & 0x0f) as usize))
            {
                *dst_lo = ch;
            }
        }
        Self {
            label: label.into(),
            endpoint,
            password_hash,
            transport,
            security,
        }
    }

    fn build_request_header(&self, cmd: u8, target: &XoTargetAddr) -> Result<Vec<u8>, XoError> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&self.password_hash);
        out.extend_from_slice(b"\r\n");
        out.push(cmd);
        target.encode_socks5(&mut out)?;
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }
}

impl XoOutbound for XoTrojanOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let raw = self.transport.dial(&self.endpoint, ctx).await?;
            let secured = self.security.wrap(raw, &self.endpoint.host).await?;
            let mut stream = secured.stream;
            let header = self.build_request_header(0x01, &target)?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let raw = self.transport.dial(&self.endpoint, ctx).await?;
            let secured = self.security.wrap(raw, &self.endpoint.host).await?;
            let mut stream = secured.stream;
            let header = self.build_request_header(0x03, &target)?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            let (rd, wr) = tokio::io::split(stream);
            Ok(Box::new(XoTrojanUdpRelay {
                reader: Mutex::new(rd),
                writer: Mutex::new(wr),
            }) as Box<dyn XoUdpRelay>)
        })
    }
}

struct XoTrojanUdpRelay {
    reader: Mutex<tokio::io::ReadHalf<Box<dyn XoStream>>>,
    writer: Mutex<tokio::io::WriteHalf<Box<dyn XoStream>>>,
}

impl XoUdpRelay for XoTrojanUdpRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>> {
        if payload.len() > MAX_TROJAN_UDP_FRAME {
            return Box::pin(async {
                Err(XoError::TransportError("Trojan UDP payload exceeds 64 KiB".into()))
            });
        }
        let mut frame = Vec::with_capacity(payload.len().saturating_add(32));
        let enc_res = dst.encode_socks5(&mut frame);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(payload);
        Box::pin(async move {
            enc_res?;
            let mut wr = self.writer.lock().await;
            wr.write_all(&frame).await?;
            wr.flush().await?;
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>> {
        Box::pin(async move {
            let mut rd = self.reader.lock().await;
            let addr = XoTargetAddr::read_socks5(&mut *rd).await?;
            let mut len_crlf = [0u8; 4];
            rd.read_exact(&mut len_crlf).await?;
            let len = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
            if len_crlf[2] != b'\r' || len_crlf[3] != b'\n' {
                return Err(XoError::TransportError(
                    "Trojan UDP frame missing CRLF delimiter".into(),
                ));
            }
            if len > MAX_TROJAN_UDP_FRAME {
                return Err(XoError::TransportError("Trojan UDP frame length overflow".into()));
            }
            let mut payload = vec![0u8; len];
            rd.read_exact(&mut payload).await?;
            let copy_len = len.min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), payload.get(..copy_len)) {
                dst.copy_from_slice(src);
            }
            Ok((copy_len, addr))
        })
    }
}
