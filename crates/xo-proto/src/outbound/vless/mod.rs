//! VLESS wire encoding/decoding (`[version=0][16B UUID][addons_len][addons][cmd][port BE][atyp][addr]`)
//! supporting `cmd = 1 (TCP) / 2 (UDP) / 3 (Mux)`, response header stripping, and
//! explicit `XoError::FeatureDeferred` when `mlkem768x25519plus.*` encryption is configured.

pub mod vision;
pub mod xudp;

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay};
use crate::transport::xhttp::{XoXHttpConfig, dial_xhttp_stream};

/// VLESS command codes (note: VLESS order is `cmd -> port -> atyp -> addr`!).
pub const VLESS_CMD_TCP: u8 = 0x01;
/// VLESS UDP command.
pub const VLESS_CMD_UDP: u8 = 0x02;
/// VLESS Mux (`Mux.Cool` / `XUDP`) command.
pub const VLESS_CMD_MUX: u8 = 0x03;

/// Parse a hyphenated or bare hex UUID string into 16 raw bytes.
pub fn parse_uuid_bytes(raw: &str) -> Result<[u8; 16], XoError> {
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(XoError::ProxyAuthFailed("VLESS UUID must be 32 hex digits".into()));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 16];
    for i in 0..16 {
        let pair = bytes
            .get(i * 2..i * 2 + 2)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| XoError::ProxyAuthFailed("VLESS UUID invalid UTF-8".into()))?;
        let val = u8::from_str_radix(pair, 16)
            .map_err(|_| XoError::ProxyAuthFailed("VLESS UUID invalid hex".into()))?;
        if let Some(slot) = out.get_mut(i) {
            *slot = val;
        }
    }
    Ok(out)
}

/// Encode a VLESS request header.
///
/// Exact byte order (different from SOCKS5!):
/// `[0x00 version][16B uuid][addons_len][addons][cmd][port BE][atyp][addr]`
pub fn encode_vless_request(
    uuid: &[u8; 16],
    cmd: u8,
    target: &XoTargetAddr,
    flow: Option<&str>,
) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(64);
    out.push(0x00); // version
    out.extend_from_slice(uuid);

    // Optional protobuf Addons (`field 1 = string flow`)
    if let Some(f) = flow.filter(|s| !s.is_empty()) {
        let mut addons = Vec::with_capacity(f.len() + 4);
        addons.push(0x0a); // field 1, wire type 2
        crate::transport::grpc::encode_varint(f.len() as u64, &mut addons);
        addons.extend_from_slice(f.as_bytes());
        out.push(addons.len() as u8);
        out.extend_from_slice(&addons);
    } else {
        out.push(0x00);
    }

    out.push(cmd);
    if cmd == VLESS_CMD_MUX {
        // Mux.Cool ignores target port/addr in outer VLESS header; emit port=0, atyp=domain "v1.mux.cool"
        out.extend_from_slice(&0u16.to_be_bytes());
        out.push(0x02);
        let mux_host = b"v1.mux.cool";
        out.push(mux_host.len() as u8);
        out.extend_from_slice(mux_host);
        return Ok(out);
    }

    out.extend_from_slice(&target.port().to_be_bytes());
    match target {
        XoTargetAddr::Ipv4(ip, _) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        XoTargetAddr::Domain(dom, _) => {
            if dom.is_empty() || dom.len() > 255 {
                return Err(XoError::TransportError("VLESS domain len invalid".into()));
            }
            out.push(0x02);
            out.push(dom.len() as u8);
            out.extend_from_slice(dom.as_bytes());
        }
        XoTargetAddr::Ipv6(ip, _) => {
            out.push(0x03);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(out)
}

/// Read and validate the VLESS response header (`[version=0][addons_len][addons]`).
pub async fn read_vless_response_header<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>, XoError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x00 {
        return Err(XoError::TransportError(format!(
            "unexpected VLESS response version 0x{:02x}",
            head[0]
        )));
    }
    let alen = head[1] as usize;
    let mut addons = vec![0u8; alen];
    if alen > 0 {
        stream.read_exact(&mut addons).await?;
    }
    Ok(addons)
}

/// VLESS outbound connector supporting TCP, Vision flow control, XHTTP, and XUDP relay.
pub struct XoVlessOutbound {
    label: String,
    endpoint: XoEndpoint,
    uuid: [u8; 16],
    flow: Option<String>,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
    xhttp: Option<XoXHttpConfig>,
}

impl XoVlessOutbound {
    /// Construct a VLESS outbound, explicitly rejecting unimplemented `mlkem768x25519plus.*`
    /// encryption rather than silently downgrading to `"none"`.
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        uuid_str: &str,
        encryption: &str,
        flow: Option<String>,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Result<Self, XoError> {
        let enc_clean = encryption.trim();
        if !enc_clean.is_empty() && !enc_clean.eq_ignore_ascii_case("none") {
            return Err(XoError::FeatureDeferred(format!(
                "VLESS encryption '{enc_clean}' (non-none) deferred; refusing plaintext downgrade"
            )));
        }
        let uuid = parse_uuid_bytes(uuid_str)?;
        Ok(Self {
            label: label.into(),
            endpoint,
            uuid,
            flow,
            transport,
            security,
            xhttp: None,
        })
    }

    /// Attach XHTTP (SplitHTTP) framing so VLESS streams tunnel over HTTP/2.
    #[must_use]
    pub fn with_xhttp(mut self, cfg: XoXHttpConfig) -> Self {
        self.xhttp = Some(cfg);
        self
    }

    async fn open_stream(&self, ctx: &mut XoDialContext) -> Result<Box<dyn XoStream>, XoError> {
        if let Some(ref xhttp) = self.xhttp {
            dial_xhttp_stream(&self.endpoint, &self.transport, &self.security, xhttp, ctx).await
        } else {
            let raw = self.transport.dial(&self.endpoint, ctx).await?;
            let secured = self.security.wrap(raw, &self.endpoint.host).await?;
            Ok(secured.stream)
        }
    }
}

impl XoOutbound for XoVlessOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let target = ctx.target.clone();
        Box::pin(async move {
            let mut stream = self.open_stream(ctx).await?;
            let header = encode_vless_request(&self.uuid, VLESS_CMD_TCP, &target, self.flow.as_deref())?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            let _ = read_vless_response_header(&mut stream).await?;
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        let target = ctx.target.clone();
        let src = ctx.inbound_source;
        let flow = self.flow.clone();
        Box::pin(async move {
            if !vision::allow_udp_443(flow.as_deref(), target.port()) {
                return Err(XoError::TransportError(
                    "xtls-rprx-vision blocks udp/443 (use xtls-rprx-vision-udp443 to allow)".into(),
                ));
            }
            let mut stream = self.open_stream(ctx).await?;
            let header = encode_vless_request(&self.uuid, VLESS_CMD_MUX, &target, None)?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            let _ = read_vless_response_header(&mut stream).await?;
            let global_id = xudp::compute_global_id(&src);
            Ok(Box::new(xudp::XoXudpRelay::new(stream, global_id)) as Box<dyn XoUdpRelay>)
        })
    }
}
