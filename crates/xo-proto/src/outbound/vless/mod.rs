//! VLESS wire encoding/decoding (`[version=0][16B UUID][addons_len][addons][cmd][port BE][atyp][addr]`)
//! supporting `cmd = 1 (TCP) / 2 (UDP) / 3 (Mux)`, response header stripping, and
//! explicit `XoError::FeatureDeferred` when `mlkem768x25519plus.*` encryption is configured.

pub mod encryption;
pub mod vision;
pub mod xudp;

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoSecurity, XoStream, XoTransport, XoUdpRelay};
use crate::transport::grpc::{XoGrpcConfig, dial_grpc_stream};
use crate::transport::httpupgrade::upgrade_http_upgrade;
use crate::transport::ws::{XoWsConfig, upgrade_websocket};
use crate::transport::xhttp::{XoXHttpConfig, dial_xhttp_stream};

/// Carrier transport layer wrapped beneath VLESS (and optional VLESS Encryption).
#[derive(Debug, Clone)]
pub enum XoVlessCarrier {
    /// Raw TCP (optionally wrapped by TLS / REALITY).
    Raw,
    /// HTTP/2 XHTTP (SplitHTTP) `stream-one` / `stream-up` / `packet-up`.
    XHttp(XoXHttpConfig),
    /// WebSocket framing over TLS/plain TCP.
    WebSocket(XoWsConfig),
    /// HTTPUpgrade `101 Switching Protocols` framing.
    HttpUpgrade {
        path: String,
        host: Option<String>,
        headers: std::collections::BTreeMap<String, String>,
    },
    /// HTTP/2 gRPC (`gun` / `multiMode`).
    Grpc(XoGrpcConfig),
}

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

/// VLESS outbound connector supporting TCP, Vision flow control, XHTTP,
/// WebSocket, gRPC, HTTPUpgrade, post-quantum `mlkem768x25519plus` VLESS Encryption, and XUDP relay.
pub struct XoVlessOutbound {
    label: String,
    endpoint: XoEndpoint,
    uuid: [u8; 16],
    flow: Option<String>,
    transport: Arc<dyn XoTransport>,
    security: Arc<dyn XoSecurity>,
    carrier: XoVlessCarrier,
    encryption: Option<encryption::XoVlessEncryptionClient>,
}

impl XoVlessOutbound {
    /// Construct a VLESS outbound, supporting `"none"` and Xray-core
    /// `mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>...` encryption.
    /// Raw key material is always redacted from error messages.
    pub fn new(
        label: impl Into<String>,
        endpoint: XoEndpoint,
        uuid_str: &str,
        encryption_spec: &str,
        flow: Option<String>,
        transport: Arc<dyn XoTransport>,
        security: Arc<dyn XoSecurity>,
    ) -> Result<Self, XoError> {
        let enc_clean = encryption_spec.trim();
        let encryption = if enc_clean.is_empty() || enc_clean.eq_ignore_ascii_case("none") {
            None
        } else {
            let parsed = encryption::XoVlessEncryptionConfig::parse(enc_clean).map_err(|e| {
                XoError::InvalidConfig(format!(
                    "VLESS encryption '{}' invalid: {e}",
                    encryption::redact_encryption_spec(enc_clean)
                ))
            })?;
            parsed.map(encryption::XoVlessEncryptionClient::new)
        };
        let uuid = parse_uuid_bytes(uuid_str)?;
        Ok(Self {
            label: label.into(),
            endpoint,
            uuid,
            flow,
            transport,
            security,
            carrier: XoVlessCarrier::Raw,
            encryption,
        })
    }

    /// Attach XHTTP (SplitHTTP) framing so VLESS streams tunnel over HTTP/2.
    #[must_use]
    pub fn with_xhttp(mut self, cfg: XoXHttpConfig) -> Self {
        self.carrier = XoVlessCarrier::XHttp(cfg);
        self
    }

    /// Attach a carrier transport (`XHttp` / `WebSocket` / `HttpUpgrade` / `Grpc`).
    #[must_use]
    pub fn with_carrier(mut self, carrier: XoVlessCarrier) -> Self {
        self.carrier = carrier;
        self
    }

    async fn open_carrier(&self, ctx: &mut XoDialContext) -> Result<Box<dyn XoStream>, XoError> {
        match &self.carrier {
            XoVlessCarrier::Raw => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let secured = self.security.wrap(raw, &self.endpoint.host).await?;
                Ok(secured.stream)
            }
            XoVlessCarrier::XHttp(xhttp) => {
                dial_xhttp_stream(&self.endpoint, &self.transport, &self.security, xhttp, ctx).await
            }
            XoVlessCarrier::WebSocket(ws_cfg) => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let sni = if ws_cfg.host.trim().is_empty() {
                    self.endpoint.host.as_str()
                } else {
                    ws_cfg.host.as_str()
                };
                let secured = self.security.wrap(raw, sni).await?;
                upgrade_websocket(secured.stream, ws_cfg, None).await
            }
            XoVlessCarrier::HttpUpgrade {
                path,
                host,
                headers,
            } => {
                let raw = self.transport.dial(&self.endpoint, ctx).await?;
                let effective_host = host
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&self.endpoint.host);
                let secured = self.security.wrap(raw, effective_host).await?;
                upgrade_http_upgrade(secured.stream, effective_host, path, headers).await
            }
            XoVlessCarrier::Grpc(grpc_cfg) => {
                dial_grpc_stream(&self.endpoint, &self.transport, &self.security, grpc_cfg, ctx).await
            }
        }
    }

    async fn open_stream(
        &self,
        ctx: &mut XoDialContext,
    ) -> Result<(Box<dyn XoStream>, bool), XoError> {
        let carrier = self.open_carrier(ctx).await?;
        if let Some(ref enc) = self.encryption {
            enc.handshake(carrier).await
        } else {
            Ok((carrier, false))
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
            let header = encode_vless_request(&self.uuid, VLESS_CMD_TCP, &target, self.flow.as_deref())?;
            for attempt in 0..2 {
                let (mut stream, used_0rtt) = self.open_stream(ctx).await?;
                stream.write_all(&header).await?;
                stream.flush().await?;
                match read_vless_response_header(&mut stream).await {
                    Ok(_) => return Ok(stream),
                    Err(e) if attempt == 0 && used_0rtt => {
                        tracing::debug!(
                            target: "xo::proto",
                            error = %e,
                            "VLESS 0-RTT ticket rejected; retrying full 1-RTT handshake"
                        );
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(XoError::TransportError("VLESS handshake retry exhausted".into()))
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
            let (mut stream, _used_0rtt) = self.open_stream(ctx).await?;
            let header = encode_vless_request(&self.uuid, VLESS_CMD_MUX, &target, None)?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            let _ = read_vless_response_header(&mut stream).await?;
            let global_id = xudp::compute_global_id(&src);
            Ok(Box::new(xudp::XoXudpRelay::new(stream, global_id)) as Box<dyn XoUdpRelay>)
        })
    }
}
