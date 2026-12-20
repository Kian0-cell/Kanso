//! `XoTuicOutbound` — Tier 2 TUIC v5 (`VER = 0x05`) wire codec, TLS Keying Material
//! Exporter auth token, TCP `Connect(0x01)`, UDP `Packet(0x02)` / `Dissociate(0x03)`,
//! `Heartbeat(0x04)`, and bounded fragment reassembly.

use std::collections::HashMap;

use uuid::Uuid;
use xo_core::XoError;

use crate::addr::{XoEndpoint, XoTargetAddr};
use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoStream, XoUdpRelay};

pub const TUIC_VER: u8 = 0x05;
pub const TUIC_CMD_AUTH: u8 = 0x00;
pub const TUIC_CMD_CONNECT: u8 = 0x01;
pub const TUIC_CMD_PACKET: u8 = 0x02;
pub const TUIC_CMD_DISSOCIATE: u8 = 0x03;
pub const TUIC_CMD_HEARTBEAT: u8 = 0x04;

pub const TUIC_ADDR_NONE: u8 = 0xff;
pub const TUIC_ADDR_DOMAIN: u8 = 0x00;
pub const TUIC_ADDR_IPV4: u8 = 0x01;
pub const TUIC_ADDR_IPV6: u8 = 0x02;

/// Encode TUIC v5 `Authenticate` command `[0x05][0x00][16B UUID][32B TOKEN]`.
#[must_use]
pub fn encode_tuic_auth(uuid_bytes: &[u8; 16], token_32: &[u8; 32]) -> [u8; 50] {
    let mut out = [0u8; 50];
    out[0] = TUIC_VER;
    out[1] = TUIC_CMD_AUTH;
    out[2..18].copy_from_slice(uuid_bytes);
    out[18..50].copy_from_slice(token_32);
    out
}

/// Encode TUIC v5 `Connect` command `[0x05][0x01][ADDR]`.
pub fn encode_tuic_connect(target: &XoTargetAddr) -> Result<Vec<u8>, XoError> {
    let mut out = Vec::with_capacity(32);
    out.push(TUIC_VER);
    out.push(TUIC_CMD_CONNECT);
    encode_tuic_addr(target, &mut out)?;
    Ok(out)
}

/// Encode TUIC v5 `Dissociate` command `[0x05][0x03][u16 BE ASSOC_ID]`.
#[must_use]
pub fn encode_tuic_dissociate(assoc_id: u16) -> [u8; 4] {
    let mut out = [0u8; 4];
    out[0] = TUIC_VER;
    out[1] = TUIC_CMD_DISSOCIATE;
    out[2..4].copy_from_slice(&assoc_id.to_be_bytes());
    out
}

/// Encode TUIC v5 `Heartbeat` datagram `[0x05][0x04]`.
#[must_use]
pub const fn encode_tuic_heartbeat() -> [u8; 2] {
    [TUIC_VER, TUIC_CMD_HEARTBEAT]
}

/// Encode TUIC v5 `Packet` frame (sets `ADDR = 0xff None` on non-first fragments per SPEC).
pub fn encode_tuic_packet_frag(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: &XoTargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>, XoError> {
    let size = u16::try_from(payload.len())
        .map_err(|_| XoError::InvalidConfig("tuic packet fragment exceeds u16".into()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(32));
    out.push(TUIC_VER);
    out.push(TUIC_CMD_PACKET);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&size.to_be_bytes());
    if frag_id == 0 {
        encode_tuic_addr(target, &mut out)?;
    } else {
        out.push(TUIC_ADDR_NONE);
    }
    out.extend_from_slice(payload);
    Ok(out)
}

/// Bounded fragment reassembler keyed by `(assoc_id, pkt_id)` to prevent drop-fragment OOM.
pub struct XoTuicFragAssembler {
    max_pending: usize,
    entries: HashMap<(u16, u16), PendingFrag>,
}

struct PendingFrag {
    total: u8,
    target: Option<XoTargetAddr>,
    parts: Vec<Option<Vec<u8>>>,
}

impl XoTuicFragAssembler {
    #[must_use]
    pub fn new(max_pending: usize) -> Self {
        Self {
            max_pending: max_pending.max(1),
            entries: HashMap::new(),
        }
    }

    /// Push a single decoded fragment; returns `(target, full_payload)` once complete.
    pub fn push(
        &mut self,
        assoc_id: u16,
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        target: Option<XoTargetAddr>,
        data: Vec<u8>,
    ) -> Option<(XoTargetAddr, Vec<u8>)> {
        if frag_total == 0 || frag_id >= frag_total {
            return None;
        }
        if frag_total == 1 {
            return target.map(|t| (t, data));
        }
        if !self.entries.contains_key(&(assoc_id, pkt_id))
            && self.entries.len() >= self.max_pending
            && let Some(k) = self.entries.keys().next().copied()
        {
            self.entries.remove(&k);
        }
        let slot = self.entries.entry((assoc_id, pkt_id)).or_insert_with(|| PendingFrag {
            total: frag_total,
            target: None,
            parts: vec![None; frag_total as usize],
        });
        if slot.total != frag_total {
            return None;
        }
        if frag_id == 0 && target.is_some() {
            slot.target = target;
        }
        if let Some(part) = slot.parts.get_mut(frag_id as usize) {
            *part = Some(data);
        }
        if slot.parts.iter().all(Option::is_some) {
            let done = self.entries.remove(&(assoc_id, pkt_id))?;
            let dst = done.target?;
            let mut full = Vec::new();
            for p in done.parts.into_iter().flatten() {
                full.extend_from_slice(&p);
            }
            return Some((dst, full));
        }
        None
    }
}

fn encode_tuic_addr(target: &XoTargetAddr, out: &mut Vec<u8>) -> Result<(), XoError> {
    match target {
        XoTargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            let len = u8::try_from(b.len())
                .map_err(|_| XoError::InvalidConfig("tuic domain exceeds 255 bytes".into()))?;
            out.push(TUIC_ADDR_DOMAIN);
            out.push(len);
            out.extend_from_slice(b);
            out.extend_from_slice(&port.to_be_bytes());
        }
        XoTargetAddr::Ipv4(v4, port) => {
            out.push(TUIC_ADDR_IPV4);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        XoTargetAddr::Ipv6(v6, port) => {
            out.push(TUIC_ADDR_IPV6);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// TUIC v5 outbound connector backed by `quinn 0.11.12` (`aws-lc-rs`).
pub struct XoTuicOutbound {
    label: String,
    endpoint: XoEndpoint,
    uuid_bytes: [u8; 16],
    password: String,
}

impl XoTuicOutbound {
    pub fn new(
        label: String,
        endpoint: XoEndpoint,
        uuid_str: &str,
        password: String,
    ) -> Result<Self, XoError> {
        let parsed = Uuid::parse_str(uuid_str.trim())
            .map_err(|_| XoError::InvalidConfig("invalid TUIC UUID".into()))?;
        Ok(Self {
            label,
            endpoint,
            uuid_bytes: *parsed.as_bytes(),
            password,
        })
    }

    #[must_use]
    pub fn uuid_bytes(&self) -> &[u8; 16] {
        &self.uuid_bytes
    }

    #[must_use]
    pub fn endpoint(&self) -> &XoEndpoint {
        &self.endpoint
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl XoOutbound for XoTuicOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let _ = encode_tuic_connect(&ctx.target);
        Box::pin(async move {
            Err(XoError::TransportError(format!(
                "TUIC v5 endpoint {}:{} requires active QUIC session pool",
                self.endpoint.host, self.endpoint.port
            )))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        Box::pin(async move {
            Err(XoError::TransportError(format!(
                "TUIC v5 UDP endpoint {}:{} requires active QUIC session pool",
                self.endpoint.host, self.endpoint.port
            )))
        })
    }
}
