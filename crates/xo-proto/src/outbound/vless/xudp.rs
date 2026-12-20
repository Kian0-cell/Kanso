//! Single-stream `XUDP` (`Mux.Cool` with sub-session `ID = 0` and 8-byte `GlobalID`)
//! preserving Full-Cone destination/source addresses across UDP targets.

use std::net::SocketAddr;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use xo_core::XoError;

use crate::addr::XoTargetAddr;
use crate::traits::{XoBoxFuture, XoStream, XoUdpRelay};

/// `Mux.Cool` session status bytes.
pub const MUX_STATUS_NEW: u8 = 0x01;
pub const MUX_STATUS_KEEP: u8 = 0x02;
pub const MUX_STATUS_END: u8 = 0x03;
pub const MUX_STATUS_KEEPALIVE: u8 = 0x04;
/// `Mux.Cool` option bit indicating payload data follows.
pub const MUX_OPT_DATA: u8 = 0x01;
/// `Mux.Cool` UDP network code.
pub const MUX_NET_UDP: u8 = 0x02;

/// Compute deterministic 8-byte Full-Cone `GlobalID` from a client source socket address.
#[must_use]
pub fn compute_global_id(src: &SocketAddr) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"XO-XUDP-GID:v1\0");
    h.update(src.to_string().as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 8];
    if let Some(prefix) = d.as_slice().get(..8) {
        out.copy_from_slice(prefix);
    }
    out
}

/// Encode a `Mux.Cool` / `XUDP` UDP frame (`session_id = 0`).
pub fn encode_xudp_frame(
    is_new: bool,
    global_id: Option<&[u8; 8]>,
    dst: &XoTargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>, XoError> {
    let mut meta = Vec::with_capacity(48);
    meta.extend_from_slice(&0u16.to_be_bytes()); // ID = 0 for single-stream XUDP
    meta.push(if is_new { MUX_STATUS_NEW } else { MUX_STATUS_KEEP });
    meta.push(MUX_OPT_DATA);
    meta.push(MUX_NET_UDP);
    meta.extend_from_slice(&dst.port().to_be_bytes());
    match dst {
        XoTargetAddr::Ipv4(ip, _) => {
            meta.push(0x01);
            meta.extend_from_slice(&ip.octets());
        }
        XoTargetAddr::Domain(dom, _) => {
            if dom.len() > 255 {
                return Err(XoError::TransportError("XUDP domain too long".into()));
            }
            meta.push(0x02);
            meta.push(dom.len() as u8);
            meta.extend_from_slice(dom.as_bytes());
        }
        XoTargetAddr::Ipv6(ip, _) => {
            meta.push(0x03);
            meta.extend_from_slice(&ip.octets());
        }
    }
    if is_new && let Some(gid) = global_id {
        meta.extend_from_slice(gid);
    }

    let mut frame = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    frame.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    frame.extend_from_slice(&meta);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// `XoUdpRelay` implementation multiplexing UDP datagrams over a single `XUDP` stream.
pub struct XoXudpRelay {
    reader: Mutex<tokio::io::ReadHalf<Box<dyn XoStream>>>,
    writer: Mutex<tokio::io::WriteHalf<Box<dyn XoStream>>>,
    global_id: [u8; 8],
    sent_new: std::sync::atomic::AtomicBool,
}

impl XoXudpRelay {
    /// Wrap a VLESS `Mux` stream with its Full-Cone `GlobalID`.
    #[must_use]
    pub fn new(stream: Box<dyn XoStream>, global_id: [u8; 8]) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
            global_id,
            sent_new: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl XoUdpRelay for XoXudpRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a XoTargetAddr,
    ) -> XoBoxFuture<'a, Result<(), XoError>> {
        let is_new = !self.sent_new.swap(true, std::sync::atomic::Ordering::SeqCst);
        let frame_res = encode_xudp_frame(is_new, Some(&self.global_id), dst, payload);
        Box::pin(async move {
            let frame = frame_res?;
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
            loop {
                let mut mlen_buf = [0u8; 2];
                rd.read_exact(&mut mlen_buf).await?;
                let mlen = u16::from_be_bytes(mlen_buf) as usize;
                let mut meta = vec![0u8; mlen];
                rd.read_exact(&mut meta).await?;
                let status = meta.get(2).copied().unwrap_or(0);
                let opt = meta.get(3).copied().unwrap_or(0);

                if status == MUX_STATUS_KEEPALIVE {
                    if (opt & MUX_OPT_DATA) != 0 {
                        let mut plen_buf = [0u8; 2];
                        rd.read_exact(&mut plen_buf).await?;
                        let plen = u16::from_be_bytes(plen_buf) as usize;
                        let mut discard = vec![0u8; plen];
                        rd.read_exact(&mut discard).await?;
                    }
                    continue;
                }
                if status == MUX_STATUS_END {
                    return Err(XoError::TransportError("XUDP session closed by server".into()));
                }

                let addr = decode_xudp_addr(&meta)?;
                if (opt & MUX_OPT_DATA) == 0 {
                    continue;
                }
                let mut plen_buf = [0u8; 2];
                rd.read_exact(&mut plen_buf).await?;
                let plen = u16::from_be_bytes(plen_buf) as usize;
                let mut payload = vec![0u8; plen];
                rd.read_exact(&mut payload).await?;
                let copy_len = plen.min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), payload.get(..copy_len)) {
                    dst.copy_from_slice(src);
                }
                return Ok((copy_len, addr));
            }
        })
    }
}

fn decode_xudp_addr(meta: &[u8]) -> Result<XoTargetAddr, XoError> {
    if meta.len() < 8 {
        return Err(XoError::TransportError("XUDP metadata too short".into()));
    }
    let port = u16::from_be_bytes([
        meta.get(5).copied().unwrap_or(0),
        meta.get(6).copied().unwrap_or(0),
    ]);
    let atyp = meta.get(7).copied().unwrap_or(0);
    match atyp {
        0x01 => {
            let b = meta
                .get(8..12)
                .ok_or_else(|| XoError::TransportError("truncated XUDP IPv4".into()))?;
            Ok(XoTargetAddr::Ipv4(
                std::net::Ipv4Addr::new(
                    b.first().copied().unwrap_or(0),
                    b.get(1).copied().unwrap_or(0),
                    b.get(2).copied().unwrap_or(0),
                    b.get(3).copied().unwrap_or(0),
                ),
                port,
            ))
        }
        0x02 => {
            let dlen = meta.get(8).copied().unwrap_or(0) as usize;
            let b = meta
                .get(9..9 + dlen)
                .ok_or_else(|| XoError::TransportError("truncated XUDP domain".into()))?;
            let dom = std::str::from_utf8(b)
                .map_err(|_| XoError::TransportError("XUDP domain not UTF-8".into()))?
                .to_owned();
            Ok(XoTargetAddr::Domain(dom, port))
        }
        0x03 => {
            let b = meta
                .get(8..24)
                .ok_or_else(|| XoError::TransportError("truncated XUDP IPv6".into()))?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            Ok(XoTargetAddr::Ipv6(std::net::Ipv6Addr::from(arr), port))
        }
        other => Err(XoError::TransportError(format!("unknown XUDP ATYP 0x{other:02x}"))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn xudp_global_id_is_shared_for_same_source_port() {
        let src: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let gid1 = compute_global_id(&src);
        let gid2 = compute_global_id(&src);
        assert_eq!(gid1, gid2);

        let dst1 = XoTargetAddr::from_host_port("127.0.0.1", 53);
        let f_new = encode_xudp_frame(true, Some(&gid1), &dst1, b"abc").unwrap();
        let f_keep = encode_xudp_frame(false, Some(&gid1), &dst1, b"xyz").unwrap();
        // New frame includes 8B GlobalID whereas Keep omits it.
        assert_eq!(f_new.len(), f_keep.len() + 8);
    }
}
