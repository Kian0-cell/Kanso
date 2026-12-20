//! XHTTP `packet-up` path formatting (`UUID`/`seq` in path, never query string)
//! and bounded out-of-order sequence reassembly buffer (`XHTTP_MAX_OOO_PACKETS`).

use std::collections::BTreeMap;

use xo_core::{XHTTP_MAX_OOO_PACKETS, XoError};

/// Build `packet-up` uplink path: `/{path}/{uuid}/{seq}`.
#[must_use]
pub fn packet_up_post_path(base_path: &str, session_uuid: &str, seq: u64) -> String {
    let trimmed = base_path.trim().trim_end_matches('/');
    let prefix = if trimmed.is_empty() {
        ""
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return format!("/{trimmed}/{session_uuid}/{seq}");
    };
    format!("{prefix}/{session_uuid}/{seq}")
}

/// Build `packet-up` / `stream-up` downlink GET path: `/{path}/{uuid}`.
#[must_use]
pub fn session_get_path(base_path: &str, session_uuid: &str) -> String {
    let trimmed = base_path.trim().trim_end_matches('/');
    let prefix = if trimmed.is_empty() {
        ""
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return format!("/{trimmed}/{session_uuid}");
    };
    format!("{prefix}/{session_uuid}")
}

/// Bounded sequence reassembler handling out-of-order `packet-up` POST chunks
/// (e.g. arriving `0, 2, 1` yields `[0, 1, 2]` cleanly).
pub struct XoPacketUpReassembler {
    next_seq: u64,
    max_ooo: usize,
    pending: BTreeMap<u64, Vec<u8>>,
}

impl Default for XoPacketUpReassembler {
    fn default() -> Self {
        Self::new(XHTTP_MAX_OOO_PACKETS)
    }
}

impl XoPacketUpReassembler {
    /// Construct a reassembler with explicit out-of-order queue cap.
    #[must_use]
    pub fn new(max_ooo: usize) -> Self {
        Self {
            next_seq: 0,
            max_ooo: max_ooo.max(1),
            pending: BTreeMap::new(),
        }
    }

    /// Push a chunk tagged with `seq` and return all newly contiguous ordered chunks.
    pub fn push(&mut self, seq: u64, data: Vec<u8>) -> Result<Vec<Vec<u8>>, XoError> {
        if seq < self.next_seq || self.pending.contains_key(&seq) {
            // Duplicate or stale packet ignored cleanly.
            return Ok(Vec::new());
        }
        if seq != self.next_seq && self.pending.len() >= self.max_ooo {
            return Err(XoError::TransportError(format!(
                "XHTTP packet-up OOO buffer exceeded {} packets",
                self.max_ooo
            )));
        }
        self.pending.insert(seq, data);

        let mut ready = Vec::new();
        while let Some(chunk) = self.pending.remove(&self.next_seq) {
            ready.push(chunk);
            self.next_seq = self.next_seq.saturating_add(1);
        }
        Ok(ready)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_out_of_order_0_2_1_and_enforces_cap() {
        assert_eq!(
            packet_up_post_path("/xhttp", "abc-123", 2),
            "/xhttp/abc-123/2"
        );
        let mut r = XoPacketUpReassembler::new(2);
        assert_eq!(r.push(0, b"A".to_vec()).unwrap(), vec![b"A".to_vec()]);
        assert!(r.push(2, b"C".to_vec()).unwrap().is_empty());
        let flushed = r.push(1, b"B".to_vec()).unwrap();
        assert_eq!(flushed, vec![b"B".to_vec(), b"C".to_vec()]);

        // Overflow OOO cap (2)
        assert!(r.push(10, b"x".to_vec()).unwrap().is_empty());
        assert!(r.push(11, b"y".to_vec()).unwrap().is_empty());
        assert!(r.push(12, b"z".to_vec()).is_err());
    }
}
