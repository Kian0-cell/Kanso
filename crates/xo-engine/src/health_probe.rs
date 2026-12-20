//! Multi-dimensional node health scoring (handshake RTT, TTFB, packet loss, jitter).

/// Raw multi-dimensional probe measurements for one node check cycle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct XoHealthMetrics {
    pub handshake_ms: u32,
    pub ttfb_ms: u32,
    pub packet_loss_pct: f32,
    pub jitter_ms: u32,
}

/// Weighted health score (`0..=100`, higher is healthier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XoHealthScore {
    pub score: u8,
    pub reachable: bool,
}

/// Compute a weighted health score prioritizing reliability (loss & jitter) over raw ping.
#[must_use]
pub fn score_node_health(m: &XoHealthMetrics) -> XoHealthScore {
    if m.packet_loss_pct >= 99.9 {
        return XoHealthScore {
            score: 0,
            reachable: false,
        };
    }
    let hs_penalty = (m.handshake_ms as f32 / 25.0).min(25.0);
    let ttfb_penalty = (m.ttfb_ms as f32 / 40.0).min(25.0);
    let loss_penalty = (m.packet_loss_pct * 0.8).clamp(0.0, 40.0);
    let jitter_penalty = (m.jitter_ms as f32 / 15.0).min(15.0);
    let raw = (100.0 - hs_penalty - ttfb_penalty - loss_penalty - jitter_penalty).clamp(0.0, 100.0);
    XoHealthScore {
        score: raw.round() as u8,
        reachable: true,
    }
}
