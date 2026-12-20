//! Rate-limited Brutal congestion controller implementing `quinn::congestion::Controller`
//! with polite ceiling negotiation and automatic fallback to standard `CUBIC` when `"auto"`.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, CubicConfig};

/// Minimum sane pacing floor in bytes/sec (128 KiB/s).
const MIN_BRUTAL_BPS: u64 = 128 * 1024;
/// Polite default cap when user enables polite mode without explicit Mbps (100 Mbps).
pub const POLITE_DEFAULT_CAP_BPS: u64 = 12_500_000;

/// Negotiate effective Brutal target rate (bytes/sec).
/// Returns `None` when server requests `"auto"` or no valid rate is configured
/// (signaling fallback to standard `CUBIC`).
#[must_use]
pub fn negotiate_brutal_bps(
    client_up_mbps: Option<u32>,
    server_cc_rx_header: Option<&str>,
    polite_cap_bps: Option<u64>,
) -> Option<u64> {
    let server_bps = match server_cc_rx_header.map(str::trim) {
        Some(h) if h.eq_ignore_ascii_case("auto") => return None,
        Some(h) => h.parse::<u64>().ok().filter(|&v| v > 0),
        None => None,
    };
    let client_bps = client_up_mbps.map(|m| u64::from(m).saturating_mul(125_000));
    let mut target = match (client_bps, server_bps) {
        (Some(c), Some(s)) => c.min(s),
        (Some(c), None) => c,
        (None, Some(s)) => s,
        (None, None) => return None,
    };
    if let Some(cap) = polite_cap_bps {
        target = target.min(cap);
    }
    Some(target.max(MIN_BRUTAL_BPS))
}

/// Factory installing either rate-limited Brutal or standard `CUBIC`.
#[derive(Debug, Clone)]
pub struct XoBrutalControllerFactory {
    target_bps: Option<u64>,
    fallback: CubicConfig,
}

impl XoBrutalControllerFactory {
    /// Construct a factory (`None` target selects `CUBIC` fallback).
    #[must_use]
    pub fn new(target_bps: Option<u64>) -> Self {
        Self {
            target_bps,
            fallback: CubicConfig::default(),
        }
    }

    /// Returns `true` when Brutal pacing is active.
    #[must_use]
    pub const fn is_brutal_active(&self) -> bool {
        self.target_bps.is_some()
    }
}

impl ControllerFactory for XoBrutalControllerFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        match self.target_bps {
            Some(bps) => Box::new(XoBrutalController {
                target_bps: bps,
                mtu: u64::from(current_mtu).max(1200),
                rtt: Duration::from_millis(50),
                last_ack_samples: 0,
                last_loss_samples: 0,
                _created_at: now,
            }),
            None => Arc::new(self.fallback.clone()).build(now, current_mtu),
        }
    }
}

struct XoBrutalController {
    target_bps: u64,
    mtu: u64,
    rtt: Duration,
    last_ack_samples: u64,
    last_loss_samples: u64,
    _created_at: Instant,
}

impl Controller for XoBrutalController {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get().max(Duration::from_millis(1));
        self.last_ack_samples = self.last_ack_samples.saturating_add(bytes);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.last_loss_samples = self.last_loss_samples.saturating_add(lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1200);
    }

    fn window(&self) -> u64 {
        let rtt_secs = self.rtt.as_secs_f64().max(0.005);
        // Compensate gently for observed loss (capped at 50% boost to stay polite).
        let total = self.last_ack_samples.saturating_add(self.last_loss_samples);
        let loss_ratio = if total > 0 {
            (self.last_loss_samples as f64 / total as f64).min(0.33)
        } else {
            0.0
        };
        let adjusted_bps = (self.target_bps as f64) / (1.0 - loss_ratio);
        let cwnd = (adjusted_bps * rtt_secs * 1.5) as u64;
        cwnd.max(self.mtu.saturating_mul(10))
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            target_bps: self.target_bps,
            mtu: self.mtu,
            rtt: self.rtt,
            last_ack_samples: self.last_ack_samples,
            last_loss_samples: self.last_loss_samples,
            _created_at: self._created_at,
        })
    }

    fn initial_window(&self) -> u64 {
        self.mtu.saturating_mul(10)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_negotiation_respects_auto_fallback_and_polite_cap() {
        assert_eq!(negotiate_brutal_bps(Some(200), Some("auto"), Some(POLITE_DEFAULT_CAP_BPS)), None);
        assert_eq!(negotiate_brutal_bps(None, None, None), None);
        let capped = negotiate_brutal_bps(Some(500), Some("100000000"), Some(POLITE_DEFAULT_CAP_BPS));
        assert_eq!(capped, Some(POLITE_DEFAULT_CAP_BPS));
        let server_lower = negotiate_brutal_bps(Some(500), Some("2000000"), Some(POLITE_DEFAULT_CAP_BPS));
        assert_eq!(server_lower, Some(2_000_000));
    }
}
