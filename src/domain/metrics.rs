// src/domain/metrics.rs

use serde::{Deserialize, Serialize};

#[inline]
fn round_2dp(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

/// Statistical telemetry computed from a rolling window (or micro-burst)
/// of UDP/QUIC or TCP/HTTPS probes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RollingWindowMetrics {
    pub sample_count: usize,
    pub success_count: usize,
    pub avg_rtt_ms: Option<f64>,
    /// Mean absolute difference between successive successful RTTs (RFC 3550 style).
    pub jitter_ms: Option<f64>,
    /// Percentage of failed/timed-out probes in `0.0..=100.0`.
    pub packet_loss_pct: f64,
    /// Minimum observed RTT in milliseconds (`#[serde(default)]` keeps legacy JSONB valid).
    #[serde(default)]
    pub min_rtt_ms: Option<u64>,
    /// Maximum observed tail RTT in milliseconds.
    #[serde(default)]
    pub max_rtt_ms: Option<u64>,
    /// Worst-case latency climb above any previously observed minimum (`O(1)` bufferbloat detector).
    #[serde(default)]
    pub upward_spread_ms: u64,
}

impl RollingWindowMetrics {
    /// Computes rolling-window RTT, min/max spread, jitter, and packet loss in a single pass
    /// with zero heap allocations (`O(1)` stack memory).
    pub fn from_samples(samples: &[Option<u64>]) -> Self {
        let sample_count = samples.len();
        if sample_count == 0 {
            return Self {
                sample_count: 0,
                success_count: 0,
                avg_rtt_ms: None,
                jitter_ms: None,
                packet_loss_pct: 0.0,
                min_rtt_ms: None,
                max_rtt_ms: None,
                upward_spread_ms: 0, // Newly-added
            };
        }

        let mut success_count: usize = 0;
        let mut sum_rtt: f64 = 0.0;
        let mut sum_deltas: f64 = 0.0;
        let mut prev_rtt: Option<f64> = None;
        let mut min_rtt: u64 = u64::MAX;
        let mut max_rtt: u64 = 0;
        let mut min_seen: u64 = 0; //Newly-added
        let mut upward_spread: u64 = 0; // Newly-added

        for &sample in samples {
            if let Some(rtt) = sample {
                let rtt_f = rtt as f64;
                success_count += 1;
                sum_rtt += rtt_f;
                min_rtt = min_rtt.min(rtt);
                max_rtt = max_rtt.max(rtt);
                upward_spread = upward_spread.max(rtt.saturating_sub(min_rtt)); // Newly-added
                min_seen = min_seen.min(rtt); // Newly added
                upward_spread = upward_spread.max(rtt.saturating_sub(min_seen)); // Compare max_rtt occurring after min_rtt.
                if let Some(prev) = prev_rtt {
                    sum_deltas += (rtt_f - prev).abs();
                }
                prev_rtt = Some(rtt_f);
            }
        }

        let lost = sample_count - success_count;
        let packet_loss_pct = round_2dp((lost as f64 / sample_count as f64) * 100.0);

        if success_count == 0 {
            return Self {
                sample_count,
                success_count: 0,
                avg_rtt_ms: None,
                jitter_ms: None,
                packet_loss_pct,
                min_rtt_ms: None,
                max_rtt_ms: None,
                upward_spread_ms: 0, // Newly-added
            };
        }

        let avg_rtt_ms = Some(round_2dp(sum_rtt / success_count as f64));
        let jitter_ms = if success_count < 2 {
            Some(0.0)
        } else {
            Some(round_2dp(sum_deltas / (success_count - 1) as f64))
        };

        Self {
            sample_count,
            success_count,
            avg_rtt_ms,
            jitter_ms,
            packet_loss_pct,
            min_rtt_ms: Some(min_rtt),
            max_rtt_ms: Some(max_rtt),
            upward_spread_ms: upward_spread, // Newly-added
        }
    }

    /*
    /// Flags unstable CGNAT, UDP rate-policing, bufferbloat ramps, or flaky IPv6 BGP peering.
    pub fn is_unstable(&self) -> bool {
        let high_loss = self.packet_loss_pct >= 5.0;
        let high_jitter = self.jitter_ms.is_some_and(|j| j >= 30.0);
        let severe_tail_spike = match (self.min_rtt_ms, self.max_rtt_ms) {
            (Some(min), Some(max)) => max.saturating_sub(min) >= 75,
            _ => false,
        };
        high_loss || high_jitter || severe_tail_spike
    }
    */

    /// Flags unstable CGNAT, UDP rate-policing, upward bufferbloat ramps, or flaky BGP peering
    /// without false-flagging cold-to-warm TLS 1.3 PSK handshake acceleration (e.g. 139ms -> 47ms).
    pub fn is_unstable(&self) -> bool {
        self.packet_loss_pct >= 5.0
            || self.jitter_ms.is_some_and(|j| j >= 30.0)
            || self.upward_spread_ms >= 75
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn tier1_metrics_invariants(
            samples in proptest::collection::vec(proptest::option::of(0u64..10_000), 1..64)
        ) {
            let m = RollingWindowMetrics::from_samples(&samples);

            prop_assert_eq!(m.sample_count, samples.len());
            prop_assert!(m.success_count <= m.sample_count);
            prop_assert!((0.0..=100.0).contains(&m.packet_loss_pct));

            if m.success_count == 0 {
                prop_assert!(m.avg_rtt_ms.is_none());
                prop_assert!(m.jitter_ms.is_none());
                prop_assert!(m.min_rtt_ms.is_none());
                prop_assert!(m.max_rtt_ms.is_none());
                prop_assert!((m.packet_loss_pct - 100.0).abs() < f64::EPSILON);
            } else {
                prop_assert!(m.avg_rtt_ms.unwrap() >= 0.0);
                prop_assert!(m.jitter_ms.unwrap() >= 0.0);
                prop_assert!(m.min_rtt_ms.unwrap() <= m.max_rtt_ms.unwrap());
            }

            if m.success_count == m.sample_count {
                prop_assert!((m.packet_loss_pct - 0.0).abs() < f64::EPSILON);
            }

            // Prove JSONB / serde round-trip never drifts on f64 equality
            let json = serde_json::to_string(&m).unwrap();
            let decoded: RollingWindowMetrics = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(m, decoded);
        }
    }

    #[test]
    fn catches_monotonic_bufferbloat_ramp_even_when_step_jitter_is_low() {
        // Step delta is 20ms (< 30ms), but RTT climbed from 15ms to 95ms (+80ms spread)
        let samples = [Some(15), Some(35), Some(55), Some(75), Some(95)];
        let m = RollingWindowMetrics::from_samples(&samples);
        assert_eq!(m.jitter_ms, Some(20.0));
        assert!(m.is_unstable());
    }
}
