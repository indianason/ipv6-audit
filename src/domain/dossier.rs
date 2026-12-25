// src/domain/dossier.rs

use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::domain::metrics::RollingWindowMetrics;
use crate::domain::pqc::{DualStackPqcMatrix, DualStackPqcParity};

/// Browser Happy Eyeballs v3 timer profile (kept 100% clap-free in domain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserProfile {
    /// Apple Safari / RFC 8305 & HEv3 draft default: 50ms resolution delay, flat 250ms attempt delay (x1).
    #[default]
    #[serde(alias = "Safari", alias = "SAFARI")]
    Safari,
    /// Google Chrome / Chromium: 50ms resolution delay, flat 300ms attempt delay (x1).
    #[serde(alias = "Chrome", alias = "CHROME")]
    Chrome,
    /// Mozilla Firefox Nightly (HEv3): 25ms resolution delay, 50ms base attempt delay (x2 backoff: 0, 50, 150, 350, 750ms).
    #[serde(alias = "Firefox", alias = "FIREFOX")]
    Firefox,
}

impl BrowserProfile {
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Safari => "Safari",
            Self::Chrome => "Chrome",
            Self::Firefox => "Firefox",
        }
    }

    /*
    /// Time to wait for `HTTPS` / `AAAA` records after a positive `A` response arrives.
    pub const fn resolution_delay_ms(self) -> u64 {
        match self {
            Self::Safari | Self::Chrome => 50,
            Self::Firefox => 25,
        }
    }
    */

    /// Unified 25ms IETF HEv3 Resolution Delay (draft-ietf-happy-happyeyeballs-v3-06 §4.2) in Nov. 2026.
    pub const fn resolution_delay_ms(self) -> u64 {
        25
    }

    pub const fn resolution_delay(self) -> Duration {
        Duration::from_millis(self.resolution_delay_ms())
    }

    /// Base connection-attempt head-start before launching the first fallback socket.
    pub const fn fallback_delay_ms(self) -> u64 {
        match self {
            Self::Safari => 250,
            Self::Chrome => 300,
            Self::Firefox => 50,
        }
    }

    pub const fn fallback_delay(self) -> Duration {
        Duration::from_millis(self.fallback_delay_ms())
    }

    /// Exponential multiplier applied as concurrent in-flight attempts accumulate.
    pub const fn delay_multiplier(self) -> NonZeroU32 {
        match self {
            Self::Safari | Self::Chrome => NonZeroU32::MIN, // 1x (flat)
            Self::Firefox => NonZeroU32::MIN.saturating_add(1), // 2x exponential
        }
    }

    /// Computes `base * multiplier^(in_progress - 1)` per `mozilla/happy-eyeballs`.
    pub const fn next_attempt_interval_ms(self, in_progress: usize) -> u64 {
        if in_progress == 0 {
            return 0;
        }
        let exp = (in_progress.saturating_sub(1)) as u32;
        let factor = match self.delay_multiplier().get().checked_pow(exp) {
            Some(f) => f as u64,
            None => u64::MAX,
        };
        self.fallback_delay_ms().saturating_mul(factor)
    }

    pub const fn next_attempt_interval(self, in_progress: usize) -> Duration {
        Duration::from_millis(self.next_attempt_interval_ms(in_progress))
    }

    /// Cumulative delay before TCP (`v6/H2`) fires on a dual-stack `HTTPS alpn="h3"` domain
    /// when UDP/443 is silently dropped across both IPv6 (Attempt #1) and IPv4 (Attempt #2):
    /// 500ms Safari, 600ms Chrome, 150ms Firefox (`50ms + 100ms`).
    pub const fn double_stall_tcp_delay_ms(self) -> u64 {
        self.next_attempt_interval_ms(1)
            .saturating_add(self.next_attempt_interval_ms(2))
    }

    /// Cumulative delay before TCP (`v6/H2`) fires on an `HTTPS alpn="h3"` origin:
    /// - Safari: 250ms
    /// - Chrome: 300ms
    /// - Firefox: 150ms (`50ms` `v4/H3` + `100ms` `v6/TCP`) on Dual-Stack origins, or `50ms` on IPv6-only origins.
    pub const fn quic_to_tcp_delay_ms(self, has_ipv4_fallback: bool) -> u64 {
        match self {
            Self::Safari => 250,
            Self::Chrome => 300,
            Self::Firefox => {
                if has_ipv4_fallback {
                    self.double_stall_tcp_delay_ms()
                } else {
                    self.fallback_delay_ms()
                }
            }
        }
    }

    pub const fn quic_to_tcp_delay(self, has_ipv4_fallback: bool) -> Duration {
        Duration::from_millis(self.quic_to_tcp_delay_ms(has_ipv4_fallback))
    }

    /*
    /// Infers the profile from an HTTP `User-Agent` header.
    /// Checks Firefox tokens (`Firefox/`, `FxiOS/`) and Chromium tokens (`Chrome/`, `CriOS/`)
    /// before falling back to `Safari` (since Chrome/FxiOS UAs also contain `"Safari/"`).
    pub fn from_user_agent(ua: &str) -> Self {
        if ua.contains("Firefox/") || ua.contains("FxiOS/") {
            Self::Firefox
        } else if ua.contains("Chrome/") || ua.contains("Chromium/") || ua.contains("CriOS/") {
            Self::Chrome
        } else {
            Self::Safari
        }
    }
    */

    /// Infers the OS/browser Happy Eyeballs timer stack from an HTTP `User-Agent`.
    /// Note: All iOS browsers (`CriOS/`, `FxiOS/`, WebViews) use Apple's 250ms OS stack in Vietnam.
    pub fn from_user_agent(ua: &str) -> Self {
        if ua.contains("iPhone")
            || ua.contains("iPad")
            || ua.contains("CriOS/")
            || ua.contains("FxiOS/")
        {
            Self::Safari
        } else if ua.contains("Firefox/") {
            Self::Firefox
        } else if ua.contains("Chrome/") || ua.contains("Chromium/") {
            // Covers Desktop/Android Chrome, Cốc Cốc (`CocCocBrowser`), Edge (`Edg/`), and Samsung Internet
            Self::Chrome
        } else {
            Self::Safari
        }
    }
}

/// Identifies how an audit dossier was initiated (supports future cron separation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerSource {
    Cli,
    OnDemand,
    ScheduledCron,
}

/// Core Domain Entity representing a completed IPv6 infrastructure audit.
/// Completely decoupled from `src/dto.rs` and `sqlx` persistence details.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditDossier {
    pub domain: String,
    pub resolved_ipv4: Option<Ipv4Addr>,
    pub resolved_ipv6: Option<Ipv6Addr>,
    pub web_ipv6_ready: bool,
    pub web_ipv6_reachable: bool,
    pub mx_ipv6_ready: bool,
    pub ns_ipv6_ready: bool,
    pub strict_glue_ready: bool,
    #[serde(default)]
    pub probe_rtt_ms: Option<u64>,
    pub fallback_penalty_ms: Option<u64>,
    #[serde(default)]
    pub hev3_verdict: Option<crate::domain::primitives::Hev3Verdict>,
    pub vulnerability_status: String,
    pub rolling_metrics: Option<RollingWindowMetrics>,
    pub trigger_source: TriggerSource,
    #[serde(default)]
    pub route_locality: Option<crate::domain::locality::RouteLocalityReport>,
    // Appending a new `pqc_matrix':
    #[serde(default)]
    pub pqc_matrix: Option<DualStackPqcMatrix>,
}

impl AuditDossier {
    /// Computes the actual Happy Eyeballs fallback cost in milliseconds for `profile`.
    pub fn effective_fallback_penalty_ms(&self, profile: BrowserProfile) -> u64 {
        if !self.web_ipv6_ready {
            return 0;
        }
        let threshold = profile.fallback_delay_ms();
        if !self.web_ipv6_reachable {
            return self.fallback_penalty_ms.unwrap_or(threshold);
        }
        self.fallback_penalty_ms
            .filter(|&ms| ms > threshold)
            .unwrap_or(0)
    }

    /// Evaluates degradation against the normative RFC 8305 / Safari 250ms profile.
    pub fn has_degraded_ipv6(&self) -> bool {
        self.has_degraded_ipv6_for(BrowserProfile::default())
    }

    /// Returns `true` if the target blackholes IPv6, exceeds `profile`'s Happy Eyeballs
    /// timer, or exhibits unstable rolling-window jitter/packet loss.
    pub fn has_degraded_ipv6_for(&self, profile: BrowserProfile) -> bool {
        let has_penalty = self.effective_fallback_penalty_ms(profile) > 0;
        let is_flaky = self
            .rolling_metrics
            .as_ref()
            .is_some_and(RollingWindowMetrics::is_unstable);
        has_penalty || is_flaky
    }

    /// True only when the target satisfies BOTH Decision 3369 (reachable IPv6) and
    /// Decision 125/1226 (TCVN ML-KEM-768/1024 across every active IPv6/IPv4 transport).
    #[must_use]
    pub fn is_dual_mandate_compliant(&self) -> bool {
        self.web_ipv6_ready
            && self.web_ipv6_reachable
            && self.pqc_matrix.as_ref().is_some_and(|m| {
                matches!(
                    m.parity_verdict(),
                    DualStackPqcParity::FullDualStackTcvn | DualStackPqcParity::SingleStackTcvn
                )
            })
    }

    /// Flags hidden PQC regressions (IPv6 vs IPv4 drift, TCP vs QUIC drift, or 2-packet PMTUD drops).
    #[must_use]
    pub fn has_pqc_transport_drift(&self) -> bool {
        self.pqc_matrix.as_ref().is_some_and(|m| {
            matches!(
                m.parity_verdict(),
                DualStackPqcParity::SplitStackIpDrift
                    | DualStackPqcParity::SplitTransportDrift
                    | DualStackPqcParity::PqcPmtudBlackhole
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_dossier(ready: bool, reachable: bool, probe_ms: Option<u64>) -> AuditDossier {
        AuditDossier {
            domain: "google.com".to_string(),
            resolved_ipv4: None,
            resolved_ipv6: None,
            web_ipv6_ready: ready,
            web_ipv6_reachable: reachable,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: None,
            fallback_penalty_ms: probe_ms,
            hev3_verdict: None,
            vulnerability_status: String::new(),
            rolling_metrics: None,
            trigger_source: TriggerSource::OnDemand,
            route_locality: None,
            pqc_matrix: None,
        }
    }

    #[test]
    fn user_agent_detection_distinguishes_firefox_chromium_and_safari() {
        let firefox_ua =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:150.0) Gecko/20100101 Firefox/150.0";
        let fxios_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/150.0 Mobile/15E148 Safari/605.1.15";
        let chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";
        let safari_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";

        assert_eq!(
            BrowserProfile::from_user_agent(firefox_ua),
            BrowserProfile::Firefox
        );
        assert_eq!(
            BrowserProfile::from_user_agent(fxios_ua),
            BrowserProfile::Safari
        );
        assert_eq!(
            BrowserProfile::from_user_agent(chrome_ua),
            BrowserProfile::Chrome
        );
        assert_eq!(
            BrowserProfile::from_user_agent(safari_ua),
            BrowserProfile::Safari
        );
    }

    #[test]
    fn firefox_exponential_backoff_matches_mozilla_stagger_schedule() {
        // Cumulative timestamps: 0ms, 50ms (+50), 150ms (+100), 350ms (+200), 750ms (+400)
        assert_eq!(BrowserProfile::Firefox.next_attempt_interval_ms(1), 50);
        assert_eq!(BrowserProfile::Firefox.next_attempt_interval_ms(2), 100);
        assert_eq!(BrowserProfile::Firefox.next_attempt_interval_ms(3), 200);
        assert_eq!(BrowserProfile::Firefox.next_attempt_interval_ms(4), 400);

        assert_eq!(BrowserProfile::Firefox.double_stall_tcp_delay_ms(), 150);
        assert_eq!(BrowserProfile::Safari.double_stall_tcp_delay_ms(), 500);
        assert_eq!(BrowserProfile::Chrome.double_stall_tcp_delay_ms(), 600);
    }

    #[test]
    fn regional_85ms_hairpin_passes_safari_and_chrome_but_flags_firefox() {
        let dossier = sample_dossier(true, true, Some(85));
        assert!(!dossier.has_degraded_ipv6_for(BrowserProfile::Safari));
        assert!(!dossier.has_degraded_ipv6_for(BrowserProfile::Chrome));
        assert!(dossier.has_degraded_ipv6_for(BrowserProfile::Firefox));
    }

    #[test]
    fn firefox_quic_to_tcp_gate_is_150ms_dual_stack_and_50ms_ipv6_only() {
        assert_eq!(BrowserProfile::Firefox.quic_to_tcp_delay_ms(true), 150);
        assert_eq!(BrowserProfile::Firefox.quic_to_tcp_delay_ms(false), 50);
        assert_eq!(BrowserProfile::Safari.quic_to_tcp_delay_ms(true), 250);
        assert_eq!(BrowserProfile::Chrome.quic_to_tcp_delay_ms(true), 300);
    }
}
