// src/dto.rs

use serde::{Deserialize, Serialize};

use crate::domain::{
    locality::RouteLocalityKind,
    metrics::RollingWindowMetrics,
    pqc::{CertQuantumHorizon, DualStackPqcMatrix, DualStackPqcParity},
    primitives::{
        format_vantage_ipv4_only_diagnosis, Hev3Verdict, HttpsRrTelemetry, HEV3_RESOLUTION_DELAY_MS,
    },
    AuditDossier, BrowserProfile,
};

const fn profile_stagger_ms(profile: BrowserProfile) -> u64 {
    match profile {
        BrowserProfile::Firefox => 50,
        BrowserProfile::Safari => 250,
        BrowserProfile::Chrome => 300,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    pub domain: String,
    pub web_ipv6_ready: bool,
    pub web_ipv6_reachable: bool,
    pub mx_ipv6_ready: bool,
    pub ns_ipv6_ready: bool,
    pub strict_glue_ready: bool,
    /// Actual winning IPv6 L7 handshake RTT in ms (`None` if unreachable or skipped).
    #[serde(default)]
    pub probe_rtt_ms: Option<u64>,
    /// Wasted Happy Eyeballs stall in ms (`Some(0)` when primary IPv6 won cleanly; `>0` on QUIC Trap).
    pub fallback_penalty_ms: Option<u64>,
    /// Deterministic Gate-3 state machine verdict.
    #[serde(default)]
    pub hev3_verdict: Option<Hev3Verdict>,
    pub vulnerability_status: String,
    #[serde(default)]
    pub route_locality: Option<RouteLocalityKind>,
    #[serde(default)]
    pub route_summary: Option<String>,
    #[serde(default)]
    pub rtt_delta_ms: Option<i64>,
    // Appending 7 new columns:
    #[serde(default)]
    pub quic_h3_ready: Option<bool>,
    #[serde(default)]
    pub https_rr_h3: Option<bool>,
    #[serde(default)]
    pub pqc_tcvn_parity: Option<DualStackPqcParity>,
    #[serde(default)]
    pub pqc_primary_group: Option<String>,
    #[serde(default)]
    pub pqc_insists_on_pq: Option<bool>,
    #[serde(default)]
    pub tls12_downgrade_accepted: Option<bool>,
    #[serde(default)]
    pub cert_quantum_horizon: Option<CertQuantumHorizon>,
    /// Carries the full 4-leg matrix in RAM for Typst PDF cards while staying invisible to `csv::Writer`.
    #[serde(skip)]
    pub pqc_detail: Option<DualStackPqcMatrix>,
    #[serde(skip)]
    pub mx_status_detail: Option<crate::domain::pqc::MxIpv6Status>,
    #[serde(skip)]
    pub audited_profile_detail: Option<BrowserProfile>,
    #[serde(skip)]
    pub rolling_detail: Option<RollingWindowMetrics>,
}

/*
impl From<&AuditDossier> for AuditReport {
    fn from(d: &AuditDossier) -> Self {
        Self {
            domain: d.domain.clone(),
            web_ipv6_ready: d.web_ipv6_ready,
            web_ipv6_reachable: d.web_ipv6_reachable,
            mx_ipv6_ready: d.mx_ipv6_ready,
            ns_ipv6_ready: d.ns_ipv6_ready,
            strict_glue_ready: d.strict_glue_ready,
            probe_rtt_ms: d.probe_rtt_ms,
            fallback_penalty_ms: d.fallback_penalty_ms,
            hev3_verdict: d.hev3_verdict,
            vulnerability_status: d.vulnerability_status.clone(),
            route_locality: d.route_locality.as_ref().map(|r| r.locality),
            route_summary: d.route_locality.as_ref().map(|r| r.summary_label.clone()),
            rtt_delta_ms: d.route_locality.as_ref().and_then(|r| r.rtt_delta_ms),
            quic_h3_ready: d.pqc_matrix,
            https_rr_h3: d.pqc_matrix,
            pqc_tcvn_parity: d.pqc_matrix,
            pqc_primary_group: d.pqc_matrix,
            pqc_insists_on_pq: d.pqc_matrix,
            tls12_downgrade_accepted: d.pqc_matrix,
            cert_quantum_horizon: d.pqc_matrix,
        }
    }
}
*/

impl From<&AuditDossier> for AuditReport {
    fn from(d: &AuditDossier) -> Self {
        let mut report = Self {
            domain: d.domain.clone(),
            web_ipv6_ready: d.web_ipv6_ready,
            web_ipv6_reachable: d.web_ipv6_reachable,
            mx_ipv6_ready: d.mx_ipv6_ready,
            ns_ipv6_ready: d.ns_ipv6_ready,
            strict_glue_ready: d.strict_glue_ready,
            probe_rtt_ms: d.probe_rtt_ms,
            fallback_penalty_ms: d.fallback_penalty_ms,
            hev3_verdict: d.hev3_verdict,
            vulnerability_status: d.vulnerability_status.clone(),
            route_locality: d.route_locality.as_ref().map(|r| r.locality),
            route_summary: d.route_locality.as_ref().map(|r| r.summary_label.clone()),
            rtt_delta_ms: d.route_locality.as_ref().and_then(|r| r.rtt_delta_ms),
            rolling_detail: d.rolling_metrics.clone(),
            ..Default::default()
        };
        if let Some(ref matrix) = d.pqc_matrix {
            report.apply_pqc_telemetry(matrix);
        }
        report
    }
}

impl AuditReport {
    /// Constructs a baseline IPv4-only / failed report (used by fallbacks and integration tests).
    pub fn new_failed(domain: String) -> Self {
        let mut report = Self {
            domain,
            ..Default::default()
        };
        report.synthesize_diagnosis();
        report
    }

    /// Convenience wrapper using the default `BrowserProfile::Safari` schedule.
    pub fn synthesize_diagnosis(&mut self) {
        self.synthesize_full_diagnosis(BrowserProfile::Safari, None, None);
    }

    /// Synthesizes all 5 Gates while preserving both legacy test contracts and explicit `Hev3Verdict` states.
    pub fn synthesize_full_diagnosis(
        &mut self,
        profile: BrowserProfile,
        https_rr: Option<&HttpsRrTelemetry>,
        rolling_metrics: Option<&RollingWindowMetrics>,
    ) {
        // 1. Gate 1: No Web AAAA record
        if !self.web_ipv6_ready || matches!(self.hev3_verdict, Some(Hev3Verdict::Ipv4OnlyNoAaaa)) {
            self.web_ipv6_ready = false;
            self.web_ipv6_reachable = false;
            self.fallback_penalty_ms = None;
            if https_rr.is_some_and(|h| h.nat64_synthesized) {
                self.vulnerability_status =
                    "CRITICAL: Website drops offline in IPv6-only network (only DNS64/NAT64 synthesized IPv4 translation 64:ff9b::/96 observed)".to_string();
            } else if https_rr.is_some_and(|h| h.has_stale_ipv6_hint) {
                self.vulnerability_status =
                    "CRITICAL: Website drops offline in IPv6-only network (Ghost HTTPS ipv6hint present without AAAA — HEv3-06 §5.1 blackhole risk)".to_string();
            } else {
                self.vulnerability_status =
                    "CRITICAL: Website drops offline in IPv6-only network".to_string();
            }
            return;
        }

        // 2. Vantage-Point Guard: Auditor host lacks outbound IPv6 route
        if matches!(self.hev3_verdict, Some(Hev3Verdict::VantageIpv4Only)) {
            self.fallback_penalty_ms = None;
            let default_https = HttpsRrTelemetry::default();
            self.vulnerability_status = format_vantage_ipv4_only_diagnosis(
                self.mx_ipv6_ready,
                self.ns_ipv6_ready,
                self.strict_glue_ready,
                https_rr.unwrap_or(&default_https),
            );
            return;
        }

        // 3. Gate 2 + Gate 3 P0-1: RFC 9460 §7.1.2 `alpn="h3" no-default-alpn` Hard Lockout
        // Must run BEFORE `!self.web_ipv6_reachable` so live scans (which set `web_ipv6_reachable = false`
        // in `primitives.rs`) preserve the specific `no-default-alpn` diagnosis over generic `Layer7Rejected`.
        let h3_no_default_lockout = https_rr.is_some_and(|h| h.h3_only_no_default_alpn)
            && (!self.web_ipv6_reachable
                || !matches!(
                    self.hev3_verdict,
                    Some(Hev3Verdict::OptimalQuic | Hev3Verdict::SlowQuicAfterStagger) | None
                ));

        if h3_no_default_lockout {
            self.web_ipv6_reachable = false;
            if !matches!(self.hev3_verdict, Some(Hev3Verdict::BlackholeTimeout)) {
                self.hev3_verdict = Some(Hev3Verdict::Layer7Rejected);
            }
            let ech_note = if https_rr.is_some_and(|h| h.has_partial_ech) {
                " [Partial-ECH dropped non-ECH TCP fallback records per HEv3]"
            } else if https_rr.is_some_and(|h| h.has_ech) {
                " [ECH active: origin TCP fallback completely disabled]"
            } else {
                ""
            };
            self.vulnerability_status = format!(
                "CRITICAL: H3 no-default-alpn Lockout — DNS HTTPS mandates alpn=h3 with no-default-alpn (RFC 9460 §7.1.2) while UDP/443 QUIC failed{ech_note}; browsers forbid ServiceMode TCP fallback (HEv3-06 §8: +2000ms NAT64 synthesis stall on IPv6-only mobile networks)."
            );
            return;
        }

        // 4. Gate 2 + Gate 3 Fatal: Web AAAA exists, but Layer-7 IPv6 is unreachable
        if !self.web_ipv6_reachable
            || matches!(
                self.hev3_verdict,
                Some(Hev3Verdict::Layer7Rejected | Hev3Verdict::BlackholeTimeout)
            )
        {
            self.web_ipv6_reachable = false;

            if https_rr.is_some_and(|h| h.has_ech) {
                self.vulnerability_status =
                    "CRITICAL: ECH Lockout — DNS HTTPS advertises ECH while IPv6 Layer-7 fails; browsers block all legacy IPv4/TCP fallbacks."
                        .to_string();
                return;
            }

            if matches!(self.hev3_verdict, Some(Hev3Verdict::Layer7Rejected)) {
                let ms = self.fallback_penalty_ms.unwrap_or(0);
                self.vulnerability_status = format!(
                    "CRITICAL: Firewall Misconfiguration. Target publishes AAAA but actively rejects IPv6 TLS/QUIC ({ms}ms)."
                );
            } else {
                let penalty = self.fallback_penalty_ms.unwrap_or(5000);
                self.vulnerability_status = format!(
                    "CRITICAL: IPv6 routing blackhole detected. Mobile clients trapped in a {penalty}ms Happy Eyeballs timeout penalty before falling back to IPv4. Immediate conversion rate degradation."
                );
            }
            return;
        }

        // 5. Collect Gate 2, Gate 4, Gate 1, and Route Locality warnings in priority order
        let mut gaps: Vec<String> = Vec::new();

        if let Some(h) = https_rr {
            if h.wasted_first_visit_h3_rtt
                && !matches!(self.hev3_verdict, Some(Hev3Verdict::WastedFirstVisitH3))
            {
                gaps.push("Wasted First-Visit H3 RTT (publish DNS HTTPS alpn=\"h3\")".to_string());
            }
            if h.has_malformed_no_default_alpn {
                gaps.push(
                    "Malformed DNS HTTPS record: no-default-alpn set without alpn parameter (RFC 9460 §2.4.3 — yields zero ServiceMode endpoints)"
                        .to_string(),
                );
            }
            if h.has_malformed_ech {
                if h.has_legacy_draft_ech() {
                    gaps.push(
                        "Malformed DNS HTTPS record (obsolete pre-RFC 9848 draft ECHConfigList version — upgrade to 0xfe0d)"
                            .to_string(),
                    );
                } else {
                    gaps.push(
                        "Malformed DNS HTTPS record (invalid RFC 9848 ECHConfigList wire payload or public_name)"
                            .to_string(),
                    );
                }
            }
            if h.has_invalid_mandatory {
                gaps.push(
                    "Malformed DNS HTTPS record (RFC 9460 §8 invalid or unsupported mandatory SvcParamKey skipped by browsers)"
                        .to_string(),
                );
            }
            if h.has_duplicate_svc_param() {
                gaps.push(
                    "Malformed DNS HTTPS record (RFC 9460 §2.2 duplicate or unsorted SvcParamKey in ServiceMode RDATA)"
                        .to_string(),
                );
            }
            if h.has_malformed_alias {
                gaps.push(
                    "Malformed DNS HTTPS record (RFC 9460 §2.4 malformed AliasMode SvcPriority=0 target or illegal SvcParams)"
                        .to_string(),
                );
            }
            if h.has_partial_ech {
                gaps.push(
                    "Partial ECH on DNS HTTPS: non-ECH sibling ServiceMode records and plain origin fallback are skipped by HEv3 browsers"
                        .to_string(),
                );
            }
            if let Some(port) = h.custom_port {
                gaps.push(format!(
                    "DNS HTTPS redirects ServiceMode traffic to non-default port {port}"
                ));
            }
            if h.has_asymmetric_v4_only_hint() {
                gaps.push(
                    "Asymmetric HTTPS ipv4hint without ipv6hint biases HEv3 toward IPv4 after 25ms Resolution Delay"
                        .to_string(),
                );
            }
            if h.has_stale_ipv6_hint {
                gaps.push(
                    "Stale/divergent HTTPS ipv6hint does not match authoritative AAAA (HEv3 dials hints as fallback — blackhole risk)"
                        .to_string(),
                );
            }
            if let Some(lag_ms) = h.aaaa_resolution_skew_ms(HEV3_RESOLUTION_DELAY_MS) {
                gaps.push(format!(
                    "AAAA lagged A by {lag_ms}ms (> 25ms HEv3-06 Resolution Delay)"
                ));
            }
            if h.query_timed_out {
                gaps.push(
                    "DNS HTTPS (Type 65) query timed out — forces full 25ms HEv3 Resolution Delay stall before first socket"
                        .to_string(),
                );
            } else if let Some(h_skew) = h.https_skew_ms.filter(|&ms| ms > HEV3_RESOLUTION_DELAY_MS)
            {
                gaps.push(format!(
                    "DNS HTTPS (Type 65) resolution skew (+{h_skew}ms > 25ms HEv3-06 Resolution Delay stalls connection startup)"
                ));
            }
        }

        if let Some(rm) = rolling_metrics.filter(|m| m.is_unstable()) {
            match rm.jitter_ms {
                Some(jitter) => gaps.push(format!(
                    "Unstable IPv6 transport (loss {:.0}%, jitter {jitter:.1}ms)",
                    rm.packet_loss_pct
                )),
                None => gaps.push(format!(
                    "Unstable IPv6 transport (loss {:.0}%)",
                    rm.packet_loss_pct
                )),
            }
        }

        if !self.strict_glue_ready {
            gaps.push("Parent TLD lacks IPv6 AAAA Glue".to_string());
        }
        if !self.ns_ipv6_ready {
            gaps.push("Authoritative NS lacks AAAA".to_string());
        }
        if !self.mx_ipv6_ready {
            gaps.push("Mail MX lacks AAAA".to_string());
        }

        let is_vn_zone = self.domain.ends_with(".vn");
        let loc_desc = self.route_summary.as_deref().unwrap_or("overseas hub");
        match self.route_locality {
            Some(RouteLocalityKind::AsymmetricOverseasIpv6) => {
                gaps.push(format!("Asymmetric IPv6 overseas detour ({loc_desc})"));
            }
            Some(RouteLocalityKind::OverseasRegional | RouteLocalityKind::OverseasLongHaul)
                if is_vn_zone =>
            {
                gaps.push(format!(
                    "Off-shore .vn hosting via {loc_desc} (submarine cable & PDPL residency risk)"
                ));
            }
            _ => {}
        }

        let gap_suffix = if gaps.is_empty() {
            String::new()
        } else {
            format!(" [{}]", gaps.join("; "))
        };

        let stagger_ms = profile_stagger_ms(profile);

        // 6. Gate 3 Reachable Verdict Synthesis
        match self.hev3_verdict {
            Some(Hev3Verdict::QuicTrap) => {
                let stall_ms = self.fallback_penalty_ms.unwrap_or(stagger_ms).max(1);
                self.fallback_penalty_ms = Some(stall_ms);
                let total_ms = self.probe_rtt_ms.unwrap_or(stall_ms);
                self.vulnerability_status = format!(
                    "WARN: QUIC Trap detected — +{stall_ms}ms {} HEv3 stall ({total_ms}ms total, up to {}ms if UDP/443 also drops on IPv4){gap_suffix}.",
                    profile.as_label(),
                    profile.double_stall_tcp_delay_ms()
                );
            }
            Some(Hev3Verdict::AltSvcQuicTrap) => {
                let stall_ms = self.fallback_penalty_ms.unwrap_or(stagger_ms).max(1);
                self.fallback_penalty_ms = Some(stall_ms);
                let tcp_ms = self.probe_rtt_ms.unwrap_or(0);
                self.vulnerability_status = format!(
                    "WARN: Alt-Svc QUIC Trap — Alt-Svc: h3 advertised while UDP/443 drops QUIC (+{stall_ms}ms stall on repeat {} visits; {tcp_ms}ms Visit-#1 TCP){gap_suffix}.",
                    profile.as_label()
                );
            }
            Some(Hev3Verdict::QuicRejectedFastTcp) => {
                self.fallback_penalty_ms = Some(0);
                let rtt = self.probe_rtt_ms.unwrap_or(0);
                gaps.insert(
                    0,
                    format!(
                        "DNS HTTPS advertises h3, but UDP/443 actively rejected QUIC (TCP rescued in {rtt}ms)"
                    ),
                );
                self.vulnerability_status = format!("WARN: {}.", gaps.join("; "));
            }
            Some(Hev3Verdict::SlowQuicAfterStagger) => {
                self.fallback_penalty_ms = Some(0);
                let rtt = self.probe_rtt_ms.unwrap_or(0);
                gaps.insert(
                    0,
                    format!(
                        "IPv6 QUIC RTT ({rtt}ms) exceeded {stagger_ms}ms {} stagger (1 backup socket cancelled)",
                        profile.as_label()
                    ),
                );
                self.vulnerability_status = format!("WARN: {}.", gaps.join("; "));
            }
            Some(Hev3Verdict::WastedFirstVisitH3) => {
                self.fallback_penalty_ms = Some(0);
                gaps.insert(
                    0,
                    "Wasted First-Visit H3 RTT (publish DNS HTTPS alpn=\"h3\")".to_string(),
                );
                self.vulnerability_status = format!("WARN: {}.", gaps.join("; "));
            }
            Some(Hev3Verdict::OptimalQuic | Hev3Verdict::CleanTcp) => {
                self.fallback_penalty_ms = Some(0);
                if gaps.is_empty() {
                    self.vulnerability_status =
                        "PASS: Infrastructure is fully 2030 Mandate Compliant".to_string();
                } else {
                    self.vulnerability_status = format!("WARN: {}.", gaps.join("; "));
                }
            }
            None => {
                let threshold_ms = match profile {
                    BrowserProfile::Firefox => 150,
                    BrowserProfile::Safari => 250,
                    BrowserProfile::Chrome => 300,
                };
                if let Some(pen) = self.fallback_penalty_ms.filter(|&ms| ms > threshold_ms) {
                    self.vulnerability_status = format!(
                        "WARN: Degraded IPv6 latency ({pen}ms exceeded {threshold_ms}ms Happy Eyeballs threshold), triggering IPv4 fallback.{gap_suffix}"
                    );
                } else if !gaps.is_empty() {
                    self.vulnerability_status = format!("WARN: {}.", gaps.join("; "));
                } else {
                    self.vulnerability_status =
                        "PASS: Infrastructure is fully 2030 Mandate Compliant".to_string();
                }
            }
            Some(
                Hev3Verdict::Ipv4OnlyNoAaaa
                | Hev3Verdict::VantageIpv4Only
                | Hev3Verdict::Layer7Rejected
                | Hev3Verdict::BlackholeTimeout,
            ) => {}
        }
    }

    /// Populates v0.3.6 CSV/JSON scalar PQC telemetry columns without perturbing legacy 5-Gate tests.
    pub fn apply_pqc_telemetry(&mut self, matrix: &DualStackPqcMatrix) {
        let quic_ok = matrix.ipv6_quic.verified_opt().is_some()
            || matrix.ipv4_quic.verified_opt().is_some()
            || matches!(
                self.hev3_verdict,
                Some(Hev3Verdict::OptimalQuic | Hev3Verdict::SlowQuicAfterStagger)
            );
        self.quic_h3_ready = Some(quic_ok);
        self.https_rr_h3 = Some(matrix.https_rr_advertises_h3);
        self.pqc_tcvn_parity = Some(matrix.parity_verdict());
        self.pqc_primary_group = matrix.primary_group_name().map(str::to_string).or_else(|| {
            matrix
                .is_legacy_tls12_only()
                .then(|| "TLS1.2_ONLY".to_string())
        });
        self.pqc_insists_on_pq = matrix.insists_on_pq.verified_opt();
        self.tls12_downgrade_accepted = matrix.tls12_downgrade_accepted.verified_opt();
        self.cert_quantum_horizon = matrix.cert_horizon.verified_opt();
        self.pqc_detail = Some(matrix.clone());
        if let Some(mx) = matrix.mx_status {
            self.mx_status_detail = Some(mx);
        }
        if let Some(prof) = matrix.audited_profile {
            self.audited_profile_detail = Some(prof);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // use image::codecs::png::CompressionType::Default;
    use std::default::Default;

    fn healthy_base() -> AuditReport {
        AuditReport {
            domain: "viettel.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: None,
            fallback_penalty_ms: Some(84),
            hev3_verdict: None,
            vulnerability_status: String::new(),
            route_locality: None,
            route_summary: None,
            rtt_delta_ms: None,
            // quic_h3_ready: None,
            // https_rr_h3: None,
            // pqc_tcvn_parity: None,
            // pqc_primary_group: Some(String::new()),
            // pqc_insists_on_pq: None,
            // tls12_downgrade_accepted: None,
            // cert_quantum_horizon: None,
            ..Default::default()
        }
    }

    #[test]
    fn test_diagnosis_critical_web_down() {
        let mut report = healthy_base();
        report.web_ipv6_ready = false;
        report.web_ipv6_reachable = false;
        report.fallback_penalty_ms = None;
        report.synthesize_diagnosis();

        assert_eq!(
            report.vulnerability_status,
            "CRITICAL: Website drops offline in IPv6-only network"
        );
    }

    #[test]
    fn test_diagnosis_quic_trap_latency() {
        let mut report = healthy_base();
        report.domain = "thegioididong.com".to_string();
        report.web_ipv6_reachable = false;
        report.fallback_penalty_ms = Some(5000);
        report.synthesize_diagnosis();

        assert_eq!(
            report.vulnerability_status,
            "CRITICAL: IPv6 routing blackhole detected. Mobile clients trapped in a 5000ms Happy Eyeballs timeout penalty before falling back to IPv4. Immediate conversion rate degradation."
        );
    }

    #[test]
    fn test_diagnosis_quic_won_race_under_threshold() {
        let mut report = healthy_base();
        report.domain = "google.com".to_string();
        report.fallback_penalty_ms = Some(116);
        report.synthesize_diagnosis();

        assert_eq!(
            report.vulnerability_status,
            "PASS: Infrastructure is fully 2030 Mandate Compliant"
        );
    }

    #[test]
    fn test_diagnosis_degraded_ipv6_over_threshold() {
        let mut report = healthy_base();
        report.domain = "google.com".to_string();
        report.fallback_penalty_ms = Some(320);
        report.synthesize_diagnosis();

        assert_eq!(
            report.vulnerability_status,
            "WARN: Degraded IPv6 latency (320ms exceeded 250ms Happy Eyeballs threshold), triggering IPv4 fallback."
        );
    }

    #[test]
    fn gate2_detects_ech_lockout_and_wasted_first_visit_h3_rtt() {
        let mut ech_blackhole = healthy_base();
        ech_blackhole.web_ipv6_reachable = false;
        ech_blackhole.fallback_penalty_ms = Some(250);
        let ech_rr = HttpsRrTelemetry {
            record_present: true,
            has_ech: true,
            ..HttpsRrTelemetry::default()
        };
        ech_blackhole.synthesize_full_diagnosis(BrowserProfile::Safari, Some(&ech_rr), None);
        assert!(ech_blackhole
            .vulnerability_status
            .starts_with("CRITICAL: ECH Lockout"));

        let mut wasted_rtt = healthy_base();
        let wasted_rr = HttpsRrTelemetry {
            wasted_first_visit_h3_rtt: true,
            ..HttpsRrTelemetry::default()
        };
        wasted_rtt.synthesize_full_diagnosis(BrowserProfile::Safari, Some(&wasted_rr), None);
        assert!(wasted_rtt
            .vulnerability_status
            .contains("Wasted First-Visit H3 RTT"));
    }

    #[test]
    fn gate4_detects_unstable_micro_burst_packet_loss() {
        let mut flaky = healthy_base();
        let metrics =
            RollingWindowMetrics::from_samples(&[Some(18), None, Some(22), Some(20), Some(19)]);
        flaky.synthesize_full_diagnosis(BrowserProfile::Firefox, None, Some(&metrics));
        assert!(flaky
            .vulnerability_status
            .starts_with("WARN: Unstable IPv6 transport"));
    }

    #[test]
    fn p0_detects_h3_no_default_alpn_lockout_and_nat64_mobile_synthesis_stall() {
        let locked_rr = HttpsRrTelemetry {
            advertises_h3: true,
            has_no_default_alpn: true,
            h3_only_no_default_alpn: true,
            has_partial_ech: true,
            has_ech: true,
            ..Default::default()
        };
        // Verifies both direct verdict (`QuicTrap`) and post-primitives verdict (`web_ipv6_reachable = false`)
        for (reachable, verdict) in [
            (true, Some(Hev3Verdict::QuicTrap)),
            (false, Some(Hev3Verdict::Layer7Rejected)),
        ] {
            let mut r = AuditReport {
                domain: "locked-h3.vn".to_string(),
                web_ipv6_ready: true,
                web_ipv6_reachable: reachable,
                mx_ipv6_ready: true,
                ns_ipv6_ready: true,
                strict_glue_ready: true,
                probe_rtt_ms: Some(265),
                fallback_penalty_ms: Some(250),
                hev3_verdict: verdict,
                ..Default::default()
            };
            r.synthesize_full_diagnosis(BrowserProfile::Safari, Some(&locked_rr), None);
            assert!(!r.web_ipv6_reachable);
            assert!(r
                .vulnerability_status
                .starts_with("CRITICAL: H3 no-default-alpn Lockout"));
            assert!(r.vulnerability_status.contains("Partial-ECH"));
            assert!(r.vulnerability_status.contains("+2000ms"));
        }

        let nat64_rr = HttpsRrTelemetry {
            nat64_synthesized: true,
            ..Default::default()
        };
        let mut nat64_rep = AuditReport {
            domain: "legacy-v4.vn".to_string(),
            web_ipv6_ready: false,
            ..Default::default()
        };
        nat64_rep.synthesize_full_diagnosis(BrowserProfile::Chrome, Some(&nat64_rr), None);
        assert!(nat64_rep.vulnerability_status.contains("NAT64"));
    }

    #[test]
    fn p0_2_detects_25ms_aaaa_and_https_resolution_delay_skew() {
        let mut rep = healthy_base();
        rep.hev3_verdict = Some(Hev3Verdict::OptimalQuic);
        let skewed_rr = HttpsRrTelemetry {
            record_present: true,
            advertises_h3: true,
            a_lookup_ms: Some(6),
            aaaa_lookup_ms: Some(38),
            https_skew_ms: Some(32),
            ..Default::default()
        };
        rep.synthesize_full_diagnosis(BrowserProfile::Chrome, Some(&skewed_rr), None);
        assert!(rep.vulnerability_status.contains("AAAA lagged A by 32ms"));
        assert!(rep
            .vulnerability_status
            .contains("DNS HTTPS (Type 65) resolution skew (+32ms"));
    }

    #[test]
    fn stage3_detects_rfc9848_ech_and_rfc9460_mandatory_wire_defects() {
        let mut rep = healthy_base();
        rep.hev3_verdict = Some(Hev3Verdict::OptimalQuic);
        let wire_defect_rr = HttpsRrTelemetry {
            record_present: true,
            advertises_h3: true,
            has_ech: true,
            has_malformed_ech: true,
            has_invalid_mandatory: true,
            has_malformed_alias: true,
            rfc_wire_flags: HttpsRrTelemetry::WIRE_FLAG_LEGACY_DRAFT_ECH
                | HttpsRrTelemetry::WIRE_FLAG_DUPLICATE_SVC_PARAM,
            ..Default::default()
        };
        rep.synthesize_full_diagnosis(BrowserProfile::Safari, Some(&wire_defect_rr), None);
        assert!(rep.vulnerability_status.contains("pre-RFC 9848 draft"));
        assert!(rep.vulnerability_status.contains("RFC 9460 §8"));
        assert!(rep.vulnerability_status.contains("RFC 9460 §2.2"));
        assert!(rep.vulnerability_status.contains("RFC 9460 §2.4"));
    }
}
