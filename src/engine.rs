// src/engine.rs

use std::net::{IpAddr, SocketAddr};

use hickory_resolver::TokioResolver;
use quinn::Endpoint;
use reqwest::Client;
use tokio::time::Duration;
use tracing::{info, instrument, warn};

use crate::domain::errors::AuditError;
use crate::domain::pqc::{DualStackPqcMatrix, TriState};
use crate::domain::primitives::{
    is_global_unicast_ipv6, is_nat64_ipv6, is_publicly_auditable_ipv4, AuditTarget, DomainReport,
    GlamLatencyTier, Hev3RaceMetrics, Hev3Verdict, ValidatedDomain,
};
use crate::domain::BrowserProfile;

/// Reconciles Gate-3 HEv3 QUIC race outcomes against Gate-6 IPv6 QUIC PQC wire verification
/// so transient Wi-Fi/GPON UDP packet drops do not produce contradictory single-card verdicts.
pub(crate) fn reconcile_gate3_and_gate6_quic(
    report: &mut DomainReport,
    matrix: &mut DualStackPqcMatrix,
    profile: BrowserProfile,
) {
    // Direction A: Gate 6 proved IPv6 UDP/443 QUIC completed a cryptographic handshake,
    // so UDP/443 is open — reclassify transient Gate-3 QUIC Traps (or transient no-default-alpn lockouts).
    if matrix.ipv6_quic.verified_opt().is_some() {
        match report.hev3_verdict {
            Hev3Verdict::QuicTrap => {
                let stagger_ms = profile.fallback_delay_ms();
                let observed_ms = report
                    .probe_rtt_ms
                    .unwrap_or(stagger_ms)
                    .max(stagger_ms + 1);
                info!(
                    domain = %report.domain.as_str(),
                    observed_ms,
                    "Gate-6 verified IPv6 UDP/443 QUIC open; reclassifying transient Gate-3 QUIC Trap to SlowQuicAfterStagger"
                );
                report.web_ipv6_reachable = true;
                report.probe_rtt_ms = Some(observed_ms);
                report.fallback_penalty_ms = Some(0);
                report.hev3_verdict = Hev3Verdict::SlowQuicAfterStagger;
                report.hev3_race = Some(Hev3RaceMetrics {
                    attempts_fired: 2,
                    winning_attempt: Some(1),
                    cancelled_attempts: 1,
                    glam_tier: Some(GlamLatencyTier::from_ms(observed_ms)),
                });
                report.vulnerability_status = format!(
                    "WARN: Slow IPv6 QUIC ({observed_ms}ms exceeded {stagger_ms}ms {} stagger; UDP/443 verified open).",
                    profile.as_label()
                );
            }
            Hev3Verdict::AltSvcQuicTrap => {
                let tcp_ms = report.probe_rtt_ms.unwrap_or(1).max(1);
                info!(
                    domain = %report.domain.as_str(),
                    "Gate-6 verified IPv6 UDP/443 QUIC open; reclassifying transient Alt-Svc QUIC Trap to WastedFirstVisitH3"
                );
                report.web_ipv6_reachable = true;
                report.fallback_penalty_ms = Some(0);
                report.https_rr.wasted_first_visit_h3_rtt = true;
                report.hev3_verdict = Hev3Verdict::WastedFirstVisitH3;
                report.hev3_race = Some(Hev3RaceMetrics {
                    attempts_fired: 1,
                    winning_attempt: Some(1),
                    cancelled_attempts: 0,
                    glam_tier: Some(GlamLatencyTier::from_ms(tcp_ms)),
                });
                report.vulnerability_status =
                    "WARN: Wasted First-Visit H3 RTT — publish DNS HTTPS alpn=\"h3\".".to_string();
            }
            Hev3Verdict::Layer7Rejected
                if report.https_rr.h3_only_no_default_alpn
                    && report.vulnerability_status.contains("no-default-alpn") =>
            {
                let stagger_ms = profile.fallback_delay_ms();
                let observed_ms = report
                    .probe_rtt_ms
                    .unwrap_or(stagger_ms)
                    .max(stagger_ms + 1);
                info!(
                    domain = %report.domain.as_str(),
                    observed_ms,
                    "Gate-6 verified IPv6 UDP/443 QUIC open; rescuing transient no-default-alpn false lockout"
                );
                report.web_ipv6_reachable = true;
                report.probe_rtt_ms = Some(observed_ms);
                report.fallback_penalty_ms = Some(0);
                report.hev3_verdict = Hev3Verdict::SlowQuicAfterStagger;
                report.vulnerability_status = format!(
                    "WARN: Slow IPv6 QUIC ({observed_ms}ms exceeded {stagger_ms}ms {} stagger; UDP/443 verified open).",
                    profile.as_label()
                );
            }
            _ => {}
        }
    }

    // Direction B: Gate 3 completed a verified IPv6 QUIC handshake, yet Gate 6's follow-up
    // UDP probe timed out under bulk concurrency without PMTUD blackhole evidence.
    // Prefer same-family `ipv6_tcp` before `ipv4_quic` so real IPv6-vs-IPv4 PQC drift is never masked.
    let gate3_verified_ipv6_quic = matches!(
        report.hev3_verdict,
        Hev3Verdict::OptimalQuic | Hev3Verdict::SlowQuicAfterStagger
    );
    if gate3_verified_ipv6_quic
        && matrix.ipv6_quic.verified_opt().is_none()
        && !matrix.pqc_pmtud_blackhole_detected
    {
        if let Some(inferred_leg) = matrix
            .ipv6_tcp
            .verified_opt()
            .or_else(|| matrix.ipv4_quic.verified_opt())
        {
            info!(
                domain = %report.domain.as_str(),
                codepoint = inferred_leg.codepoint,
                "Backfilling Gate-6 IPv6 QUIC leg from verified Gate-3 IPv6 QUIC handshake"
            );
            matrix.ipv6_quic = TriState::Verified(inferred_leg);
        }
    }
}

/// Backward-compatible pipeline entry point accepting a raw `fallback_delay` `Duration`.
#[instrument(skip(client, resolver, quic_endpoint))]
pub async fn scan_endpoint(
    client: &Client,
    resolver: &TokioResolver,
    url: &str,
    strict_mode: bool,
    quic_endpoint: Option<&Endpoint>,
    fallback_delay: Duration,
) -> Result<DomainReport, AuditError> {
    let inferred = match fallback_delay.as_millis() {
        0..=100 => BrowserProfile::Firefox,
        275.. => BrowserProfile::Chrome,
        _ => BrowserProfile::Safari,
    };
    scan_endpoint_internal(
        client,
        resolver,
        url,
        strict_mode,
        quic_endpoint,
        inferred,
        fallback_delay,
    )
    .await
}

/// Full 5-Gate + v0.3.7 PQC pipeline entry point parameterized by `BrowserProfile`.
#[instrument(skip(client, resolver, quic_endpoint))]
pub async fn scan_endpoint_with_profile(
    client: &Client,
    resolver: &TokioResolver,
    url: &str,
    strict_mode: bool,
    quic_endpoint: Option<&Endpoint>,
    profile: BrowserProfile,
) -> Result<DomainReport, AuditError> {
    scan_endpoint_internal(
        client,
        resolver,
        url,
        strict_mode,
        quic_endpoint,
        profile,
        profile.fallback_delay(),
    )
    .await
}

async fn scan_endpoint_internal(
    client: &Client,
    resolver: &TokioResolver,
    url: &str,
    strict_mode: bool,
    quic_endpoint: Option<&Endpoint>,
    profile: BrowserProfile,
    fallback_delay: Duration,
) -> Result<DomainReport, AuditError> {
    info!("Initiating engine scan pipeline for target: {url}");

    let validated = match ValidatedDomain::try_new(url) {
        Ok(v) => {
            info!("Domain validation passed");
            v
        }
        Err(e) => {
            warn!("Engine rejected invalid input '{url}': {e}");
            return Err(e);
        }
    };

    let target = AuditTarget::new(validated);

    let mut report = match target.resolve_dns(resolver, strict_mode).await {
        Ok(resolved_target) => {
            info!("DNS phase successful, progressing to Layer-7 probe");
            resolved_target
                .verify_layer7_with_profile(client, quic_endpoint, profile, fallback_delay)
                .await
        }
        Err(failed_target) => {
            warn!("Target has zero IPv6 DNS records; generating IPv4-only fallback report");
            failed_target.generate_report()
        }
    };

    let port = report.https_rr.custom_port.unwrap_or(443);
    let allow_v6_sockets = !matches!(report.hev3_verdict, Hev3Verdict::VantageIpv4Only);

    let pinned_v6 = report
        .resolved_ipv6
        .filter(|&ip| allow_v6_sockets && is_global_unicast_ipv6(ip) && !is_nat64_ipv6(ip))
        .map(|ip| SocketAddr::new(IpAddr::V6(ip), port));

    let pinned_v4 = report
        .resolved_ipv4
        .filter(|&ip| is_publicly_auditable_ipv4(ip))
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), port));

    if pinned_v6.is_some() || pinned_v4.is_some() {
        let mut matrix = crate::tls_pqc::audit_dual_stack_pqc(
            pinned_v6,
            pinned_v4,
            report.https_rr.advertises_h3,
            &report.domain,
        )
        .await;
        reconcile_gate3_and_gate6_quic(&mut report, &mut matrix, profile);
        matrix.mx_status = Some(report.mx_status);
        matrix.audited_profile = Some(profile);
        info!(
            parity = ?matrix.parity_verdict(),
            primary_group = ?matrix.primary_group_name(),
            insists_on_pq = ?matrix.insists_on_pq,
            tls12_accepted = ?matrix.tls12_downgrade_accepted,
            mx_status = ?matrix.mx_status,
            "Dual-Stack TCVN ML-KEM & TLS hygiene audit completed"
        );
        report.pqc_matrix = Some(matrix);
    }

    info!("Engine pipeline completed successfully for target");
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::pqc::{DualStackPqcParity, MxIpv6Status, NegotiatedKemLeg};
    use crate::domain::primitives::HttpsRrTelemetry;

    fn sample_report(verdict: Hev3Verdict, penalty_ms: Option<u64>) -> DomainReport {
        DomainReport {
            domain: ValidatedDomain::try_new("nhanhoa.com").unwrap(),
            resolved_ipv4: None,
            resolved_ipv6: None,
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: false,
            mx_status: MxIpv6Status::MissingIpv6,
            ns_ipv6_ready: true,
            strict_glue_ready: Some(true),
            probe_rtt_ms: Some(351),
            fallback_penalty_ms: penalty_ms,
            hev3_verdict: verdict,
            vulnerability_status: "WARNING: QUIC Trap detected.".to_string(),
            https_rr: HttpsRrTelemetry {
                record_present: true,
                advertises_h3: true,
                ..Default::default()
            },
            hev3_race: None,
            rolling_metrics: None,
            route_locality: None,
            pqc_matrix: None,
        }
    }

    #[test]
    fn reconciler_clears_false_quic_trap_when_gate6_proves_ipv6_quic_open() {
        let mut rep = sample_report(Hev3Verdict::QuicTrap, Some(300));
        let mut mat = DualStackPqcMatrix {
            ipv6_quic: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ..Default::default()
        };
        reconcile_gate3_and_gate6_quic(&mut rep, &mut mat, BrowserProfile::Chrome);
        assert_eq!(rep.hev3_verdict, Hev3Verdict::SlowQuicAfterStagger);
        assert_eq!(rep.fallback_penalty_ms, Some(0));
    }

    #[test]
    fn reconciler_clears_false_alt_svc_trap_to_wasted_first_visit_h3() {
        let mut rep = sample_report(Hev3Verdict::AltSvcQuicTrap, Some(250));
        rep.https_rr.advertises_h3 = false;
        let mut mat = DualStackPqcMatrix {
            ipv6_quic: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ..Default::default()
        };
        reconcile_gate3_and_gate6_quic(&mut rep, &mut mat, BrowserProfile::Safari);
        assert_eq!(rep.hev3_verdict, Hev3Verdict::WastedFirstVisitH3);
        assert_eq!(rep.fallback_penalty_ms, Some(0));
        assert!(rep.https_rr.wasted_first_visit_h3_rtt);
    }

    #[test]
    fn reconciler_backfills_from_same_family_ipv6_tcp_before_ipv4_quic() {
        // Ensures split-stack IPv6 classical (0x001D) vs IPv4 ML-KEM (0x11EC) drift is preserved!
        let mut rep = sample_report(Hev3Verdict::SlowQuicAfterStagger, Some(0));
        let mut mat = DualStackPqcMatrix {
            ipv6_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x001D)),
            ipv6_quic: TriState::NotApplicable,
            ipv4_quic: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ..Default::default()
        };
        reconcile_gate3_and_gate6_quic(&mut rep, &mut mat, BrowserProfile::Safari);
        assert_eq!(
            mat.ipv6_quic,
            TriState::Verified(NegotiatedKemLeg::from_codepoint(0x001D))
        );
        assert_eq!(mat.parity_verdict(), DualStackPqcParity::SplitStackIpDrift);
    }
}
