// src/engine.rs

use std::net::{IpAddr, SocketAddr};

use hickory_resolver::TokioResolver;
use quinn::Endpoint;
use reqwest::Client;
use tokio::time::Duration;
use tracing::{info, instrument, warn};

use crate::domain::errors::AuditError;
use crate::domain::primitives::{
    is_global_unicast_ipv6, is_nat64_ipv6, is_publicly_auditable_ipv4, AuditTarget, DomainReport,
    Hev3Verdict, ValidatedDomain,
};
use crate::domain::BrowserProfile;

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

/// Full 5-Gate + v0.3.6 PQC pipeline entry point parameterized by `BrowserProfile`.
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
        let matrix = crate::tls_pqc::audit_dual_stack_pqc(
            pinned_v6,
            pinned_v4,
            report.https_rr.advertises_h3,
            &report.domain,
        )
        .await;
        info!(
            parity = ?matrix.parity_verdict(),
            primary_group = ?matrix.primary_group_name(),
            insists_on_pq = ?matrix.insists_on_pq,
            tls12_accepted = ?matrix.tls12_downgrade_accepted,
            "Dual-Stack TCVN ML-KEM & TLS hygiene audit completed"
        );
        report.pqc_matrix = Some(matrix);
    }

    info!("Engine pipeline completed successfully for target");
    Ok(report)
}
