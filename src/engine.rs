// src/engine.rs

use hickory_resolver::TokioResolver;
use quinn::Endpoint;
use reqwest::Client;
use tokio::time::Duration;
use tracing::{info, instrument, warn};

use crate::domain::errors::AuditError;
use crate::domain::primitives::{AuditTarget, DomainReport, ValidatedDomain};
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

/// Full 5-Gate v0.3.0 pipeline entry point parameterized by `BrowserProfile`.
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

    let report = match target.resolve_dns(resolver, strict_mode).await {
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

    info!("Engine pipeline completed successfully for target");
    Ok(report)
}
