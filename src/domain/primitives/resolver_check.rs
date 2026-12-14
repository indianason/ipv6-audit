// src/domain/primitives/resolver.rs

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolverConfig};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use tokio::sync::{OnceCell, RwLock};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::domain::errors::AuditError;

const OS_DNS_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);

static PRIMARY_IS_PUBLIC_ANYCAST: AtomicBool = AtomicBool::new(false);

fn os_dns_breaker() -> &'static RwLock<Option<Instant>> {
    static BREAKER: OnceLock<RwLock<Option<Instant>>> = OnceLock::new();
    BREAKER.get_or_init(|| RwLock::new(None))
}

fn ensure_fqdn(name: &str) -> Cow<'_, str> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.ends_with('.') {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(format!("{trimmed}."))
    }
}

/// RFC 7050 §3: Queries `ipv4only.arpa.` (`192.0.0.170` / `192.0.0.171`) once per process
/// to auto-discover custom ISP DNS64 `/96` prefixes inside `2000::/3` with zero per-scan latency.
pub async fn detect_vantage_dns64_prefix96(resolver: &TokioResolver) -> Option<[u16; 6]> {
    static DNS64_PREF: OnceLock<OnceCell<Option<[u16; 6]>>> = OnceLock::new();
    let cell = DNS64_PREF.get_or_init(OnceCell::new);
    *cell
        .get_or_init(|| async {
            let lookup = tokio::time::timeout(
                Duration::from_millis(600),
                resilient_dns_lookup(resolver, "ipv4only.arpa.", RecordType::AAAA),
            )
            .await
            .ok()?
            .ok()??;

            lookup.answers().iter().find_map(|rec| match &rec.data {
                RData::AAAA(aaaa) => {
                    let seg = aaaa.0.segments();
                    let is_rfc7050_wka = seg[6] == 0xc000 && (seg[7] == 0x00aa || seg[7] == 0x00ab);
                    is_rfc7050_wka.then_some([seg[0], seg[1], seg[2], seg[3], seg[4], seg[5]])
                }
                _ => None,
            })
        })
        .await
}

/// Builds an in-process Dual-Stack Anycast resolver (Cloudflare + Google + Quad9)
/// with 4-way parallel racing so IPv4-only, IPv6-only, and Dual-Stack hosts all resolve fast.
fn build_public_anycast_resolver() -> Result<TokioResolver, AuditError> {
    let ips: [IpAddr; 7] = [
        // Wave 1 (4 concurrent slots): ECS-enabled Google Dual-Stack keeps .vn CDN PoPs in Hanoi/HCMC
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844)),
        // Wave 2 independent backups: Cloudflare & Quad9 Dual-Stack
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    ];
    let servers: Vec<NameServerConfig> =
        ips.into_iter().map(NameServerConfig::udp_and_tcp).collect();
    let config = ResolverConfig::from_name_servers(servers);

    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let opts = builder.options_mut();
    opts.timeout = Duration::from_millis(850);
    opts.attempts = 2;
    opts.num_concurrent_reqs = 4;
    opts.edns0 = true;
    opts.try_tcp_on_error = true;
    opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    opts.cache_size = 2048;

    builder
        .build()
        .map_err(|e| AuditError::NetworkConfigurationError(e.to_string()))
}

/// Process-wide Dual-Stack Anycast fallback resolver for mid-session network switches.
pub fn shared_public_anycast_resolver() -> Result<&'static TokioResolver, AuditError> {
    static PUBLIC_RESOLVER: OnceLock<Result<TokioResolver, String>> = OnceLock::new();
    PUBLIC_RESOLVER
        .get_or_init(|| build_public_anycast_resolver().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| AuditError::NetworkConfigurationError(e.clone()))
}

/// Builds a tight-timeout OS resolver and verifies it once per process with a 700ms canary (`vn.` NS);
/// promotes the shared Dual-Stack Anycast resolver if OS DNS is dead or blackholed.
pub async fn build_resilient_resolver() -> Result<TokioResolver, AuditError> {
    static STARTUP_RESOLVER: OnceLock<TokioResolver> = OnceLock::new();
    if let Some(cached) = STARTUP_RESOLVER.get() {
        return Ok(cached.clone());
    }

    if let Ok(mut os_builder) = TokioResolver::builder_tokio() {
        let opts = os_builder.options_mut();
        opts.timeout = Duration::from_millis(800);
        // To keep Windows’ dead fec0:0:0:ffff::1..3 stubs never abort
        // before our local FPT / Viettel IDC router answers.
        opts.attempts = 2; // increased from 1
        opts.num_concurrent_reqs = 4; // increased from 2
        opts.edns0 = true;
        opts.try_tcp_on_error = true;
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.cache_size = 2048;

        if let Ok(os_resolver) = os_builder.build() {
            let canary = tokio::time::timeout(
                Duration::from_millis(700),
                os_resolver.lookup("vn.", RecordType::NS),
            )
            .await;

            if matches!(canary, Ok(Ok(_))) {
                PRIMARY_IS_PUBLIC_ANYCAST.store(false, Ordering::Relaxed);
                let _ = STARTUP_RESOLVER.set(os_resolver.clone());
                return Ok(os_resolver);
            }

            warn!(
                "System OS DNS failed 700ms canary; switching primary resolver to Dual-Stack Anycast (1.1.1.1 / 8.8.8.8 / 9.9.9.9 / IPv6)"
            );
        }
    }

    let anycast = shared_public_anycast_resolver()?.clone();
    PRIMARY_IS_PUBLIC_ANYCAST.store(true, Ordering::Relaxed);
    let _ = STARTUP_RESOLVER.set(anycast.clone());
    Ok(anycast)
}

/// Generic resilient DNS lookup with FQDN normalization and 60s OS-DNS circuit breaking.
pub async fn resilient_dns_lookup(
    resolver: &TokioResolver,
    name: &str,
    record_type: RecordType,
) -> Result<Option<Lookup>, AuditError> {
    const PRIMARY_BUDGET: Duration = Duration::from_millis(1400);
    const FALLBACK_BUDGET: Duration = Duration::from_millis(1800);

    let fqdn = ensure_fqdn(name);
    let breaker_tripped = os_dns_breaker()
        .read()
        .await
        .is_some_and(|tripped_at| tripped_at.elapsed() < OS_DNS_BREAKER_COOLDOWN);

    if !PRIMARY_IS_PUBLIC_ANYCAST.load(Ordering::Relaxed) && !breaker_tripped {
        match tokio::time::timeout(PRIMARY_BUDGET, resolver.lookup(fqdn.as_ref(), record_type))
            .await
        {
            Ok(Ok(lookup)) => return Ok(Some(lookup)),
            Ok(Err(err)) if err.is_no_records_found() || err.is_nx_domain() => return Ok(None),
            Ok(Err(err)) => {
                debug!(
                    name = %fqdn,
                    ?record_type,
                    error = %err,
                    "Primary OS DNS failed; tripping 60s circuit breaker to Dual-Stack Anycast"
                );
                *os_dns_breaker().write().await = Some(Instant::now());
            }
            Err(_) => {
                debug!(
                    name = %fqdn,
                    ?record_type,
                    "Primary OS DNS exceeded 1400ms; tripping 60s circuit breaker to Dual-Stack Anycast"
                );
                *os_dns_breaker().write().await = Some(Instant::now());
            }
        }
    }

    let fallback = shared_public_anycast_resolver()?;
    match tokio::time::timeout(FALLBACK_BUDGET, fallback.lookup(fqdn.as_ref(), record_type)).await {
        Ok(Ok(lookup)) => Ok(Some(lookup)),
        Ok(Err(err)) if err.is_no_records_found() || err.is_nx_domain() => Ok(None),
        Ok(Err(err)) => Err(AuditError::NetworkConfigurationError(format!(
            "Upstream DNS unreachable for '{fqdn}' ({record_type:?}): {err}"
        ))),
        Err(_) => Err(AuditError::NetworkConfigurationError(format!(
            "Upstream DNS timed out for '{fqdn}' ({record_type:?})"
        ))),
    }
}

/// Convenience helper returning all `AAAA` addresses via `resilient_dns_lookup`.
pub async fn resilient_aaaa_lookup(
    resolver: &TokioResolver,
    name: &str,
) -> Result<Vec<Ipv6Addr>, AuditError> {
    let Some(lookup) = resilient_dns_lookup(resolver, name, RecordType::AAAA).await? else {
        return Ok(Vec::new());
    };
    Ok(lookup
        .answers()
        .iter()
        .filter_map(|rec| match &rec.data {
            RData::AAAA(aaaa) => Some(aaaa.0),
            _ => None,
        })
        .collect())
}

/// Convenience helper returning all `A` addresses via `resilient_dns_lookup`.
pub async fn resilient_a_lookup(
    resolver: &TokioResolver,
    name: &str,
) -> Result<Vec<Ipv4Addr>, AuditError> {
    let Some(lookup) = resilient_dns_lookup(resolver, name, RecordType::A).await? else {
        return Ok(Vec::new());
    };
    Ok(lookup
        .answers()
        .iter()
        .filter_map(|rec| match &rec.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect())
}

/// Checks if at least one Mail Exchange (MX) server supports IPv6 (bounded `.take(6)`).
pub(super) async fn check_mx_ipv6(resolver: &TokioResolver, domain: &str) -> bool {
    let mx_records = match resilient_dns_lookup(resolver, domain, RecordType::MX).await {
        Ok(Some(records)) => records,
        Ok(None) => {
            debug!(domain, "No MX records published (NODATA/NXDOMAIN)");
            return false;
        }
        Err(err) => {
            warn!(domain, error = %err, "MX lookup failed across primary and Anycast DNS");
            return false;
        }
    };

    let mut saw_mx = false;
    for record in mx_records.answers().iter().take(6) {
        if let RData::MX(mx) = &record.data {
            let exchange = mx.exchange.to_ascii();
            if exchange == "." {
                info!(domain, "RFC 7505 Null MX detected; domain accepts no mail");
                return true;
            }
            saw_mx = true;
            if resilient_aaaa_lookup(resolver, &exchange)
                .await
                .is_ok_and(|ips| !ips.is_empty())
            {
                return true;
            }
            debug!(domain, exchange, "MX host lacks IPv6 AAAA record");
        }
    }

    if saw_mx {
        warn!(
            domain,
            "MX records exist, but zero mail gateways publish IPv6 AAAA records"
        );
    }
    false
}

/// Checks if at least one Authoritative Nameserver (NS) supports IPv6 (bounded `.take(6)`).
pub(super) async fn check_ns_ipv6(resolver: &TokioResolver, domain: &str) -> bool {
    let ns_records = match resilient_dns_lookup(resolver, domain, RecordType::NS).await {
        Ok(Some(records)) => records,
        Ok(None) => {
            warn!(domain, "No NS records found");
            return false;
        }
        Err(err) => {
            warn!(domain, error = %err, "NS lookup failed across primary and Anycast DNS");
            return false;
        }
    };

    for record in ns_records.answers().iter().take(6) {
        if let RData::NS(ns_rdata) = &record.data {
            let ns_target = ns_rdata.0.to_ascii();
            if resilient_aaaa_lookup(resolver, &ns_target)
                .await
                .is_ok_and(|ips| !ips.is_empty())
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_fqdn_borrows_already_qualified_names() {
        assert!(matches!(
            ensure_fqdn("viettel.vn."),
            Cow::Borrowed("viettel.vn.")
        ));
        assert!(matches!(ensure_fqdn(""), Cow::Borrowed("")));
        assert_eq!(ensure_fqdn("  viettel.vn ").as_ref(), "viettel.vn.");
    }
}
