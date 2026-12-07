// src/infra/pg_visitor_repository.rs

use std::net::IpAddr;

use sqlx::{types::ipnet::IpNet, FromRow, PgPool, Postgres, QueryBuilder};
use tracing::{info_span, Instrument};
use uuid::Uuid;

use crate::domain::{
    repository::RepoFuture,
    visitor::{
        round_pct_one_decimal, validate_batch_limit, AnonymizedSubnet, AsnVisitBucket,
        BrowserProfileBreakdown, DomainAuditBucket, VisitorEventKind, VisitorIpFamily,
        VisitorStatsSummary, VisitorTelemetryEvent, VisitorTelemetryRepository,
    },
    BrowserProfile, RepositoryError,
};

#[derive(Debug, Clone)]
pub struct PgVisitorRepository {
    pool: PgPool,
}

impl PgVisitorRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const fn profile_as_db_str(profile: BrowserProfile) -> &'static str {
    match profile {
        BrowserProfile::Safari => "safari",
        BrowserProfile::Chrome => "chrome",
        BrowserProfile::Firefox => "firefox",
    }
}

fn profile_from_db_str(raw: &str) -> BrowserProfile {
    match raw {
        "chrome" => BrowserProfile::Chrome,
        "firefox" => BrowserProfile::Firefox,
        _ => BrowserProfile::Safari,
    }
}

#[derive(Debug, FromRow)]
struct TotalsRow {
    total_events: i64,
    whoami_events: i64,
    audit_events: i64,
    ipv6_events: i64,
    ipv4_events: i64,
    unique_subnets: i64,
    safari_count: i64,
    chrome_count: i64,
    firefox_count: i64,
}

#[derive(Debug, FromRow)]
struct AsnAggRow {
    asn: String,
    isp: Option<String>,
    total_events: i64,
    ipv6_events: i64,
}

#[derive(Debug, FromRow)]
struct DomainAggRow {
    domain: String,
    audit_count: i64,
}

#[derive(Debug, FromRow)]
struct RecentVisitorRow {
    event_kind: String,
    ip_family: String,
    masked_subnet: IpNet,
    asn: Option<String>,
    bgp_prefix: Option<String>,
    country_rir: Option<String>,
    isp: Option<String>,
    browser_profile: String,
    vantage_ipv6_ready: bool,
    audited_domain: Option<String>,
    edge_pop: String,
    observed_at_ict: String,
}

impl VisitorTelemetryRepository for PgVisitorRepository {
    fn record_batch<'a>(&'a self, events: &'a [VisitorTelemetryEvent]) -> RepoFuture<'a, ()> {
        let span = info_span!("pg_record_visitor_batch", batch_len = events.len());

        Box::pin(
            async move {
                validate_batch_limit(events.len())?;
                if events.is_empty() {
                    return Ok(());
                }

                // Chunk at 128 rows (128 * 12 = 1,536 bind params, well below Postgres 65,535 limit)
                for chunk in events.chunks(128) {
                    let mut qb = QueryBuilder::<Postgres>::new(
                        "INSERT INTO visitor_telemetry (
                            id, event_kind, ip_family, masked_subnet,
                            asn, bgp_prefix, country_rir, isp,
                            browser_profile, vantage_ipv6_ready, audited_domain, edge_pop
                        ) ",
                    );

                    qb.push_values(chunk, |mut b, ev| {
                        let net = ev
                            .masked_subnet
                            .cidr_string()
                            .parse::<IpNet>()
                            .expect("AnonymizedSubnet always formats valid CIDR");

                        b.push_bind(Uuid::now_v7())
                            .push_bind(ev.event_kind.as_str())
                            .push_bind(ev.ip_family.as_str())
                            .push_bind(net)
                            .push_bind(&ev.asn)
                            .push_bind(&ev.bgp_prefix)
                            .push_bind(&ev.country_rir)
                            .push_bind(&ev.isp)
                            .push_bind(profile_as_db_str(ev.browser_profile))
                            .push_bind(ev.vantage_ipv6_ready)
                            .push_bind(&ev.audited_domain)
                            .push_bind(&ev.edge_pop);
                    });

                    qb.build()
                        .execute(&self.pool)
                        .await
                        .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;
                }

                Ok(())
            }
            .instrument(span),
        )
    }

    fn summarize_recent<'a>(&'a self, recent_limit: usize) -> RepoFuture<'a, VisitorStatsSummary> {
        let span = info_span!("pg_summarize_visitors", limit = recent_limit);

        Box::pin(
            async move {
                let totals = sqlx::query_as::<_, TotalsRow>(
                    r#"
                    SELECT
                        COUNT(*)::BIGINT AS total_events,
                        COUNT(*) FILTER (WHERE event_kind = 'whoami_probe')::BIGINT AS whoami_events,
                        COUNT(*) FILTER (WHERE event_kind = 'domain_audit')::BIGINT AS audit_events,
                        COUNT(*) FILTER (WHERE ip_family = 'ipv6')::BIGINT AS ipv6_events,
                        COUNT(*) FILTER (WHERE ip_family = 'ipv4')::BIGINT AS ipv4_events,
                        COUNT(DISTINCT masked_subnet)::BIGINT AS unique_subnets,
                        COUNT(*) FILTER (WHERE browser_profile = 'safari')::BIGINT AS safari_count,
                        COUNT(*) FILTER (WHERE browser_profile = 'chrome')::BIGINT AS chrome_count,
                        COUNT(*) FILTER (WHERE browser_profile = 'firefox')::BIGINT AS firefox_count
                    FROM visitor_telemetry
                    "#,
                )
                .fetch_one(&self.pool)
                .await
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

                let asn_rows = sqlx::query_as::<_, AsnAggRow>(
                    r#"
                    SELECT
                        asn,
                        MAX(isp) AS isp,
                        COUNT(*)::BIGINT AS total_events,
                        COUNT(*) FILTER (WHERE ip_family = 'ipv6')::BIGINT AS ipv6_events
                    FROM visitor_telemetry
                    WHERE asn IS NOT NULL
                    GROUP BY asn
                    ORDER BY total_events DESC, asn ASC
                    LIMIT 10
                    "#,
                )
                .fetch_all(&self.pool)
                .await
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

                let domain_rows = sqlx::query_as::<_, DomainAggRow>(
                    r#"
                    SELECT
                        audited_domain AS domain,
                        COUNT(*)::BIGINT AS audit_count
                    FROM visitor_telemetry
                    WHERE audited_domain IS NOT NULL
                    GROUP BY audited_domain
                    ORDER BY audit_count DESC, audited_domain ASC
                    LIMIT 10
                    "#,
                )
                .fetch_all(&self.pool)
                .await
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

                let cap = i64::try_from(recent_limit.clamp(1, 200)).unwrap_or(50);
                let recent_rows = sqlx::query_as::<_, RecentVisitorRow>(
                    r#"
                    SELECT
                        event_kind,
                        ip_family,
                        masked_subnet,
                        asn,
                        bgp_prefix,
                        country_rir,
                        isp,
                        browser_profile,
                        vantage_ipv6_ready,
                        audited_domain,
                        edge_pop,
                        to_char(
                            observed_at AT TIME ZONE 'Asia/Ho_Chi_Minh',
                            'YYYY-MM-DD"T"HH24:MI:SS"+07:00"'
                        ) AS observed_at_ict
                    FROM visitor_telemetry
                    ORDER BY observed_at DESC
                    LIMIT $1
                    "#,
                )
                .bind(cap)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

                let total_u64 = u64::try_from(totals.total_events).unwrap_or(0);
                let v6_u64 = u64::try_from(totals.ipv6_events).unwrap_or(0);

                let top_asns = asn_rows
                    .into_iter()
                    .map(|r| {
                        let tot = u64::try_from(r.total_events).unwrap_or(0);
                        let v6 = u64::try_from(r.ipv6_events).unwrap_or(0);
                        AsnVisitBucket {
                            asn: r.asn,
                            isp: r.isp,
                            total_events: tot,
                            ipv6_events: v6,
                            ipv6_pct: round_pct_one_decimal(v6, tot),
                        }
                    })
                    .collect();

                let top_audited_domains = domain_rows
                    .into_iter()
                    .map(|r| DomainAuditBucket {
                        domain: r.domain,
                        audit_count: u64::try_from(r.audit_count).unwrap_or(0),
                    })
                    .collect();

                let recent_events = recent_rows
                    .into_iter()
                    .filter_map(|r| {
                        let ip = match r.masked_subnet {
                            IpNet::V4(v4) => IpAddr::V4(v4.addr()),
                            IpNet::V6(v6) => IpAddr::V6(v6.addr()),
                        };
                        let masked_subnet = AnonymizedSubnet::from_client_ip(ip)?;
                        let ip_family = if r.ip_family == "ipv6" {
                            VisitorIpFamily::Ipv6
                        } else {
                            VisitorIpFamily::Ipv4
                        };
                        Some(VisitorTelemetryEvent {
                            event_kind: VisitorEventKind::from_db_str(&r.event_kind),
                            ip_family,
                            masked_subnet,
                            asn: r.asn,
                            bgp_prefix: r.bgp_prefix,
                            country_rir: r.country_rir,
                            isp: r.isp,
                            browser_profile: profile_from_db_str(&r.browser_profile),
                            vantage_ipv6_ready: r.vantage_ipv6_ready,
                            audited_domain: r.audited_domain,
                            edge_pop: r.edge_pop,
                            observed_at_ict: r.observed_at_ict,
                        })
                    })
                    .collect();

                Ok(VisitorStatsSummary {
                    timezone: crate::timezone::ICT_IANA_ZONE,
                    generated_at_ict: crate::timezone::now_ict_rfc3339_secs(),
                    total_events: total_u64,
                    whoami_events: u64::try_from(totals.whoami_events).unwrap_or(0),
                    audit_events: u64::try_from(totals.audit_events).unwrap_or(0),
                    ipv6_events: v6_u64,
                    ipv4_events: u64::try_from(totals.ipv4_events).unwrap_or(0),
                    ipv6_adoption_pct: round_pct_one_decimal(v6_u64, total_u64),
                    unique_masked_subnets: u64::try_from(totals.unique_subnets).unwrap_or(0),
                    dropped_queue_events: 0,
                    browser_profiles: BrowserProfileBreakdown {
                        safari: u64::try_from(totals.safari_count).unwrap_or(0),
                        chrome: u64::try_from(totals.chrome_count).unwrap_or(0),
                        firefox: u64::try_from(totals.firefox_count).unwrap_or(0),
                    },
                    top_asns,
                    top_audited_domains,
                    recent_events,
                })
            }
            .instrument(span),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::PgAuditRepository;

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance via DATABASE_URL"]
    async fn tier3_pg_visitor_repository_roundtrip_and_pdpl_mask_check() {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let pool = PgPool::connect(&url).await.expect("connect to postgres");
        PgAuditRepository::new(pool.clone())
            .migrate()
            .await
            .expect("run migrations");

        let repo = PgVisitorRepository::new(pool.clone());
        let subnet =
            AnonymizedSubnet::from_client_ip("2405:4803:fe2b:add0:5c5d::59".parse().unwrap())
                .unwrap();

        let event = VisitorTelemetryEvent {
            event_kind: VisitorEventKind::DomainAudit,
            ip_family: VisitorIpFamily::Ipv6,
            masked_subnet: subnet,
            asn: Some("AS18403".to_string()),
            bgp_prefix: Some("2405:4803:fe20::/43".to_string()),
            country_rir: Some("VN · APNIC".to_string()),
            isp: Some("FPT Telecom Company, VN".to_string()),
            browser_profile: BrowserProfile::Safari,
            vantage_ipv6_ready: true,
            audited_domain: Some("viettel.vn".to_string()),
            edge_pop: "Viettel IDC · HAN".to_string(),
            observed_at_ict: crate::timezone::now_ict_rfc3339_secs(),
        };

        repo.record_batch(&[event]).await.expect("insert batch");
        let summary = repo.summarize_recent(10).await.expect("summarize");
        assert!(summary.total_events >= 1);

        // Prove PostgreSQL CHECK constraint rejects unmasked /128 subscriber IPv6 addresses
        let bad_raw: IpNet = "2405:4803:fe2b:add0::59/128".parse().unwrap();
        let raw_err = sqlx::query(
            "INSERT INTO visitor_telemetry (
                id, event_kind, ip_family, masked_subnet, browser_profile, vantage_ipv6_ready, edge_pop
             ) VALUES ($1, 'whoami_probe', 'ipv6', $2, 'safari', true, 'HAN')",
        )
        .bind(Uuid::now_v7())
        .bind(bad_raw)
        .execute(&pool)
        .await;
        assert!(
            raw_err.is_err(),
            "PostgreSQL must reject unmasked /128 IPv6"
        );
    }
}
