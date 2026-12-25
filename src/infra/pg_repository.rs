// src/infra/pg_repository.rs

use std::net::IpAddr;

use sqlx::{
    types::{ipnet::IpNet, Json},
    FromRow, PgPool,
};
use tracing::{info_span, Instrument};
use uuid::Uuid;

use crate::domain::{
    primitives::Hev3Verdict, repository::RepoFuture, AuditDossier, AuditDossierRepository,
    DualStackPqcMatrix, RepositoryError, RollingWindowMetrics, RouteLocalityReport, TriggerSource,
};

#[derive(Debug, Clone)]
pub struct PgAuditRepository {
    pool: PgPool,
}

impl PgAuditRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Runs embedded SQL migrations against the connected PostgreSQL database.
    pub async fn migrate(&self) -> Result<(), RepositoryError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))
    }
}

fn trigger_source_as_str(src: TriggerSource) -> &'static str {
    match src {
        TriggerSource::Cli => "cli",
        TriggerSource::OnDemand => "on_demand",
        TriggerSource::ScheduledCron => "scheduled_cron",
    }
}

const fn hev3_verdict_as_str(verdict: Hev3Verdict) -> &'static str {
    match verdict {
        Hev3Verdict::Ipv4OnlyNoAaaa => "ipv4_only_no_aaaa",
        Hev3Verdict::VantageIpv4Only => "vantage_ipv4_only",
        Hev3Verdict::OptimalQuic => "optimal_quic",
        Hev3Verdict::SlowQuicAfterStagger => "slow_quic_after_stagger",
        Hev3Verdict::QuicRejectedFastTcp => "quic_rejected_fast_tcp",
        Hev3Verdict::QuicTrap => "quic_trap",
        Hev3Verdict::CleanTcp => "clean_tcp",
        Hev3Verdict::WastedFirstVisitH3 => "wasted_first_visit_h3",
        Hev3Verdict::AltSvcQuicTrap => "alt_svc_quic_trap",
        Hev3Verdict::Layer7Rejected => "layer7_rejected",
        Hev3Verdict::BlackholeTimeout => "blackhole_timeout",
    }
}

fn hev3_verdict_from_str(raw: &str) -> Option<Hev3Verdict> {
    match raw {
        "ipv4_only_no_aaaa" => Some(Hev3Verdict::Ipv4OnlyNoAaaa),
        "vantage_ipv4_only" => Some(Hev3Verdict::VantageIpv4Only),
        "optimal_quic" => Some(Hev3Verdict::OptimalQuic),
        "slow_quic_after_stagger" => Some(Hev3Verdict::SlowQuicAfterStagger),
        "quic_rejected_fast_tcp" => Some(Hev3Verdict::QuicRejectedFastTcp),
        "quic_trap" => Some(Hev3Verdict::QuicTrap),
        "clean_tcp" => Some(Hev3Verdict::CleanTcp),
        "wasted_first_visit_h3" => Some(Hev3Verdict::WastedFirstVisitH3),
        "alt_svc_quic_trap" => Some(Hev3Verdict::AltSvcQuicTrap),
        "layer7_rejected" => Some(Hev3Verdict::Layer7Rejected),
        "blackhole_timeout" => Some(Hev3Verdict::BlackholeTimeout),
        _ => None,
    }
}

/// Private persistence DTO mapping 1-to-1 with `audit_dossiers` rows.
#[derive(Debug, FromRow)]
struct AuditDossierRow {
    domain: String,
    resolved_ipv4: Option<IpNet>,
    resolved_ipv6: Option<IpNet>,
    web_ipv6_ready: bool,
    web_ipv6_reachable: bool,
    mx_ipv6_ready: bool,
    ns_ipv6_ready: bool,
    strict_glue_ready: bool,
    probe_rtt_ms: Option<i64>,
    fallback_penalty_ms: Option<i64>,
    hev3_verdict: Option<String>,
    vulnerability_status: String,
    rolling_metrics: Option<Json<RollingWindowMetrics>>,
    trigger_source: String,
    route_locality: Option<Json<RouteLocalityReport>>,
    pqc_matrix: Option<Json<DualStackPqcMatrix>>,
}

impl From<AuditDossierRow> for AuditDossier {
    fn from(row: AuditDossierRow) -> Self {
        let trigger_source = match row.trigger_source.as_str() {
            "cli" => TriggerSource::Cli,
            "scheduled_cron" => TriggerSource::ScheduledCron,
            _ => TriggerSource::OnDemand,
        };

        let resolved_ipv4 = row.resolved_ipv4.and_then(|net| match net {
            IpNet::V4(v4) => Some(v4.addr()),
            IpNet::V6(_) => None,
        });

        let resolved_ipv6 = row.resolved_ipv6.and_then(|net| match net {
            IpNet::V6(v6) => Some(v6.addr()),
            IpNet::V4(_) => None,
        });

        Self {
            domain: row.domain,
            resolved_ipv4,
            resolved_ipv6,
            web_ipv6_ready: row.web_ipv6_ready,
            web_ipv6_reachable: row.web_ipv6_reachable,
            mx_ipv6_ready: row.mx_ipv6_ready,
            ns_ipv6_ready: row.ns_ipv6_ready,
            strict_glue_ready: row.strict_glue_ready,
            probe_rtt_ms: row.probe_rtt_ms.and_then(|v| u64::try_from(v).ok()),
            fallback_penalty_ms: row.fallback_penalty_ms.and_then(|v| u64::try_from(v).ok()),
            hev3_verdict: row.hev3_verdict.as_deref().and_then(hev3_verdict_from_str),
            vulnerability_status: row.vulnerability_status,
            rolling_metrics: row.rolling_metrics.map(|Json(m)| m),
            trigger_source,
            route_locality: row.route_locality.map(|Json(r)| r),
            pqc_matrix: row.pqc_matrix.map(|Json(p)| p),
        }
    }
}

impl AuditDossierRepository for PgAuditRepository {
    fn save_dossier<'a>(&'a self, dossier: &'a AuditDossier) -> RepoFuture<'a, ()> {
        let span = info_span!(
            "pg_save_audit_dossier",
            domain = %dossier.domain,
            trigger_source = ?dossier.trigger_source,
            probe_rtt_ms = ?dossier.probe_rtt_ms,
            penalty_ms = ?dossier.fallback_penalty_ms,
            verdict = ?dossier.hev3_verdict,
        );

        Box::pin(
            async move {
                let id = Uuid::now_v7();
                let resolved_ipv4 = dossier.resolved_ipv4.map(|ip| IpNet::from(IpAddr::V4(ip)));
                let resolved_ipv6 = dossier.resolved_ipv6.map(|ip| IpNet::from(IpAddr::V6(ip)));
                let probe_rtt = dossier.probe_rtt_ms.and_then(|v| i64::try_from(v).ok());
                let penalty = dossier
                    .fallback_penalty_ms
                    .and_then(|v| i64::try_from(v).ok());
                let verdict = dossier.hev3_verdict.map(hev3_verdict_as_str);
                let metrics = dossier.rolling_metrics.as_ref().map(Json);
                let trigger = trigger_source_as_str(dossier.trigger_source);
                let locality = dossier.route_locality.as_ref().map(Json);
                let pqc = dossier.pqc_matrix.as_ref().map(Json);

                sqlx::query(
                    r#"
                    INSERT INTO audit_dossiers (
                        id, domain, resolved_ipv4, resolved_ipv6,
                        web_ipv6_ready, web_ipv6_reachable,
                        mx_ipv6_ready, ns_ipv6_ready, strict_glue_ready,
                        probe_rtt_ms, fallback_penalty_ms, hev3_verdict,
                        vulnerability_status, rolling_metrics, trigger_source,
                        route_locality, pqc_matrix
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                    "#,
                )
                .bind(id)
                .bind(&dossier.domain)
                .bind(resolved_ipv4)
                .bind(resolved_ipv6)
                .bind(dossier.web_ipv6_ready)
                .bind(dossier.web_ipv6_reachable)
                .bind(dossier.mx_ipv6_ready)
                .bind(dossier.ns_ipv6_ready)
                .bind(dossier.strict_glue_ready)
                .bind(probe_rtt)
                .bind(penalty)
                .bind(verdict)
                .bind(&dossier.vulnerability_status)
                .bind(metrics)
                .bind(trigger)
                .bind(locality)
                .bind(pqc)
                .execute(&self.pool)
                .await
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

                tracing::debug!(dossier_id = %id, "persisted audit dossier");
                Ok(())
            }
            .instrument(span),
        )
    }

    fn find_latest_by_domain<'a>(
        &'a self,
        domain: &'a str,
    ) -> RepoFuture<'a, Option<AuditDossier>> {
        let span = info_span!("pg_find_latest_by_domain", domain = %domain);

        Box::pin(
            async move {
                let row = sqlx::query_as::<_, AuditDossierRow>(
                    r#"
                    SELECT
                        domain, resolved_ipv4, resolved_ipv6,
                        web_ipv6_ready, web_ipv6_reachable,
                        mx_ipv6_ready, ns_ipv6_ready, strict_glue_ready,
                        probe_rtt_ms, fallback_penalty_ms, hev3_verdict,
                        vulnerability_status, rolling_metrics, trigger_source,
                        route_locality, pqc_matrix
                    FROM audit_dossiers
                    WHERE domain = $1
                    ORDER BY audited_at DESC
                    LIMIT 1
                    "#,
                )
                .bind(domain)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

                Ok(row.map(AuditDossier::from))
            }
            .instrument(span),
        )
    }

    fn list_recent<'a>(&'a self, limit: usize) -> RepoFuture<'a, Vec<AuditDossier>> {
        let span = info_span!("pg_list_recent", limit = limit);

        Box::pin(
            async move {
                let limit_i64 = i64::try_from(limit).unwrap_or(100);
                let rows = sqlx::query_as::<_, AuditDossierRow>(
                    r#"
                    SELECT
                        domain, resolved_ipv4, resolved_ipv6,
                        web_ipv6_ready, web_ipv6_reachable,
                        mx_ipv6_ready, ns_ipv6_ready, strict_glue_ready,
                        probe_rtt_ms, fallback_penalty_ms, hev3_verdict,
                        vulnerability_status, rolling_metrics, trigger_source,
                        route_locality, pqc_matrix
                    FROM audit_dossiers
                    ORDER BY audited_at DESC
                    LIMIT $1
                    "#,
                )
                .bind(limit_i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

                Ok(rows.into_iter().map(AuditDossier::from).collect())
            }
            .instrument(span),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{NegotiatedKemLeg, TriState};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn hev3_verdict_sql_mapping_roundtrips_all_variants() {
        let all = [
            Hev3Verdict::Ipv4OnlyNoAaaa,
            Hev3Verdict::VantageIpv4Only,
            Hev3Verdict::OptimalQuic,
            Hev3Verdict::SlowQuicAfterStagger,
            Hev3Verdict::QuicRejectedFastTcp,
            Hev3Verdict::QuicTrap,
            Hev3Verdict::CleanTcp,
            Hev3Verdict::WastedFirstVisitH3,
            Hev3Verdict::AltSvcQuicTrap,
            Hev3Verdict::Layer7Rejected,
            Hev3Verdict::BlackholeTimeout,
        ];
        for v in all {
            assert_eq!(hev3_verdict_from_str(hev3_verdict_as_str(v)), Some(v));
        }
    }

    /// Tier-3 Black-Box Integration Test against a real PostgreSQL instance.
    /// Run with: `set DATABASE_URL=postgres://... && cargo test tier3_pg_repository_roundtrip -- --ignored`
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance via DATABASE_URL"]
    async fn tier3_pg_repository_roundtrip() {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let pool = PgPool::connect(&url).await.expect("connect to postgres");
        let repo = PgAuditRepository::new(pool);
        repo.migrate().await.expect("run migrations");

        let pqc = DualStackPqcMatrix {
            ipv6_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ipv6_quic: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ipv4_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ipv4_quic: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            insists_on_pq: TriState::Verified(true),
            tls12_downgrade_accepted: TriState::Verified(false),
            ..Default::default()
        };

        let dossier = AuditDossier {
            domain: "viettel.vn".to_string(),
            resolved_ipv4: Some(Ipv4Addr::new(125, 212, 241, 134)),
            resolved_ipv6: Some("2402:800:20ff::1".parse::<Ipv6Addr>().unwrap()),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(13),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::OptimalQuic),
            vulnerability_status:
                "OPTIMIZED: First-visit HTTP/3 QUIC verified in 13ms (0ms penalty).".to_string(),
            rolling_metrics: Some(RollingWindowMetrics::from_samples(&[
                Some(12),
                Some(14),
                Some(13),
            ])),
            trigger_source: TriggerSource::OnDemand,
            route_locality: None,
            pqc_matrix: Some(pqc),
        };

        repo.save_dossier(&dossier).await.expect("save dossier");

        let fetched = repo
            .find_latest_by_domain("viettel.vn")
            .await
            .expect("query latest")
            .expect("dossier exists");

        assert_eq!(fetched.domain, dossier.domain);
        assert_eq!(fetched.probe_rtt_ms, Some(13));
        assert_eq!(fetched.hev3_verdict, Some(Hev3Verdict::OptimalQuic));
        assert_eq!(fetched.pqc_matrix, dossier.pqc_matrix);
    }
}
