-- migrations/20261204114914_create_audit_dossiers.up.sql
-- Immutable 5-Gate Audit Dossier Ledger (1-to-1 with src/infra/pg_repository.rs)

CREATE OR REPLACE FUNCTION prevent_ledger_update()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Ledger table "%" is append-only; UPDATE operations are prohibited', TG_TABLE_NAME
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TABLE IF NOT EXISTS audit_dossiers (
    id                   UUID PRIMARY KEY,
    domain               TEXT NOT NULL CHECK (
                             domain = lower(trim(domain))
                             AND length(domain) BETWEEN 1 AND 253
                         ),
    resolved_ipv4        INET CHECK (
                             resolved_ipv4 IS NULL
                             OR (family(resolved_ipv4) = 4 AND masklen(resolved_ipv4) = 32)
                         ),
    resolved_ipv6        INET CHECK (
                             resolved_ipv6 IS NULL
                             OR (family(resolved_ipv6) = 6 AND masklen(resolved_ipv6) = 128)
                         ),
    web_ipv6_ready       BOOLEAN NOT NULL,
    web_ipv6_reachable   BOOLEAN NOT NULL,
    mx_ipv6_ready        BOOLEAN NOT NULL,
    ns_ipv6_ready        BOOLEAN NOT NULL,
    strict_glue_ready    BOOLEAN NOT NULL,
    probe_rtt_ms         BIGINT CHECK (probe_rtt_ms IS NULL OR probe_rtt_ms >= 0),
    fallback_penalty_ms  BIGINT CHECK (fallback_penalty_ms IS NULL OR fallback_penalty_ms >= 0),
    hev3_verdict         TEXT CHECK (
                             hev3_verdict IS NULL OR hev3_verdict IN (
                                 'ipv4_only_no_aaaa',
                                 'vantage_ipv4_only',
                                 'optimal_quic',
                                 'slow_quic_after_stagger',
                                 'quic_rejected_fast_tcp',
                                 'quic_trap',
                                 'clean_tcp',
                                 'wasted_first_visit_h3',
                                 'alt_svc_quic_trap',
                                 'layer7_rejected',
                                 'blackhole_timeout'
                             )
                         ),
    vulnerability_status TEXT NOT NULL CHECK (length(trim(vulnerability_status)) > 0),
    rolling_metrics      JSONB,
    trigger_source       TEXT NOT NULL CHECK (
                             trigger_source IN ('cli', 'on_demand', 'scheduled_cron')
                         ),
    route_locality       JSONB,
    audited_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Domain invariant: Layer-7 IPv6 cannot be reachable when Web AAAA is absent
    CONSTRAINT chk_audit_dossiers_l7_requires_aaaa
        CHECK (NOT web_ipv6_reachable OR web_ipv6_ready)
);

CREATE INDEX IF NOT EXISTS idx_audit_dossiers_domain_time
    ON audit_dossiers (domain, audited_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_dossiers_recent
    ON audit_dossiers (audited_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_dossiers_verdict_time
    ON audit_dossiers (hev3_verdict, audited_at DESC)
    WHERE hev3_verdict IS NOT NULL;

DROP TRIGGER IF EXISTS trg_audit_dossiers_immutable ON audit_dossiers;
CREATE TRIGGER trg_audit_dossiers_immutable
    BEFORE UPDATE ON audit_dossiers
    FOR EACH ROW
    EXECUTE FUNCTION prevent_ledger_update();
