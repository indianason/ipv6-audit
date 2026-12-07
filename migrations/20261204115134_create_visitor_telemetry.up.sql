-- migrations/20261204115134_create_visitor_telemetry.up.sql
-- Vietnam PDPL-Compliant (Law 91/2025/QH15 & Decree 356/2025/ND-CP) Visitor Ledger
-- Matches src/infra/pg_visitor_repository.rs & tier3_pg_visitor_repository_roundtrip_and_pdpl_mask_check

CREATE TABLE IF NOT EXISTS visitor_telemetry (
    id                 UUID PRIMARY KEY,
    event_kind         TEXT NOT NULL CHECK (event_kind IN ('whoami_probe', 'domain_audit')),
    ip_family          TEXT NOT NULL CHECK (ip_family IN ('ipv4', 'ipv6')),
    masked_subnet      CIDR NOT NULL,
    asn                TEXT CHECK (asn IS NULL OR length(asn) <= 32),
    bgp_prefix         TEXT CHECK (bgp_prefix IS NULL OR length(bgp_prefix) <= 64),
    country_rir        TEXT CHECK (country_rir IS NULL OR length(country_rir) <= 64),
    isp                TEXT CHECK (isp IS NULL OR length(isp) <= 255),
    browser_profile    TEXT NOT NULL CHECK (browser_profile IN ('safari', 'chrome', 'firefox')),
    vantage_ipv6_ready BOOLEAN NOT NULL DEFAULT FALSE,
    audited_domain     TEXT CHECK (
                           audited_domain IS NULL
                           OR (
                               audited_domain = lower(trim(audited_domain))
                               AND length(audited_domain) BETWEEN 1 AND 253
                           )
                       ),
    edge_pop           TEXT NOT NULL CHECK (length(trim(edge_pop)) BETWEEN 1 AND 128),
    observed_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Hard PDPL Compliance Guarantee: rejects unmasked /32 IPv4, /128 IPv6, or non-zero host bits
    CONSTRAINT chk_visitor_pdpl_subnet_mask CHECK (
        (ip_family = 'ipv4' AND family(masked_subnet) = 4 AND masklen(masked_subnet) = 24)
        OR (ip_family = 'ipv6' AND family(masked_subnet) = 6 AND masklen(masked_subnet) = 48)
    ),

    -- Event-type consistency invariant
    CONSTRAINT chk_visitor_audit_domain_presence CHECK (
        (event_kind = 'domain_audit' AND audited_domain IS NOT NULL)
        OR (event_kind = 'whoami_probe' AND audited_domain IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_visitor_telemetry_observed_at
    ON visitor_telemetry (observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_visitor_telemetry_asn_family
    ON visitor_telemetry (asn, ip_family)
    WHERE asn IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_visitor_telemetry_audited_domain
    ON visitor_telemetry (audited_domain)
    WHERE audited_domain IS NOT NULL;

DROP TRIGGER IF EXISTS trg_visitor_telemetry_immutable ON visitor_telemetry;
CREATE TRIGGER trg_visitor_telemetry_immutable
    BEFORE UPDATE ON visitor_telemetry
    FOR EACH ROW
    EXECUTE FUNCTION prevent_ledger_update();
