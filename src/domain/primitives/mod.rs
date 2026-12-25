// src/domain/primitives/mod.rs

mod glue;
mod hev3;
mod resolver;
mod svcb;
mod types;

pub use glue::{
    evaluate_referral_message, is_in_bailiwick, verify_glue_records, ReferralEvaluation,
};
pub use hev3::{
    build_ipv6_http_client, execute_tls_tcp_handshake, has_vantage_ipv6_egress, race_hev3_legs,
    AuditTarget, DnsFailed, InfrastructureResolved, Pending,
};
pub use resolver::{
    build_resilient_resolver, detect_vantage_dns64_prefix96, resilient_a_lookup,
    resilient_aaaa_lookup, resilient_dns_lookup, shared_public_anycast_resolver,
};
pub use svcb::{
    check_h3_alpn_advertisement, evaluate_https_svcb_rdata, inspect_https_record,
    inspect_https_record_recursive, HttpsLookupOutcome,
};
pub use types::{
    format_vantage_ipv4_only_diagnosis, has_stale_or_divergent_ipv6_hint,
    has_unhinted_aaaa_resolution_skew, is_global_unicast_ipv6, is_nat64_ipv6,
    is_publicly_auditable_ipv4, is_synthesized_nat64_aaaa, zone_apex_for_delegation, DomainReport,
    GlamLatencyTier, Hev3Outcome, Hev3RaceMetrics, Hev3Verdict, HttpsRrTelemetry, ValidatedDomain,
    HEV3_RESOLUTION_DELAY_MS, MAX_HTTPS_ALIAS_HOPS,
};
