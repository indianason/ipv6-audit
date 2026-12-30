// src/report.rs

use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::sync::Once;

use image::{ImageFormat, RgbImage};
use plotters::prelude::*;
use plotters::style::{register_font, FontStyle, TextStyle};
use serde::Serialize;

use crate::domain::locality::RouteLocalityKind;
use crate::domain::metrics::RollingWindowMetrics;
use crate::domain::pqc::{
    CertQuantumHorizon, ChainPqcScope, DualStackPqcMatrix, DualStackPqcParity, HybridCertMode,
    LeafKeyAlgorithm, MxIpv6Status, NegotiatedKemLeg, PqcContractVerdict, RelyingPartyPqcPolicy,
    RsaPrimePolicy, TcvnKemStanding, TriState, X509ChainAssessment,
};
use crate::domain::primitives::Hev3Verdict;
use crate::domain::BrowserProfile;
use crate::dto::AuditReport;

static INIT_FONTS: Once = Once::new();
const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Supported executive PDF dossier languages (kept clap-free for library purity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportLang {
    /// Tiếng Việt (default for Vietnamese enterprise & VNNIC mandate dossiers).
    #[default]
    Vi,
    /// English (for international engineering & board reporting).
    En,
}

impl ReportLang {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Vi => "vi",
            Self::En => "en",
        }
    }

    pub fn from_query(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("en") {
            Self::En
        } else {
            Self::Vi
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaterfallKind {
    /// Confirmed QUIC Trap (where the QUIC packet is blackholed and the fallback timer is triggered).
    Trap {
        wasted_stall_ms: u64,
        elapsed_ms: u64,
    },
    /// Red wasted IPv6/QUIC stall bar followed by Green TCP/IPv4 rescue bar.
    Penalty { stall_ms: u64, rescue_ms: u64 },
    /// Winning zero-penalty IPv6 QUIC (Teal) or IPv6 TLS 1.3 (Emerald) bar vs. HEv3 timer gates.
    Headroom { rtt_ms: u64, is_quic: bool },
}

impl WaterfallKind {
    const fn as_tag(self) -> &'static str {
        match self {
            Self::Trap { .. } => "trap",
            Self::Penalty { .. } => "penalty",
            Self::Headroom { .. } => "headroom",
        }
    }
}

#[derive(Serialize)]
struct TypstMeta {
    app_version: &'static str,
    lang: &'static str,
    generated_at_ict: String,
    total_domains: usize,
    pass_count: usize,
    warn_count: usize,
    crit_count: usize,
}

#[derive(Serialize)]
struct TypstAuditRecord<'a> {
    domain: &'a str,
    web_ipv6_ready: bool,
    web_ipv6_reachable: bool,
    l7_state: &'static str,
    mx_ipv6_ready: bool,
    ns_ipv6_ready: bool,
    strict_glue_ready: bool,
    probe_rtt_ms: Option<u64>,
    fallback_penalty_ms: Option<u64>,
    hev3_verdict: Option<Hev3Verdict>,
    route_summary: String,
    route_state: &'static str,
    vulnerability_status: &'a str,
    severity: &'static str,
    badge_label: String,
    localized_diagnosis: String,
    localized_remediation: String,
    latency_summary: String,
    waterfall_file: Option<String>,
    waterfall_kind: Option<&'static str>,
}

#[derive(Serialize)]
struct TypstBurstCard {
    title: String,
    status_badge: String,
    status_sev: &'static str,
    c1_lbl: &'static str,
    c1_val: String,
    c1_sev: &'static str,
    c2_lbl: &'static str,
    c2_val: String,
    c2_sev: &'static str,
    c3_lbl: &'static str,
    c3_val: String,
    c3_sev: &'static str,
    c4_lbl: &'static str,
    c4_val: String,
    c4_sev: &'static str,
}

#[derive(Serialize)]
struct TypstPqcCard {
    parity_badge: String,
    parity_sev: &'static str,
    v6_tcp_lbl: String,
    v6_tcp_sev: &'static str,
    v6_quic_lbl: String,
    v6_quic_sev: &'static str,
    v4_tcp_lbl: String,
    v4_tcp_sev: &'static str,
    v4_quic_lbl: String,
    v4_quic_sev: &'static str,
    browsers_line: String,
    hrr_badge: String,
    tls12_badge: String,
    cert_badge: String,
    p2_contract_badge: String,
}

#[derive(Serialize)]
struct TypstEnrichedRecord<'a> {
    #[serde(flatten)]
    base: TypstAuditRecord<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    glue_display: Option<String>,
    mx_state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    mx_display: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    he_metric_label: Option<String>,
    pqc_state: &'static str,
    pqc_short: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pqc_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pqc_card: Option<TypstPqcCard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    burst_card: Option<TypstBurstCard>,
}

/*
fn record_mx_not_applicable(record: &AuditReport) -> bool {
    record
        .pqc_detail
        .as_ref()
        .and_then(|m| m.mx_status)
        .is_some_and(|st| st == MxIpv6Status::NotApplicable)
}
*/

/// Check 'mx_status_detail'
fn record_mx_not_applicable(record: &AuditReport) -> bool {
    record
        .mx_status_detail
        .or_else(|| record.pqc_detail.as_ref().and_then(|m| m.mx_status))
        .is_some_and(|st| st == MxIpv6Status::NotApplicable)
}

fn format_active_hev3_row_label(profile: BrowserProfile, lang: ReportLang) -> String {
    match (profile, lang) {
        (BrowserProfile::Safari, ReportLang::Vi) => {
            "6. Đo lường Đua Giao thức HEv3 (Bộ đếm Safari · 250 ms)".to_string()
        }
        (BrowserProfile::Chrome, ReportLang::Vi) => {
            "6. Đo lường Đua Giao thức HEv3 (Bộ đếm Chrome · 300 ms)".to_string()
        }
        (BrowserProfile::Firefox, ReportLang::Vi) => {
            "6. Đo lường Đua Giao thức HEv3 (Bộ đếm Firefox · 50 ms ×2)".to_string()
        }
        (BrowserProfile::Safari, ReportLang::En) => {
            "6. Happy Eyeballs v3 Race Telemetry (Safari · 250 ms Timer)".to_string()
        }
        (BrowserProfile::Chrome, ReportLang::En) => {
            "6. Happy Eyeballs v3 Race Telemetry (Chrome · 300 ms Timer)".to_string()
        }
        (BrowserProfile::Firefox, ReportLang::En) => {
            "6. Happy Eyeballs v3 Race Telemetry (Firefox · 50 ms ×2 Timer)".to_string()
        }
    }
}

fn format_pqc_leg_for_pdf(
    leg: TriState<NegotiatedKemLeg>,
    pmtud_bh: bool,
    lang: ReportLang,
) -> (String, &'static str) {
    let is_vi = matches!(lang, ReportLang::Vi);
    match leg {
        TriState::Verified(l) if l.standing.is_tcvn_approved() => (
            format!("✓ {}", TcvnKemStanding::iana_name(l.codepoint)),
            "pass",
        ),
        TriState::Verified(l) if l.standing == TcvnKemStanding::ClassicalOnly => {
            let classical_word = if is_vi { "Cổ điển" } else { "Classical" };
            (
                format!(
                    "✕ {} ({classical_word})",
                    TcvnKemStanding::iana_name(l.codepoint)
                ),
                "crit",
            )
        }
        TriState::Verified(l) => (
            format!("⚠ {}", TcvnKemStanding::iana_name(l.codepoint)),
            "warn",
        ),
        TriState::UndecidedTimeout if pmtud_bh => (
            if is_vi {
                "✕ Rơi gói PMTUD"
            } else {
                "✕ PMTUD Drop"
            }
            .to_string(),
            "crit",
        ),
        TriState::UndecidedTimeout => (
            if is_vi {
                "⚠ Quá hạn"
            } else {
                "⚠ Timeout"
            }
            .to_string(),
            "warn",
        ),
        TriState::NotApplicable => (
            if is_vi {
                "— Không mở"
            } else {
                "— Not Active"
            }
            .to_string(),
            "muted",
        ),
    }
}

fn map_pqc_parity_labels(
    parity: DualStackPqcParity,
    lang: ReportLang,
) -> (&'static str, String, String) {
    match (parity, lang) {
        (DualStackPqcParity::FullDualStackTcvn, ReportLang::Vi) => (
            "pass",
            "✓ TCVN Song ngăn".to_string(),
            "ĐẠT CHUẨN TCVN SONG NGĂN".to_string(),
        ),
        (DualStackPqcParity::FullDualStackTcvn, ReportLang::En) => (
            "pass",
            "✓ TCVN Dual-Stack".to_string(),
            "FULL DUAL-STACK TCVN".to_string(),
        ),
        (DualStackPqcParity::SingleStackTcvn, ReportLang::Vi) => (
            "warn",
            "⚠ TCVN Đơn ngăn".to_string(),
            "TCVN ĐƠN NGĂN (THIẾU IPV6)".to_string(),
        ),
        (DualStackPqcParity::SingleStackTcvn, ReportLang::En) => (
            "warn",
            "⚠ TCVN 1-Stack".to_string(),
            "SINGLE-STACK TCVN".to_string(),
        ),
        (DualStackPqcParity::SplitStackIpDrift, ReportLang::Vi) => (
            "crit",
            "✕ Lệch IPv6/v4".to_string(),
            "LỆCH MẬT MÃ IPV6 vs IPV4".to_string(),
        ),
        (DualStackPqcParity::SplitStackIpDrift, ReportLang::En) => (
            "crit",
            "✕ IPv6/v4 Drift".to_string(),
            "SPLIT-STACK IP PQC DRIFT".to_string(),
        ),
        (DualStackPqcParity::SplitTransportDrift, ReportLang::Vi) => (
            "warn",
            "⚠ Lệch TCP/QUIC".to_string(),
            "LỆCH MẬT MÃ TCP vs QUIC".to_string(),
        ),
        (DualStackPqcParity::SplitTransportDrift, ReportLang::En) => (
            "warn",
            "⚠ TCP/QUIC Drift".to_string(),
            "TCP vs QUIC PQC DRIFT".to_string(),
        ),
        (DualStackPqcParity::NonTcvnPqcVariant, ReportLang::Vi) => (
            "warn",
            "⚠ Ngoài TCVN".to_string(),
            "BIẾN THỂ NGOÀI TCVN (2030)".to_string(),
        ),
        (DualStackPqcParity::NonTcvnPqcVariant, ReportLang::En) => (
            "warn",
            "⚠ Non-TCVN PQ".to_string(),
            "NON-TCVN / 2030 SUNSET".to_string(),
        ),
        (DualStackPqcParity::PqcPmtudBlackhole, ReportLang::Vi) => (
            "crit",
            "✕ Đen PMTUD PQ".to_string(),
            "LỖ ĐEN PMTUD GÓI ML-KEM".to_string(),
        ),
        (DualStackPqcParity::PqcPmtudBlackhole, ReportLang::En) => (
            "crit",
            "✕ PQC PMTUD Drop".to_string(),
            "2-PKT ML-KEM PMTUD BLACKHOLE".to_string(),
        ),
        (DualStackPqcParity::ClassicalOnly, ReportLang::Vi) => (
            "crit",
            "✕ Cổ điển (HNDL)".to_string(),
            "CHỈ MẬT MÃ CỔ ĐIỂN (HNDL)".to_string(),
        ),
        (DualStackPqcParity::ClassicalOnly, ReportLang::En) => (
            "crit",
            "✕ Classical Only".to_string(),
            "CLASSICAL ONLY (HNDL RISK)".to_string(),
        ),
        (DualStackPqcParity::LegacyTls12Only, ReportLang::Vi) => (
            "crit",
            "✕ Chỉ TLS 1.2".to_string(),
            "CHỈ TLS 1.2 (CHƯA HỖ TRỢ TLS 1.3)".to_string(),
        ),
        (DualStackPqcParity::LegacyTls12Only, ReportLang::En) => (
            "crit",
            "✕ TLS 1.2 Only".to_string(),
            "LEGACY TLS 1.2 ONLY (NO TLS 1.3)".to_string(),
        ),
        (DualStackPqcParity::Undecided, ReportLang::Vi) => (
            "muted",
            "— Chưa rõ".to_string(),
            "CHƯA XÁC ĐỊNH".to_string(),
        ),
        (DualStackPqcParity::Undecided, ReportLang::En) => {
            ("muted", "— Undecided".to_string(), "UNDECIDED".to_string())
        }
    }
}

fn localize_browser_negotiation_token(token: &str, is_vi: bool) -> &'static str {
    match (token, is_vi) {
        ("TLS 1.2 (No TLS 1.3)", true) => "Chỉ TLS 1.2 (Chưa hỗ trợ TLS 1.3)",
        ("TLS 1.2 (No TLS 1.3)", false) => "TLS 1.2 (No TLS 1.3)",
        ("unreachable", true) => "Không kết nối cổng 443",
        ("unreachable", false) => "Port 443 Unreachable",
        _ => {
            // Known static IANA NamedGroup names pass through verbatim in both VI and EN
            match token {
                "X25519MLKEM768" => "X25519MLKEM768",
                "SecP256r1MLKEM768" => "SecP256r1MLKEM768",
                "SecP384r1MLKEM1024" => "SecP384r1MLKEM1024",
                "X448MLKEM768" => "X448MLKEM768",
                "MLKEM512" => "MLKEM512",
                "MLKEM768" => "MLKEM768",
                "MLKEM1024" => "MLKEM1024",
                "X25519Kyber768Draft00" => "X25519Kyber768Draft00",
                "SecP256r1Kyber768Draft00" => "SecP256r1Kyber768Draft00",
                "X25519" => "X25519",
                "secp256r1" => "secp256r1",
                "secp384r1" => "secp384r1",
                "secp521r1" => "secp521r1",
                _ => "other_named_group",
            }
        }
    }
}

/*
fn format_p2_contract_badge(m: &DualStackPqcMatrix, is_vi: bool) -> String {
    match (
        m.evaluate_pqc_policy(RelyingPartyPqcPolicy::P2HybridRequired),
        is_vi,
    ) {
        (PqcContractVerdict::AcceptHybrid, true) => "✓ Hợp đồng P2: Đạt xác thực lai".to_string(),
        (PqcContractVerdict::AcceptHybrid, false) => "✓ P2 Contract: Accept-Hybrid".to_string(),
        (PqcContractVerdict::Indeterminate, true) => {
            "⚠ Hợp đồng P2: Bất định (Cần xác thực chữ ký PQ)".to_string()
        }
        (PqcContractVerdict::Indeterminate, false) => {
            "⚠ P2 Contract: Indeterminate (Unenforced PQ)".to_string()
        }
        (PqcContractVerdict::AcceptClassical, true) => "⚠ Hợp đồng P2: Chỉ cổ điển".to_string(),
        (PqcContractVerdict::AcceptClassical, false) => "⚠ P2 Contract: Classical-Only".to_string(),
        (PqcContractVerdict::Reject, true) => "✕ Hợp đồng P2: Chưa đạt PQC".to_string(),
        (PqcContractVerdict::Reject, false) => "✕ P2 Contract: Reject (No PQC)".to_string(),
    }
}
*/

/*
fn format_p2_contract_badge(m: &DualStackPqcMatrix, is_vi: bool) -> String {
    let policy = m
        .evaluated_policy
        .unwrap_or(RelyingPartyPqcPolicy::P2HybridRequired);
    let p_tag = match policy {
        RelyingPartyPqcPolicy::P0Legacy => "P0",
        RelyingPartyPqcPolicy::P1Opportunistic => "P1",
        RelyingPartyPqcPolicy::P2HybridRequired => "P2",
        RelyingPartyPqcPolicy::P3Continuity => "P3",
    };
    let transport_pq_ok = matches!(
        m.parity_verdict(),
        DualStackPqcParity::FullDualStackTcvn | DualStackPqcParity::SingleStackTcvn
    );
    match (m.evaluate_pqc_policy(policy), policy, is_vi) {
        (PqcContractVerdict::AcceptHybrid, _, true) => {
            format!("✓ Hợp đồng X.509 {p_tag}: Đạt ML-KEM + ML-DSA")
        }
        (PqcContractVerdict::AcceptHybrid, _, false) => {
            format!("✓ X.509 {p_tag} Contract: Accept-Hybrid")
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P1Opportunistic, true)
            if transport_pq_ok =>
        {
            "✓ Hợp đồng X.509 P1: ML-KEM + X.509 cổ điển".to_string()
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P1Opportunistic, false)
            if transport_pq_ok =>
        {
            "✓ X.509 P1 Contract: ML-KEM + Classical Cert".to_string()
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P0Legacy, true) => {
            "✓ Hợp đồng X.509 P0: Đạt chuẩn cổ điển".to_string()
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P0Legacy, false) => {
            "✓ X.509 P0 Contract: Accept-Classical".to_string()
        }
        (PqcContractVerdict::AcceptClassical, _, true) => {
            format!("⚠ Hợp đồng X.509 {p_tag}: Chỉ cổ điển")
        }
        (PqcContractVerdict::AcceptClassical, _, false) => {
            format!("⚠ X.509 {p_tag} Contract: Classical-Only")
        }
        (PqcContractVerdict::Indeterminate, _, true) => {
            format!("⚠ Hợp đồng X.509 {p_tag}: Bất định (Thiếu ràng buộc PQ)")
        }
        (PqcContractVerdict::Indeterminate, _, false) => {
            format!("⚠ X.509 {p_tag} Contract: Indeterminate")
        }
        (PqcContractVerdict::Reject, _, true) if transport_pq_ok => {
            format!("⚠ Hợp đồng X.509 {p_tag}: Chưa có chứng chỉ ML-DSA")
        }
        (PqcContractVerdict::Reject, _, false) if transport_pq_ok => {
            format!("⚠ X.509 {p_tag} Contract: Classical Cert (No ML-DSA)")
        }
        (PqcContractVerdict::Reject, _, true) => {
            format!("✕ Hợp đồng {p_tag}: Thiếu ML-KEM & ML-DSA")
        }
        (PqcContractVerdict::Reject, _, false) => {
            format!("✕ {p_tag} Contract: Reject (No ML-KEM / ML-DSA)")
        }
    }
}
*/

fn format_p2_contract_badge(m: &DualStackPqcMatrix, is_vi: bool) -> String {
    let policy = m
        .evaluated_policy
        .unwrap_or(RelyingPartyPqcPolicy::P2HybridRequired);
    let p_tag = match policy {
        RelyingPartyPqcPolicy::P0Legacy => "P0",
        RelyingPartyPqcPolicy::P1Opportunistic => "P1",
        RelyingPartyPqcPolicy::P2HybridRequired => "P2",
        RelyingPartyPqcPolicy::P3Continuity => "P3",
    };

    if m.transport_posture() == crate::domain::pqc::TlsTransportPosture::Port443Unreachable {
        return if is_vi {
            format!("— Hợp đồng {p_tag}: Không kết nối 443")
        } else {
            format!("— {p_tag} Contract: Port 443 Unreachable")
        };
    }

    let transport_pq_ok = matches!(
        m.parity_verdict(),
        DualStackPqcParity::FullDualStackTcvn | DualStackPqcParity::SingleStackTcvn
    );
    let hard_x509_defect = m.x509_assessment.as_ref().is_some_and(|x| {
        x.is_time_expired_or_not_yet_valid
            || matches!(x.hybrid_mode, HybridCertMode::SeparableCatalystMalformed)
    });

    match (m.evaluate_pqc_policy(policy), policy, is_vi) {
        (PqcContractVerdict::AcceptHybrid, _, true) => {
            format!("✓ Hợp đồng X.509 {p_tag}: Đạt ML-KEM + PQC X.509")
        }
        (PqcContractVerdict::AcceptHybrid, _, false) => {
            format!("✓ X.509 {p_tag} Contract: Accept-Hybrid")
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P1Opportunistic, true)
            if transport_pq_ok =>
        {
            "✓ Hợp đồng X.509 P1: ML-KEM + X.509 cổ điển".to_string()
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P1Opportunistic, false)
            if transport_pq_ok =>
        {
            "✓ X.509 P1 Contract: ML-KEM + Classical Cert".to_string()
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P0Legacy, true) => {
            "✓ Hợp đồng X.509 P0: Đạt chuẩn cổ điển".to_string()
        }
        (PqcContractVerdict::AcceptClassical, RelyingPartyPqcPolicy::P0Legacy, false) => {
            "✓ X.509 P0 Contract: Accept-Classical".to_string()
        }
        (PqcContractVerdict::AcceptClassical, _, true) => {
            format!("⚠ Hợp đồng X.509 {p_tag}: Chỉ cổ điển")
        }
        (PqcContractVerdict::AcceptClassical, _, false) => {
            format!("⚠ X.509 {p_tag} Contract: Classical-Only")
        }
        (PqcContractVerdict::Indeterminate, _, true) => {
            format!("⚠ Hợp đồng X.509 {p_tag}: Bất định (Hybrid tách rời)")
        }
        (PqcContractVerdict::Indeterminate, _, false) => {
            format!("⚠ X.509 {p_tag} Contract: Indeterminate (Unenforced PQ)")
        }
        (PqcContractVerdict::Reject, _, true) if hard_x509_defect => {
            format!("✕ Hợp đồng X.509 {p_tag}: Lỗi hạn / cấu trúc PQ")
        }
        (PqcContractVerdict::Reject, _, false) if hard_x509_defect => {
            format!("✕ X.509 {p_tag} Contract: Expired / Malformed PQ")
        }
        (PqcContractVerdict::Reject, _, true) if transport_pq_ok => {
            format!("⚠ Hợp đồng X.509 {p_tag}: X.509 cổ điển (Chưa PQC)")
        }
        (PqcContractVerdict::Reject, _, false) if transport_pq_ok => {
            format!("⚠ X.509 {p_tag} Contract: Classical Cert (No PQ Sig)")
        }
        (PqcContractVerdict::Reject, _, true) => {
            format!("✕ Hợp đồng {p_tag}: Thiếu ML-KEM & PQC X.509")
        }
        (PqcContractVerdict::Reject, _, false) => {
            format!("✕ {p_tag} Contract: Reject (No ML-KEM / PQ PKI)")
        }
    }
}

fn format_x509_assessment_badge(
    x509: &X509ChainAssessment,
    m: &DualStackPqcMatrix,
    is_vi: bool,
) -> String {
    let icon = if x509.is_time_expired_or_not_yet_valid
        || matches!(x509.hybrid_mode, HybridCertMode::SeparableCatalystMalformed)
        || matches!(x509.leaf_key, LeafKeyAlgorithm::Rsa { bits, .. } if bits < 2048)
    {
        "✕"
    } else if x509.silent_promotion_risk
        || x509.chain_pqc_scope == ChainPqcScope::LeafOnlyClassicalIssuer
        || matches!(x509.leaf_key, LeafKeyAlgorithm::Rsa { .. })
    {
        "⚠"
    } else {
        "✓"
    };

    let key_lbl = if x509.leaf_key == LeafKeyAlgorithm::Unknown {
        if is_vi {
            "Khóa X.509".to_string()
        } else {
            "X.509 Key".to_string()
        }
    } else {
        x509.leaf_key.localized_label(is_vi)
    };

    let mut parts = vec![format!("{icon} {key_lbl}")];

    if let LeafKeyAlgorithm::Rsa {
        prime_policy: RsaPrimePolicy::UnconstrainedHalfBitPrimes,
        ..
    } = x509.leaf_key
    {
        parts.push("α=1/2".to_string());
    }

    if let Some(ref issuer) = x509.issuer_display {
        let short_ca = sanitize_pdf_text(issuer, 26);
        parts.push(format!("CA: {short_ca}"));
    }

    if x509.is_time_expired_or_not_yet_valid {
        parts.push(if is_vi {
            "✕ Hết hạn/Chưa hiệu lực".to_string()
        } else {
            "✕ Expired/NotYetValid".to_string()
        });
    } else if let Some(days) = x509.validity_days {
        if x509.exceeds_cabf_2027_100d_cap {
            parts.push(if is_vi {
                format!("{days} ngày (>100d CA/B 2027)")
            } else {
                format!("{days}d (>100d CA/B 2027)")
            });
        } else {
            parts.push(if is_vi {
                format!("{days} ngày")
            } else {
                format!("{days}d")
            });
        }
    }

    if x509.silent_promotion_risk {
        parts.push(if is_vi {
            "⚠ Hybrid tách rời (Mặc định bỏ qua PQ)".to_string()
        } else {
            "⚠ Separable Hybrid (Default Classical-Accept)".to_string()
        });
    } else if matches!(x509.hybrid_mode, HybridCertMode::SeparableCatalystMalformed) {
        parts.push(if is_vi {
            "✕ Lỗi cấu trúc Catalyst PQ".to_string()
        } else {
            "✕ Malformed Catalyst PQ".to_string()
        });
    } else if x509.chain_pqc_scope == ChainPqcScope::LeafOnlyClassicalIssuer {
        parts.push(if is_vi {
            "⚠ ICA cổ điển (Rủi ro M2)".to_string()
        } else {
            "⚠ Classical ICA (M2 Risk)".to_string()
        });
    }

    let size_note = if m.mldsa_quic_amplification_risk() {
        if is_vi {
            format!(
                " ({} B · ⚠ Vượt QUIC 3x, cần nén RFC 8879)",
                m.cert_chain_bytes
            )
        } else {
            format!(
                " ({} B · ⚠ QUIC 3x limit, enable RFC 8879)",
                m.cert_chain_bytes
            )
        }
    } else if x509.bundled_root_bytes > 0 {
        if is_vi {
            format!(
                " ({} B · ⚠ Thừa Root CA {} B)",
                m.cert_chain_bytes, x509.bundled_root_bytes
            )
        } else {
            format!(
                " ({} B · ⚠ Redundant Root {} B)",
                m.cert_chain_bytes, x509.bundled_root_bytes
            )
        }
    } else if m.cert_chain_bytes > 0 {
        format!(" ({} B)", m.cert_chain_bytes)
    } else {
        String::new()
    };

    format!("{}{size_note}", parts.join(" · "))
}

fn format_cert_badge_for_pdf(m: &DualStackPqcMatrix, is_vi: bool) -> String {
    if let Some(ref x509) = m.x509_assessment {
        return format_x509_assessment_badge(x509, m, is_vi);
    }

    let cert_kind = match (m.cert_horizon, is_vi) {
        (TriState::Verified(CertQuantumHorizon::TcvnMlDsaOrHashTree), true) => {
            "✓ TCVN ML-DSA / HB-PQSign"
        }
        (TriState::Verified(CertQuantumHorizon::TcvnMlDsaOrHashTree), false) => {
            "✓ TCVN ML-DSA / HashTree"
        }
        (TriState::Verified(CertQuantumHorizon::ClassicalEccP256OrEd25519), true) => {
            "✓ ECC Cổ điển (Loại bỏ >2030)"
        }
        (TriState::Verified(CertQuantumHorizon::ClassicalEccP256OrEd25519), false) => {
            "✓ Classical ECC (Sunset >2030)"
        }
        (TriState::Verified(CertQuantumHorizon::Rsa3072Or4096FalseMargin), true) => {
            "⚠ RSA-3072/4096 (Loại bỏ >2030)"
        }
        (TriState::Verified(CertQuantumHorizon::Rsa3072Or4096FalseMargin), false) => {
            "⚠ RSA-3072/4096 (Sunset >2030)"
        }
        (TriState::Verified(CertQuantumHorizon::Rsa2048Sub1MQubit), true) => {
            "⚠ RSA-2048 (~1388 Qubit logic · Loại bỏ >2030)"
        }
        (TriState::Verified(CertQuantumHorizon::Rsa2048Sub1MQubit), false) => {
            "⚠ RSA-2048 (~1388 Logical Qubits · Sunset >2030)"
        }
        (TriState::Verified(CertQuantumHorizon::RsaLegacySub2048), _) => "✕ RSA <2048",
        _ => "—",
    };

    let amp_note = if m.mldsa_quic_amplification_risk() {
        if is_vi {
            format!(
                " ({} B · ⚠ Vượt QUIC 3x, cần nén RFC 8879)",
                m.cert_chain_bytes
            )
        } else {
            format!(
                " ({} B · ⚠ QUIC 3x limit, enable RFC 8879)",
                m.cert_chain_bytes
            )
        }
    } else if m.cert_chain_bytes > 0 {
        format!(" ({} B)", m.cert_chain_bytes)
    } else {
        String::new()
    };

    format!("{cert_kind}{amp_note}")
}

fn build_typst_burst_card(record: &AuditReport, lang: ReportLang) -> Option<TypstBurstCard> {
    if !record.web_ipv6_ready || is_vantage_ipv4_only(record) {
        return None;
    }
    let rm: &RollingWindowMetrics = record.rolling_detail.as_ref()?;
    let is_vi = matches!(lang, ReportLang::Vi);
    let unstable = rm.is_unstable();
    let (status_sev, status_badge) = if rm.success_count == 0 {
        (
            "crit",
            if is_vi {
                "100% MẤT GÓI L7".to_string()
            } else {
                "100% L7 LOSS".to_string()
            },
        )
    } else if unstable {
        (
            "warn",
            if is_vi {
                "DAO ĐỘNG / MẤT GÓI".to_string()
            } else {
                "UNSTABLE JITTER / LOSS".to_string()
            },
        )
    } else {
        (
            "pass",
            if is_vi {
                "ỔN ĐỊNH · ĐẠT CHUẨN".to_string()
            } else {
                "STABLE · MANDATE READY".to_string()
            },
        )
    };

    let sub_ms = rm.sub_ms_observed || rm.self_vantage_loopback;
    let (c1_val, c1_sev) = match rm.avg_rtt_ms {
        Some(_) if sub_ms => (
            if is_vi {
                "< 1 ms (Nội bộ)".to_string()
            } else {
                "< 1 ms (Local)".to_string()
            },
            "pass",
        ),
        Some(avg) => {
            let span = match (rm.min_rtt_ms, rm.max_rtt_ms) {
                (Some(mn), Some(mx)) => format!(" ({mn}–{mx} ms)"),
                _ => String::new(),
            };
            let sev = if avg <= 74.0 {
                "pass"
            } else if avg <= 250.0 {
                "warn"
            } else {
                "crit"
            };
            (format!("{avg:.1} ms{span}"), sev)
        }
        None => ("—".to_string(), "crit"),
    };

    let jit = rm.jitter_ms.unwrap_or(0.0);
    let c2_sev = if rm.success_count == 0 || jit >= 30.0 {
        "crit"
    } else if jit >= 15.0 {
        "warn"
    } else {
        "pass"
    };
    let c2_val = if rm.success_count == 0 {
        "—".to_string()
    } else {
        format!("{jit:.1} ms (<30 ms)")
    };

    let loss = rm.packet_loss_pct;
    let c3_sev = if loss >= 5.0 {
        "crit"
    } else if loss > 0.0 {
        "warn"
    } else {
        "pass"
    };
    let c3_val = format!("{loss:.1}% ({}/{})", rm.success_count, rm.sample_count);

    let spread = match (rm.min_rtt_ms, rm.max_rtt_ms) {
        (Some(mn), Some(mx)) => rm.upward_spread_ms.min(mx.saturating_sub(mn)),
        _ => rm.upward_spread_ms,
    };
    let c4_sev = if spread >= 75 { "warn" } else { "pass" };
    let c4_val = format!("+{spread} ms (<75 ms)");

    Some(TypstBurstCard {
        title: if is_vi {
            "CỔNG 4 · ĐO CHÙM L7 IPV6 TỪ MÁY CHỦ (5 MẪU QUIC / TLS + ML-KEM)".to_string()
        } else {
            "GATE 4 · SERVER-SIDE L7 IPV6 MICRO-BURST (5 QUIC / TLS + ML-KEM PROBES)".to_string()
        },
        status_badge,
        status_sev,
        c1_lbl: if is_vi {
            "RTT TB (Min–Max)"
        } else {
            "Avg RTT (Min–Max)"
        },
        c1_val,
        c1_sev,
        c2_lbl: if is_vi {
            "Rung pha (RFC 3550)"
        } else {
            "Jitter (RFC 3550)"
        },
        c2_val,
        c2_sev,
        c3_lbl: if is_vi {
            "Tỷ lệ mất gói"
        } else {
            "Packet Loss"
        },
        c3_val,
        c3_sev,
        c4_lbl: if is_vi {
            "Tăng sau đáy (Δ↑)"
        } else {
            "Post-Min Climb (Δ↑)"
        },
        c4_val,
        c4_sev,
    })
}

fn build_typst_pqc_fields(
    record: &AuditReport,
    lang: ReportLang,
) -> (&'static str, String, Option<String>, Option<TypstPqcCard>) {
    let is_vi = matches!(lang, ReportLang::Vi);
    if let Some(ref m) = record.pqc_detail {
        let parity = m.parity_verdict();
        let (state, short_lbl, parity_badge) = map_pqc_parity_labels(parity, lang);
        let summary = if parity == DualStackPqcParity::LegacyTls12Only {
            if is_vi {
                "✕ Chỉ TLS 1.2 (Chưa hỗ trợ TLS 1.3 / PQC)".to_string()
            } else {
                "✕ Legacy TLS 1.2 Only (No TLS 1.3 / PQC)".to_string()
            }
        } else {
            let group = m.primary_group_name().unwrap_or("—");
            format!("{short_lbl} ({group})")
        };

        let bh = m.pqc_pmtud_blackhole_detected;
        let (v6_tcp_lbl, v6_tcp_sev) = format_pqc_leg_for_pdf(m.ipv6_tcp, bh, lang);
        let (v6_quic_lbl, v6_quic_sev) = format_pqc_leg_for_pdf(m.ipv6_quic, bh, lang);
        let (v4_tcp_lbl, v4_tcp_sev) = format_pqc_leg_for_pdf(m.ipv4_tcp, bh, lang);
        let (v4_quic_lbl, v4_quic_sev) = format_pqc_leg_for_pdf(m.ipv4_quic, bh, lang);

        let proj = m.project_vn_browsers();
        let mod_lbl = localize_browser_negotiation_token(proj.chromium_131_plus, is_vi);
        let leg_lbl = localize_browser_negotiation_token(proj.legacy_ios_18_fallback, is_vi);

        let has_any_quic = m.has_any_quic() || record.quic_h3_ready == Some(true);
        let h3_v1 = if !has_any_quic {
            if m.is_legacy_tls12_only() {
                if is_vi {
                    "Chưa bật TLS 1.3 & HTTP/3"
                } else {
                    "No TLS 1.3 or HTTP/3"
                }
            } else if is_vi {
                "Chưa bật HTTP/3 (Chỉ TCP TLS)"
            } else {
                "No HTTP/3 QUIC (TCP TLS only)"
            }
        } else if proj.first_visit_h3_via_type65 {
            if is_vi {
                "H3 ngay lần đầu (Type-65 HTTPS)"
            } else {
                "Visit-1 H3 (Type-65 HTTPS)"
            }
        } else if is_vi {
            "H3 qua Alt-Svc (Trễ 1 RTT lần đầu)"
        } else {
            "H3 via Alt-Svc (+1 RTT Visit 1)"
        };

        let browsers_line = format!(
            "Chrome/Cốc Cốc 131+: {mod_lbl} · Safari/iOS 26+: {mod_lbl} · Firefox 136+: {mod_lbl} · iOS <=18: {leg_lbl} · {h3_v1}"
        );

        let hrr_badge = match (m.insists_on_pq, is_vi) {
            (TriState::Verified(true), true) => "✓ Máy chủ ép dùng ML-KEM".to_string(),
            (TriState::Verified(true), false) => "✓ Enforces ML-KEM".to_string(),
            (TriState::Verified(false), true) => "⚠ Theo thứ tự Client".to_string(),
            (TriState::Verified(false), false) => "⚠ Follows Client Order".to_string(),
            _ => "— N/A".to_string(),
        };

        let tls12_badge = match (m.tls12_downgrade_accepted, is_vi) {
            (TriState::Verified(false), true) => "✓ Đã khóa (Chỉ TLS 1.3)".to_string(),
            (TriState::Verified(false), false) => "✓ Disabled (TLS 1.3 Only)".to_string(),
            (TriState::Verified(true), true) => "⚠ Còn chấp nhận TLS 1.2".to_string(),
            (TriState::Verified(true), false) => "⚠ TLS 1.2 Accepted".to_string(),
            _ => "— N/A".to_string(),
        };

        let card = TypstPqcCard {
            parity_badge,
            parity_sev: state,
            v6_tcp_lbl,
            v6_tcp_sev,
            v6_quic_lbl,
            v6_quic_sev,
            v4_tcp_lbl,
            v4_tcp_sev,
            v4_quic_lbl,
            v4_quic_sev,
            browsers_line,
            hrr_badge,
            tls12_badge,
            cert_badge: format_cert_badge_for_pdf(m, is_vi),
            p2_contract_badge: format_p2_contract_badge(m, is_vi),
        };
        return (state, short_lbl, Some(summary), Some(card));
    }

    if let Some(parity) = record.pqc_tcvn_parity {
        let (state, short_lbl, _) = map_pqc_parity_labels(parity, lang);
        let summary = if parity == DualStackPqcParity::LegacyTls12Only {
            if is_vi {
                "✕ Chỉ TLS 1.2 (Chưa hỗ trợ TLS 1.3 / PQC)".to_string()
            } else {
                "✕ Legacy TLS 1.2 Only (No TLS 1.3 / PQC)".to_string()
            }
        } else {
            let grp = record.pqc_primary_group.as_deref().unwrap_or("—");
            format!("{short_lbl} ({grp})")
        };
        return (state, short_lbl, Some(summary), None);
    }

    ("muted", "—".to_string(), None, None)
}

fn ensure_fonts_registered() {
    INIT_FONTS.call_once(|| {
        let _ = register_font(
            "sans-serif",
            FontStyle::Normal,
            include_bytes!("../fonts/Roboto-Regular.ttf"),
        );
        let _ = register_font(
            "sans-serif",
            FontStyle::Bold,
            include_bytes!("../fonts/Roboto-Bold.ttf"),
        );
        let _ = register_font(
            "sans-serif",
            FontStyle::Italic,
            include_bytes!("../fonts/Roboto-Italic.ttf"),
        );
    });
}

fn is_vantage_ipv4_only(record: &AuditReport) -> bool {
    matches!(record.hev3_verdict, Some(Hev3Verdict::VantageIpv4Only))
        || record
            .vulnerability_status
            .starts_with("WARN [VANTAGE-IPV4-ONLY]")
}

/// Flattens nested `(.vn))` / `(9ms))` parentheses and translates English `locality.rs` route tokens.
fn localize_route_tag_inner(inner: &str, is_vi: bool) -> String {
    let mut s = inner
        .replace(
            "VN · Reverse DNS (.vn)",
            if is_vi { "PTR .vn" } else { "Reverse DNS .vn" },
        )
        .replace(
            "Reverse DNS (.vn)",
            if is_vi { "PTR .vn" } else { "Reverse DNS .vn" },
        )
        .replace(
            "Registry VN (.vn)",
            if is_vi {
                "Mã vùng .vn"
            } else {
                "Registry .vn"
            },
        )
        .replace("(.vn)", ".vn");

    if is_vi {
        s = s
            .replace("Trombone via Regional Hub", "Vòng qua trạm khu vực")
            .replace("US/EU/AU Cloud Origin", "Máy chủ Cloud Mỹ/Âu/Úc")
            .replace("HKG/SIN Hub", "Trạm HKG/SIN")
            .replace("VN Edge", "Trạm biên VN")
            .replace("Regional Asia", "Châu Á")
            .replace("Long-Haul", "Đường dài")
            .replace("Vietnam", "Việt Nam")
            .replace("Unknown", "Chưa rõ")
            .replace("Indeterminate", "Chưa xác định");
    }

    // Flatten remaining inner parentheses (e.g. `VN · AS24088 (9ms)` -> `VN · AS24088 · 9ms`)
    if s.contains('(') || s.contains(')') {
        s = s.replace(" (", " · ").replace('(', " · ").replace(')', "");
    }
    s.trim().trim_matches('·').trim().to_string()
}

fn localize_route_summary(raw: &str, lang: ReportLang) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let is_vi = matches!(lang, ReportLang::Vi);

    for (en_prefix, vi_prefix) in [
        ("Domestic VN (", "Nội địa VN"),
        ("Overseas Hub (", "Trạm biên quốc tế"),
        ("Overseas Long-Haul (", "Tuyến quốc tế đường dài"),
    ] {
        if let Some(rest) = trimmed.strip_prefix(en_prefix) {
            let inner = rest.strip_suffix(')').unwrap_or(rest);
            let clean_inner = localize_route_tag_inner(inner, is_vi);
            let prefix = if is_vi {
                vi_prefix
            } else {
                en_prefix.trim_end_matches(" (")
            };
            return if clean_inner.is_empty() {
                prefix.to_string()
            } else {
                format!("{prefix} ({clean_inner})")
            };
        }
    }

    if is_vi {
        if let Some(rest) = trimmed.strip_prefix("Hairpin: ") {
            let clean = localize_route_tag_inner(rest, true);
            return format!("Định tuyến lệch: {clean}");
        }
        return localize_route_tag_inner(trimmed, true)
            .replace("IPv4 Overseas", "IPv4 Quốc tế")
            .replace("IPv6 VN", "IPv6 Nội địa VN")
            .replace("Domestic VN", "Nội địa VN")
            .replace("Overseas Hub", "Trạm biên quốc tế")
            .replace("Overseas Long-Haul", "Tuyến quốc tế đường dài");
    }

    trimmed.replace("(.vn))", ".vn)")
}

/// Formats `(route_summary, route_state)` for Typst PDF diagnostic tables (`"pass"` | `"warn"` | `"muted"`).
fn format_route_for_pdf(record: &AuditReport, lang: ReportLang) -> (String, &'static str) {
    let raw = record.route_summary.as_deref().unwrap_or("").trim();
    let localized = localize_route_summary(raw, lang);
    match record.route_locality {
        Some(RouteLocalityKind::DomesticVietnam) => {
            let label = if localized.is_empty() {
                match lang {
                    ReportLang::Vi => "Nội địa Việt Nam (VNIX)".to_string(),
                    ReportLang::En => "Domestic Vietnam (VNIX)".to_string(),
                }
            } else {
                localized
            };
            (label, "pass")
        }
        Some(RouteLocalityKind::AsymmetricOverseasIpv6) => {
            let label = if localized.is_empty() {
                match lang {
                    ReportLang::Vi => "IPv6 vòng quốc tế (HKG/SIN)".to_string(),
                    ReportLang::En => "Asymmetric IPv6 Hairpin (HKG/SIN)".to_string(),
                }
            } else {
                localized
            };
            (label, "warn")
        }
        Some(RouteLocalityKind::OverseasRegional | RouteLocalityKind::OverseasLongHaul) => {
            let state = if record.domain.ends_with(".vn") {
                "warn"
            } else {
                "pass"
            };
            let label = if localized.is_empty() {
                match lang {
                    ReportLang::Vi => "Trạm biên quốc tế (HKG/SIN/US)".to_string(),
                    ReportLang::En => "Overseas Hub (HKG/SIN/US)".to_string(),
                }
            } else {
                localized
            };
            (label, state)
        }
        Some(RouteLocalityKind::AsymmetricOverseasIpv4) => {
            let label = if localized.is_empty() {
                match lang {
                    ReportLang::Vi => "IPv6 Nội địa VN · IPv4 Quốc tế".to_string(),
                    ReportLang::En => "IPv6 Domestic VN · IPv4 Overseas".to_string(),
                }
            } else {
                localized
            };
            (label, "pass")
        }
        Some(RouteLocalityKind::Indeterminate) | None => match lang {
            ReportLang::Vi => ("Chưa xác định tuyến".to_string(), "muted"),
            ReportLang::En => ("Indeterminate Route".to_string(), "muted"),
        },
    }
}

/// Returns `true` only when the domain suffered an actual IPv6 blackhole/rejection or a
/// Happy Eyeballs QUIC Trap stall—never on IPv4-only auditor hosts or clean overseas RTTs.
fn has_happy_eyeballs_penalty(record: &AuditReport) -> bool {
    if !record.web_ipv6_ready || is_vantage_ipv4_only(record) {
        return false;
    }
    if !record.web_ipv6_reachable {
        return true;
    }
    if let Some(verdict) = record.hev3_verdict {
        return matches!(verdict, Hev3Verdict::QuicTrap | Hev3Verdict::AltSvcQuicTrap);
    }
    let s = record.vulnerability_status.as_str();
    record.fallback_penalty_ms.unwrap_or(0) > 0
        && (s.contains("Happy Eyeballs")
            || s.contains("QUIC Trap")
            || s.contains("Fallback Penalty")
            || s.starts_with("WARN: Degraded IPv6"))
}

/// Resolves the observed winning handshake RTT (`probe_rtt_ms`), falling back cleanly for legacy test structs.
fn effective_probe_rtt_ms(record: &AuditReport) -> Option<u64> {
    if record.probe_rtt_ms.is_some() {
        return record.probe_rtt_ms;
    }
    if record.hev3_verdict.is_none()
        && record.web_ipv6_reachable
        && !has_happy_eyeballs_penalty(record)
    {
        return record.fallback_penalty_ms;
    }
    None
}

/// Selects an exception `Penalty`/`Trap` waterfall for stalled domains, or a `Headroom` waterfall for
/// single-domain dossiers where native Layer-7 IPv6 (QUIC H3 or TLS 1.3) won with `0 ms` penalty.
fn select_waterfall_kind(
    record: &AuditReport,
    is_single_domain_dossier: bool,
) -> Option<WaterfallKind> {
    if has_happy_eyeballs_penalty(record) {
        if matches!(record.hev3_verdict, Some(Hev3Verdict::QuicTrap)) {
            let wasted_stall_ms = record.fallback_penalty_ms.unwrap_or(250).max(1);
            let elapsed_ms = record
                .probe_rtt_ms
                .unwrap_or(wasted_stall_ms)
                .max(wasted_stall_ms);
            return Some(WaterfallKind::Trap {
                wasted_stall_ms,
                elapsed_ms,
            });
        }

        let (stall_ms, rescue_ms) = waterfall_bar_durations(record);
        return Some(WaterfallKind::Penalty {
            stall_ms,
            rescue_ms,
        });
    }

    if is_single_domain_dossier
        && record.web_ipv6_ready
        && record.web_ipv6_reachable
        && !is_vantage_ipv4_only(record)
    {
        let rtt_ms = record
            .probe_rtt_ms
            .map(|ms| ms.max(1))
            .or_else(|| effective_probe_rtt_ms(record).filter(|&ms| ms > 0))?;
        let is_quic = matches!(
            record.hev3_verdict,
            Some(Hev3Verdict::OptimalQuic | Hev3Verdict::SlowQuicAfterStagger)
        );
        return Some(WaterfallKind::Headroom { rtt_ms, is_quic });
    }

    None
}

fn format_zero_penalty_latency(rtt_ms: Option<u64>, lang: ReportLang) -> String {
    match (rtt_ms, lang) {
        (Some(0), ReportLang::Vi) => "< 1 ms RTT (Nội bộ trạm đo) · 0 ms phạt".to_string(),
        (Some(0), ReportLang::En) => "< 1 ms RTT (Local Node) · 0 ms penalty".to_string(),
        (Some(rtt), ReportLang::Vi) => format!("{rtt} ms RTT · 0 ms phạt"),
        (Some(rtt), ReportLang::En) => format!("{rtt} ms RTT · 0 ms penalty"),
        (None, ReportLang::Vi) => "0 ms phạt".to_string(),
        (None, ReportLang::En) => "0 ms penalty".to_string(),
    }
}

/// Appends actionable OpenSSL 3.5 / Nginx `ssl_ecdh_curve` or CDN->Origin PQC backhaul guidance when applicable.
fn append_pqc_remediation_hint(record: &AuditReport, base_rem: String, lang: ReportLang) -> String {
    let Some(ref m) = record.pqc_detail else {
        return base_rem;
    };
    let is_vi = matches!(lang, ReportLang::Vi);
    match m.parity_verdict() {
        DualStackPqcParity::LegacyTls12Only => {
            if is_vi {
                format!(
                    "{base_rem} Đồng thời nâng cấp máy chủ/cân bằng tải lên TLS 1.3 (OpenSSL >= 3.5 hoặc Caddy/Go >= 1.24) với `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;`."
                )
            } else {
                format!(
                    "{base_rem} Also enable TLS 1.3 (OpenSSL >= 3.5 or Caddy/Go >= 1.24) with `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;`."
                )
            }
        }
        DualStackPqcParity::ClassicalOnly => {
            if is_vi {
                format!(
                    "{base_rem} Để bật Hậu lượng tử TCVN (ML-KEM), liên kết OpenSSL >= 3.5 / Go >= 1.24 và gỡ các dòng ghi cứng `ssl_ecdh_curve X25519:prime256v1;` (dùng `X25519MLKEM768/X25519:prime256v1` để ưu tiên PQ qua HRR)."
                )
            } else {
                format!(
                    "{base_rem} To enable TCVN ML-KEM, link OpenSSL >= 3.5 / Go >= 1.24 and remove hardcoded `ssl_ecdh_curve X25519:prime256v1;` pins (use `X25519MLKEM768/X25519:prime256v1` for HRR PQ priority)."
                )
            }
        }
        DualStackPqcParity::FullDualStackTcvn | DualStackPqcParity::SingleStackTcvn
            if matches!(
                record.route_locality,
                Some(
                    RouteLocalityKind::OverseasRegional
                        | RouteLocalityKind::OverseasLongHaul
                        | RouteLocalityKind::AsymmetricOverseasIpv6
                )
            ) =>
        {
            if is_vi {
                format!(
                    "{base_rem} Lưu ý kiểm tra thêm chặng kết nối từ CDN biên về máy chủ gốc tại Việt Nam (CDN -> Origin) cũng đã đàm phán `X25519MLKEM768` để bảo vệ lưu lượng trên tuyến cáp biển quốc tế."
                )
            } else {
                format!(
                    "{base_rem} Also verify that your `CDN -> Vietnam Origin` backhaul negotiates `X25519MLKEM768` across international submarine links."
                )
            }
        }
        _ => base_rem,
    }
}

/// Computes `(wasted_stall_ms, rescue_leg_ms)` for the Happy Eyeballs waterfall PNG.
fn waterfall_bar_durations(record: &AuditReport) -> (u64, u64) {
    let stall = record.fallback_penalty_ms.unwrap_or(250).max(1);
    let rescue = match record.hev3_verdict {
        Some(Hev3Verdict::QuicTrap) => record
            .probe_rtt_ms
            .map(|total| total.saturating_sub(stall).max(8))
            .unwrap_or(35),
        Some(Hev3Verdict::AltSvcQuicTrap) => record.probe_rtt_ms.unwrap_or(35).max(8),
        _ => 35,
    };
    (stall, rescue)
}

/// Generates an in-memory Happy Eyeballs waterfall PNG using English labels (backward-compatible).
pub fn generate_waterfall_png(penalty_ms: u64) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    generate_waterfall_png_with_lang(penalty_ms, ReportLang::En)
}

/// Generates a localized Happy Eyeballs waterfall chart in RAM (backward-compatible 2-arg signature).
pub fn generate_waterfall_png_with_lang(
    penalty_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    generate_waterfall_chart_png(penalty_ms, 40, lang)
}

fn encode_rgb_png(
    width: u32,
    height: u32,
    pixel_buffer: Vec<u8>,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let img = RgbImage::from_raw(width, height, pixel_buffer)
        .ok_or_else(|| std::io::Error::other("Failed to construct RgbImage from raw pixels"))?;

    let mut png_bytes: Vec<u8> = Vec::new();
    let mut cursor = Cursor::new(&mut png_bytes);
    img.write_to(&mut cursor, ImageFormat::Png)?;
    Ok(png_bytes)
}

/*
fn generate_waterfall_chart_png(
    penalty_ms: u64,
    rescue_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    ensure_fonts_registered();
    let root_width = 800;
    let root_height = 250;
    let mut pixel_buffer = vec![0u8; (root_width * root_height * 3) as usize];

    let (x_axis_desc, y_timeout_lbl, y_fallback_lbl) = match lang {
        ReportLang::Vi => (
            "Thời gian chờ (mili-giây / ms)",
            "IPv6 / QUIC Bị Treo",
            "TCP / IPv4 Dự phòng",
        ),
        ReportLang::En => (
            "Time (milliseconds)",
            "IPv6 / QUIC Stall",
            "TCP / IPv4 Rescue",
        ),
    };

    {
        let root = BitMapBackend::with_buffer(&mut pixel_buffer, (root_width, root_height))
            .into_drawing_area();
        root.fill(&WHITE)?;

        let safe_penalty = penalty_ms.max(1);
        let safe_rescue = rescue_ms.max(8);
        let total_end = safe_penalty.saturating_add(safe_rescue);
        let max_x = ((total_end as f32) * 1.18).max((safe_penalty + 60) as f32);

        let mut chart = ChartBuilder::on(&root)
            .margin(20)
            .x_label_area_size(40)
            .y_label_area_size(165)
            .build_cartesian_2d(0f32..max_x, 0..3)?;

        chart
            .configure_mesh()
            .x_desc(x_axis_desc)
            .y_labels(2)
            .y_label_formatter(&|y| match y {
                1 => y_timeout_lbl.to_string(),
                2 => y_fallback_lbl.to_string(),
                _ => String::new(),
            })
            .draw()?;

        // Wasted IPv6 / QUIC stall window (Red)
        chart.draw_series(std::iter::once(Rectangle::new(
            [(0.0, 1), (safe_penalty as f32, 2)],
            RED.filled(),
        )))?;

        // TCP / IPv4 rescue leg (Green)
        chart.draw_series(std::iter::once(Rectangle::new(
            [(safe_penalty as f32, 2), (total_end as f32, 3)],
            GREEN.filled(),
        )))?;

        root.present()?;
    }

    encode_rgb_png(root_width, root_height, pixel_buffer)
}
*/

/*
fn generate_waterfall_chart_png(
    penalty_ms: u64,
    rescue_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    const COL_INK: RGBColor = RGBColor(15, 23, 42);
    const COL_STALL: RGBColor = RGBColor(220, 38, 38);
    const COL_STALL_BG: RGBColor = RGBColor(254, 226, 226);
    const COL_RESCUE: RGBColor = RGBColor(22, 163, 74);
    const COL_WAIT_TRACK: RGBColor = RGBColor(241, 245, 249);
    const COL_GATE: RGBColor = RGBColor(180, 83, 9);

    ensure_fonts_registered();
    let root_width = 800;
    let root_height = 250;
    let mut pixel_buffer = vec![0u8; (root_width * root_height * 3) as usize];
    let is_vi = matches!(lang, ReportLang::Vi);

    let (x_axis_desc, y_timeout_lbl, y_fallback_lbl) = if is_vi {
        (
            "Thời gian chờ & Ngưỡng chuyển dự phòng HEv3 (mili-giây / ms)",
            "IPv6 / QUIC Bị Treo",
            "TCP / IPv4 Dự phòng",
        )
    } else {
        (
            "Elapsed Wait & HEv3 Fallback Threshold (milliseconds)",
            "IPv6 / QUIC Stall",
            "TCP / IPv4 Rescue",
        )
    };

    {
        let root = BitMapBackend::with_buffer(&mut pixel_buffer, (root_width, root_height))
            .into_drawing_area();
        root.fill(&WHITE)?;

        let safe_penalty = penalty_ms.max(1);
        let safe_rescue = rescue_ms.max(8);
        let total_end = safe_penalty.saturating_add(safe_rescue);
        let max_x = ((total_end as f32) * 1.40).max((safe_penalty + 120) as f32);

        let mut chart = ChartBuilder::on(&root)
            .margin(18)
            .x_label_area_size(38)
            .y_label_area_size(148)
            .build_cartesian_2d(0f32..max_x, 0.0f32..2.4f32)?;

        chart
            .configure_mesh()
            .x_desc(x_axis_desc)
            .y_labels(0)
            .disable_y_mesh()
            .light_line_style(RGBColor(241, 245, 249))
            .bold_line_style(RGBColor(226, 232, 240))
            .draw()?;

        // Deterministic left-gutter swimlane titles centered on Upper (y=1.72) & Lower (y=0.68) lanes
        let lane_upper_style =
            TextStyle::from(("sans-serif", 12).into_font().style(FontStyle::Bold)).color(&COL_INK);
        let lane_lower_style =
            TextStyle::from(("sans-serif", 12).into_font().style(FontStyle::Bold)).color(&COL_INK);
        root.draw(&Text::new(y_fallback_lbl.to_string(), (16, 62), lane_upper_style))?;
        root.draw(&Text::new(y_timeout_lbl.to_string(), (16, 138), lane_lower_style))?;

        // Wait track + Crimson stall bar (Lower lane) + Emerald rescue bar (Upper lane)
        chart.draw_series([
            Rectangle::new(
                [(0.0, 1.32), (safe_penalty as f32, 2.12)],
                COL_WAIT_TRACK.filled(),
            ),
            Rectangle::new(
                [(0.0, 0.28), (max_x * 0.98, 1.08)],
                COL_STALL_BG.mix(0.35).filled(),
            ),
            Rectangle::new(
                [(0.0, 0.28), (safe_penalty as f32, 1.08)],
                COL_STALL.filled(),
            ),
            Rectangle::new(
                [(safe_penalty as f32, 1.32), (total_end as f32, 2.12)],
                COL_RESCUE.filled(),
            ),
        ])?;

        // Vertical HEv3 fallback gate line at `safe_penalty`
        chart.draw_series(std::iter::once(PathElement::new(
            vec![(safe_penalty as f32, 0.0), (safe_penalty as f32, 2.4)],
            COL_GATE.stroke_width(2),
        )))?;

        let style_gate =
            TextStyle::from(("sans-serif", 11).into_font().style(FontStyle::Bold)).color(&COL_GATE);
        let style_stall = TextStyle::from(("sans-serif", 12).into_font().style(FontStyle::Bold))
            .color(&COL_STALL);
        let style_rescue = TextStyle::from(("sans-serif", 12).into_font().style(FontStyle::Bold))
            .color(&COL_RESCUE);

        let gate_txt = if is_vi {
            format!("Bộ đếm HEv3 +{safe_penalty} ms")
        } else {
            format!("HEv3 Gate +{safe_penalty} ms")
        };
        let stall_txt = if is_vi {
            format!("-{safe_penalty} ms bị treo")
        } else {
            format!("-{safe_penalty} ms wasted")
        };
        let rescue_txt = if is_vi {
            format!("+{safe_rescue} ms cứu ({total_end} ms tổng)")
        } else {
            format!("+{safe_rescue} ms rescue ({total_end} ms total)")
        };

        let pen_px = (safe_penalty as f32 / max_x) * 616.0;
        let gate_dx = if 616.0 - pen_px < 150.0 { -138 } else { 6 };

        chart.draw_series(std::iter::once(
            EmptyElement::at((safe_penalty as f32, 2.36f32))
                + Text::new(gate_txt, (gate_dx, 2), style_gate),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((safe_penalty as f32, 0.68f32))
                + Text::new(stall_txt, (6, -6), style_stall),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((total_end as f32, 1.72f32))
                + Text::new(rescue_txt, (6, -6), style_rescue),
        ))?;

        root.present()?;
    }

    encode_rgb_png(root_width, root_height, pixel_buffer)
}
*/

fn generate_waterfall_chart_png(
    penalty_ms: u64,
    rescue_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    const COL_STALL: RGBColor = RGBColor(220, 38, 38);
    const COL_STALL_TRACK: RGBColor = RGBColor(254, 226, 226);
    const COL_RESCUE: RGBColor = RGBColor(22, 163, 74);
    const COL_GATE: RGBColor = RGBColor(180, 83, 9);
    const COL_AXIS_TXT: RGBColor = RGBColor(51, 65, 85);

    ensure_fonts_registered();
    let root_width = 800;
    let root_height = 250;
    let mut pixel_buffer = vec![0u8; (root_width * root_height * 3) as usize];
    let is_vi = matches!(lang, ReportLang::Vi);

    let (x_axis_desc, y_timeout_lbl, y_fallback_lbl) = if is_vi {
        (
            "Thời gian chờ kết nối & Phạt dự phòng HEv3 (mili-giây / ms)",
            "IPv6 / QUIC Bị Treo",
            "TCP / IPv4 Dự phòng",
        )
    } else {
        (
            "Connection Wait & HEv3 Fallback Penalty (milliseconds)",
            "IPv6 / QUIC Stall",
            "TCP / IPv4 Rescue",
        )
    };

    {
        let root = BitMapBackend::with_buffer(&mut pixel_buffer, (root_width, root_height))
            .into_drawing_area();
        root.fill(&WHITE)?;

        let safe_penalty = penalty_ms.max(1);
        let safe_rescue = rescue_ms.max(8);
        let total_end = safe_penalty.saturating_add(safe_rescue);
        // let max_x = ((total_end as f32) * 1.34).max((safe_penalty + 140) as f32);
        let max_x = ((total_end as f32) * 1.55).max((safe_penalty + 180) as f32);

        let mut chart = ChartBuilder::on(&root)
            .margin(20)
            .x_label_area_size(40)
            .y_label_area_size(165)
            .build_cartesian_2d(0f32..max_x, 0..3)?;

        chart
            .configure_mesh()
            .disable_y_mesh()
            .x_desc(x_axis_desc)
            .y_labels(2)
            .y_label_formatter(&|_| String::new())
            .draw()?;

        chart.draw_series([
            Rectangle::new([(0.0, 1), (max_x, 2)], COL_STALL_TRACK.filled()),
            Rectangle::new([(0.0, 1), (safe_penalty as f32, 2)], COL_STALL.filled()),
            Rectangle::new(
                [(safe_penalty as f32, 2), (total_end as f32, 3)],
                COL_RESCUE.filled(),
            ),
        ])?;

        chart.draw_series(std::iter::once(PathElement::new(
            vec![(safe_penalty as f32, 0), (safe_penalty as f32, 3)],
            COL_GATE.stroke_width(2),
        )))?;

        let stall_txt = if is_vi {
            format!("-{safe_penalty} ms bị treo")
        } else {
            format!("-{safe_penalty} ms stalled")
        };
        let rescue_txt = if is_vi {
            format!("+{safe_rescue} ms cứu ({total_end} ms tổng)")
        } else {
            format!("+{safe_rescue} ms rescue ({total_end} ms total)")
        };

        let style_stall = TextStyle::from(("sans-serif", 13).into_font().style(FontStyle::Bold))
            .color(&COL_STALL);
        let style_rescue = TextStyle::from(("sans-serif", 13).into_font().style(FontStyle::Bold))
            .color(&COL_RESCUE);
        let style_lane = TextStyle::from(("sans-serif", 13).into_font().style(FontStyle::Bold))
            .color(&COL_AXIS_TXT);

        chart.draw_series(std::iter::once(
            EmptyElement::at((safe_penalty as f32, 2i32))
                + Text::new(stall_txt, (6, 22), style_stall),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((total_end as f32, 3i32))
                + Text::new(rescue_txt, (6, 22), style_rescue),
        ))?;

        // Explicit Y-axis lane titles centered on Lane 2 (py=42) and Lane 1 (py=99)
        root.draw(&Text::new(
            y_fallback_lbl.to_string(),
            (22, 42),
            style_lane.clone(),
        ))?;
        root.draw(&Text::new(y_timeout_lbl.to_string(), (22, 99), style_lane))?;

        root.present()?;
    }

    encode_rgb_png(root_width, root_height, pixel_buffer)
}

/*
/// Renders a single-domain HEv3 Headroom Waterfall comparing a winning `0 ms`-penalty IPv6
/// QUIC H3 (Teal) or TLS 1.3 (Emerald) handshake against labeled Firefox (50ms), Safari (250ms), and Chrome (300ms) gates.
fn generate_headroom_chart_png(
    rtt_ms: u64,
    is_quic: bool,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    const COL_FF: RGBColor = RGBColor(14, 116, 144);
    const COL_SAFARI: RGBColor = RGBColor(180, 83, 9);
    const COL_CHROME: RGBColor = RGBColor(185, 28, 28);
    const COL_QUIC_WIN: RGBColor = RGBColor(14, 116, 144);
    const COL_TLS_WIN: RGBColor = RGBColor(22, 163, 74);

    ensure_fonts_registered();
    let root_width = 800;
    let root_height = 250;
    let mut pixel_buffer = vec![0u8; (root_width * root_height * 3) as usize];

    let x_axis_desc = match lang {
        ReportLang::Vi => "Độ trễ bắt tay thực tế & Ngưỡng dự phòng HEv3 (mili-giây / ms)",
        ReportLang::En => "Winning Handshake RTT & HEv3 Fallback Thresholds (milliseconds)",
    };
    let y_win_lbl = if is_quic {
        "IPv6 HTTP/3 QUIC"
    } else {
        "IPv6 TLS 1.3 (TCP)"
    };
    let y_budget_lbl = match lang {
        ReportLang::Vi => "Dải Ngưỡng HEv3",
        ReportLang::En => "HEv3 Timer Bands",
    };

    {
        let root = BitMapBackend::with_buffer(&mut pixel_buffer, (root_width, root_height))
            .into_drawing_area();
        root.fill(&WHITE)?;

        let safe_rtt = rtt_ms.max(1);
        let max_x = ((safe_rtt.max(300) as f32) * 1.24).max(380.0);

        let mut chart = ChartBuilder::on(&root)
            .margin(20)
            .x_label_area_size(40)
            .y_label_area_size(165)
            .build_cartesian_2d(0f32..max_x, 0..3)?;

        chart
            .configure_mesh()
            .x_desc(x_axis_desc)
            .y_labels(2)
            .y_label_formatter(&|y| match y {
                1 => y_win_lbl.to_string(),
                2 => y_budget_lbl.to_string(),
                _ => String::new(),
            })
            .draw()?;

        // Reference browser timer bands on Lane 2 (Chrome 300ms / Safari 250ms / Firefox 50ms)
        chart.draw_series([
            Rectangle::new([(0.0, 2), (300.0, 3)], RGBColor(254, 243, 199).filled()),
            Rectangle::new([(0.0, 2), (250.0, 3)], RGBColor(253, 230, 138).filled()),
            Rectangle::new([(0.0, 2), (50.0, 3)], RGBColor(224, 242, 254).filled()),
        ])?;

        // Winning native IPv6 handshake bar on Lane 1 (Teal for HTTP/3 QUIC, Emerald for TLS 1.3)
        let win_color = if is_quic { COL_QUIC_WIN } else { COL_TLS_WIN };
        chart.draw_series(std::iter::once(Rectangle::new(
            [(0.0, 1), (safe_rtt as f32, 2)],
            win_color.filled(),
        )))?;

        // Vertical threshold markers: Firefox 50ms (Teal), Safari 250ms (Amber), Chrome 300ms (Red)
        chart.draw_series([
            PathElement::new(vec![(50.0, 0), (50.0, 3)], COL_FF.stroke_width(1)),
            PathElement::new(vec![(250.0, 0), (250.0, 3)], COL_SAFARI.stroke_width(2)),
            PathElement::new(vec![(300.0, 0), (300.0, 3)], COL_CHROME.stroke_width(2)),
        ])?;

        // Explicit callout labels distinguishing the 50/250/300ms timer gates from the winning RTT bar
        let style_ff = TextStyle::from(("sans-serif", 12).into_font()).color(&COL_FF);
        let style_safari = TextStyle::from(("sans-serif", 12).into_font()).color(&COL_SAFARI);
        let style_chrome = TextStyle::from(("sans-serif", 12).into_font()).color(&COL_CHROME);
        let win_ref = if is_quic { &COL_QUIC_WIN } else { &COL_TLS_WIN };
        let style_win =
            TextStyle::from(("sans-serif", 13).into_font().style(FontStyle::Bold)).color(win_ref);

        let win_proto = if is_quic { "QUIC" } else { "TLS 1.3" };
        let win_txt = if rtt_ms == 0 {
            format!("<1 ms ({win_proto})")
        } else {
            format!("{safe_rtt} ms ({win_proto})")
        };

        chart.draw_series(std::iter::once(
            EmptyElement::at((50.0f32, 3i32)) + Text::new("FF 50ms".to_string(), (4, 6), style_ff),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((250.0f32, 3i32))
                + Text::new("Safari 250ms".to_string(), (-76, 6), style_safari),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((300.0f32, 3i32))
                + Text::new("Chrome 300ms".to_string(), (5, 6), style_chrome),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((safe_rtt as f32, 2i32)) + Text::new(win_txt, (6, 18), style_win),
        ))?;

        root.present()?;
    }

    encode_rgb_png(root_width, root_height, pixel_buffer)
}
*/

/// Renders a single-domain HEv3 Headroom Waterfall comparing a winning `0 ms`-penalty IPv6
/// QUIC H3 (Teal) or TLS 1.3 (Emerald) handshake against labeled Firefox (50ms), Safari (250ms), and Chrome (300ms) gates.
fn generate_headroom_chart_png(
    rtt_ms: u64,
    is_quic: bool,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    const COL_FF: RGBColor = RGBColor(14, 116, 144);
    const COL_SAFARI: RGBColor = RGBColor(180, 83, 9);
    const COL_CHROME: RGBColor = RGBColor(185, 28, 28);
    const COL_QUIC_WIN: RGBColor = RGBColor(14, 116, 144);
    const COL_TLS_WIN: RGBColor = RGBColor(22, 163, 74);
    const COL_AXIS_TXT: RGBColor = RGBColor(51, 65, 85);

    ensure_fonts_registered();
    let root_width = 800;
    let root_height = 250;
    let mut pixel_buffer = vec![0u8; (root_width * root_height * 3) as usize];

    let x_axis_desc = match lang {
        ReportLang::Vi => "Độ trễ bắt tay thực tế & Ngưỡng dự phòng HEv3 (mili-giây / ms)",
        ReportLang::En => "Winning Handshake RTT & HEv3 Fallback Thresholds (milliseconds)",
    };
    let y_win_lbl = if is_quic {
        "IPv6 HTTP/3 QUIC"
    } else {
        "IPv6 TLS 1.3 (TCP)"
    };
    let y_budget_lbl = match lang {
        ReportLang::Vi => "Dải Ngưỡng HEv3",
        ReportLang::En => "HEv3 Timer Bands",
    };

    {
        let root = BitMapBackend::with_buffer(&mut pixel_buffer, (root_width, root_height))
            .into_drawing_area();
        root.fill(&WHITE)?;

        let safe_rtt = rtt_ms.max(1);
        // Bumping 'max_x' from 1.28 to ((safe_rtt.max(300) as f32) * 1.35).max(410.0)
        // gives "827 ms (TLS 1.3)" extra right margin
        let max_x = ((safe_rtt.max(300) as f32) * 1.35).max(410.0);

        let mut chart = ChartBuilder::on(&root)
            .margin(20)
            .x_label_area_size(40)
            .y_label_area_size(165)
            .build_cartesian_2d(0f32..max_x, 0..3)?;

        chart
            .configure_mesh()
            .disable_y_mesh()
            .x_desc(x_axis_desc)
            .y_labels(2)
            .y_label_formatter(&|_| String::new())
            .draw()?;

        chart.draw_series([
            Rectangle::new([(0.0, 2), (300.0, 3)], RGBColor(254, 243, 199).filled()),
            Rectangle::new([(0.0, 2), (250.0, 3)], RGBColor(253, 230, 138).filled()),
            Rectangle::new([(0.0, 2), (50.0, 3)], RGBColor(224, 242, 254).filled()),
        ])?;

        let win_color = if is_quic { COL_QUIC_WIN } else { COL_TLS_WIN };
        chart.draw_series(std::iter::once(Rectangle::new(
            [(0.0, 1), (safe_rtt as f32, 2)],
            win_color.filled(),
        )))?;

        chart.draw_series([
            PathElement::new(vec![(50.0, 0), (50.0, 3)], COL_FF.stroke_width(1)),
            PathElement::new(vec![(250.0, 0), (250.0, 3)], COL_SAFARI.stroke_width(2)),
            PathElement::new(vec![(300.0, 0), (300.0, 3)], COL_CHROME.stroke_width(2)),
        ])?;

        let style_ff = TextStyle::from(("sans-serif", 11).into_font()).color(&COL_FF);
        let style_safari = TextStyle::from(("sans-serif", 11).into_font()).color(&COL_SAFARI);
        let style_chrome = TextStyle::from(("sans-serif", 11).into_font()).color(&COL_CHROME);
        let win_ref = if is_quic { &COL_QUIC_WIN } else { &COL_TLS_WIN };
        let style_win =
            TextStyle::from(("sans-serif", 13).into_font().style(FontStyle::Bold)).color(win_ref);
        let style_lane = TextStyle::from(("sans-serif", 13).into_font().style(FontStyle::Bold))
            .color(&COL_AXIS_TXT);

        let win_proto = if is_quic { "QUIC" } else { "TLS 1.3" };
        let win_txt = if rtt_ms == 0 {
            format!("<1 ms ({win_proto})")
        } else {
            format!("{safe_rtt} ms ({win_proto})")
        };

        // Disjoint 3-tier vertical offsets (dy = 4, 22, 39 inside 57px Lane 2) prevent label
        // collisions at any RTT scale (e.g. 827ms on tweedegolf.nl or 2500ms long-haul).
        let safari_dx = if max_x <= 620.0 { -72 } else { 4 };
        chart.draw_series(std::iter::once(
            EmptyElement::at((50.0f32, 3i32)) + Text::new("FF 50ms".to_string(), (4, 4), style_ff),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((250.0f32, 3i32))
                + Text::new("Safari 250ms".to_string(), (safari_dx, 22), style_safari),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((300.0f32, 3i32))
                + Text::new("Chrome 300ms".to_string(), (5, 39), style_chrome),
        ))?;
        chart.draw_series(std::iter::once(
            EmptyElement::at((safe_rtt as f32, 2i32)) + Text::new(win_txt, (6, 20), style_win),
        ))?;

        root.draw(&Text::new(
            y_budget_lbl.to_string(),
            (22, 42),
            style_lane.clone(),
        ))?;
        root.draw(&Text::new(y_win_lbl.to_string(), (22, 99), style_lane))?;

        root.present()?;
    }

    encode_rgb_png(root_width, root_height, pixel_buffer)
}

/*
/// Helper to translate English "WARN: ..." clauses into pure Vietnamese in 'localize_record'
fn translate_warn_clauses_vi(raw_status: &str) -> String {
    let body = raw_status
        .trim()
        .strip_prefix("WARN: ")
        .unwrap_or(raw_status)
        .trim_end_matches('.');
    body.split("; ")
        .map(|clause| {
            let c = clause.trim();
            if let Some(rest) = c.strip_prefix("Unstable IPv6 transport (") {
                let inner = rest
                    .trim_end_matches(')')
                    .replace("loss ", "mất gói ")
                    .replace("jitter ", "rung pha ");
                format!("Đường truyền IPv6 dao động ({inner})")
            } else if c.starts_with("Wasted First-Visit H3 RTT") {
                "Lãng phí 1 RTT HTTP/3 lần đầu (cần công bố DNS HTTPS alpn=\"h3\")".to_string()
            } else if let Some(rest) = c.strip_prefix("IPv6 QUIC RTT (") {
                let clean = rest
                    .replace(") exceeded ", " vượt bộ đếm ")
                    .replace(
                        " stagger (1 backup socket cancelled)",
                        " (hủy 1 kết nối dự phòng)",
                    )
                    .replace(
                        "; UDP/443 verified open in Gate 6)",
                        "; UDP/443 xác thực mở ở Cổng 6)",
                    );
                format!("Độ trễ IPv6 QUIC ({clean}")
            } else if let Some(rest) = c.strip_prefix("DNS HTTPS (Type 65) resolution skew (") {
                let ms = rest.split_whitespace().next().unwrap_or("+25ms");
                format!("Độ trễ phản hồi DNS HTTPS (Type 65) {ms} (> 25 ms ngưỡng chờ HEv3-06)")
            } else if c.starts_with("DNS HTTPS (Type 65) query timed out") {
                "Truy vấn DNS HTTPS (Type 65) quá hạn (treo 25 ms trước khi mở socket)".to_string()
            } else if let Some(rest) = c.strip_prefix("AAAA lagged A by ") {
                let ms = rest.split_whitespace().next().unwrap_or("25ms");
                format!("Truy vấn AAAA trễ hơn A {ms} (> 25 ms ngưỡng chờ HEv3-06)")
            } else if c.starts_with("DNS HTTPS advertises h3, but UDP/443 actively rejected QUIC") {
                c.replace(
                    "DNS HTTPS advertises h3, but UDP/443 actively rejected QUIC (TCP rescued in ",
                    "DNS HTTPS quảng bá h3 nhưng UDP/443 từ chối QUIC (TCP cứu trong ",
                )
            } else {
                c.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}
*/

/// Helper to translate English "WARN: ..." clauses into pure Vietnamese in 'localize_record'
fn translate_warn_clauses_vi(raw_status: &str) -> String {
    let body = raw_status
        .trim()
        .strip_prefix("WARN: ")
        .unwrap_or(raw_status)
        .trim_end_matches('.');
    body.split("; ")
        .map(|clause| {
            let c = clause.trim();
            if let Some(rest) = c.strip_prefix("Unstable IPv6 transport (") {
                let inner = rest
                    .trim_end_matches(')')
                    .replace("loss ", "mất gói ")
                    .replace("jitter ", "rung pha ");
                format!("Đường truyền IPv6 dao động ({inner})")
            } else if c.starts_with("Wasted First-Visit H3 RTT") {
                "Lãng phí 1 RTT HTTP/3 lần đầu (cần công bố DNS HTTPS alpn=\"h3\")".to_string()
            } else if let Some(rest) = c.strip_prefix("IPv6 QUIC RTT (") {
                let clean = rest
                    .replace(") exceeded ", " vượt bộ đếm ")
                    .replace(
                        " stagger (1 backup socket cancelled)",
                        " (hủy 1 kết nối dự phòng)",
                    )
                    .replace(
                        "; UDP/443 verified open in Gate 6)",
                        "; UDP/443 xác thực mở ở Cổng 6)",
                    )
                    .replace("; UDP/443 verified open)", "; UDP/443 xác thực mở)");
                format!("Độ trễ IPv6 QUIC {clean}")
            } else if let Some(rest) = c.strip_prefix("DNS HTTPS (Type 65) resolution skew (") {
                let ms = rest.split_whitespace().next().unwrap_or("+25ms");
                format!("Độ trễ phản hồi DNS HTTPS (Type 65) {ms} (> 25 ms ngưỡng chờ HEv3-06)")
            } else if c.starts_with("DNS HTTPS (Type 65) query timed out") {
                "Truy vấn DNS HTTPS (Type 65) quá hạn (treo 25 ms trước khi mở socket)".to_string()
            } else if let Some(rest) = c.strip_prefix("AAAA lagged A by ") {
                let ms = rest.split_whitespace().next().unwrap_or("25ms");
                format!("Truy vấn AAAA trễ hơn A {ms} (> 25 ms ngưỡng chờ HEv3-06)")
            } else if c.starts_with("DNS HTTPS advertises h3, but UDP/443 actively rejected QUIC") {
                c.replace(
                    "DNS HTTPS advertises h3, but UDP/443 actively rejected QUIC (TCP rescued in ",
                    "DNS HTTPS quảng bá h3 nhưng UDP/443 từ chối QUIC (TCP cứu trong ",
                )
            } else if c.starts_with("Malformed DNS HTTPS record") {
                "Bản ghi DNS HTTPS sai chuẩn RFC 9460 §2.4.3 (no-default-alpn thiếu tham số alpn)".to_string()
            } else if c.starts_with("Partial ECH on DNS HTTPS") {
                "Cấu hình ECH không đồng bộ trên DNS HTTPS (trình duyệt bỏ qua các bản ghi dự phòng không có ECH)".to_string()
            } else if let Some(port) = c.strip_prefix("DNS HTTPS redirects ServiceMode traffic to non-default port ") {
                format!("DNS HTTPS chuyển hướng lưu lượng sang cổng phi chuẩn {port}")
            } else if c.starts_with("Asymmetric HTTPS ipv4hint without ipv6hint") {
                "Bản ghi HTTPS chỉ có ipv4hint (thiếu ipv6hint), làm HEv3 thiên lệch về IPv4".to_string()
            } else if c.starts_with("Stale/divergent HTTPS ipv6hint") {
                "Địa chỉ ipv6hint trong DNS HTTPS lệch với bản ghi AAAA thực tế (nguy cơ lỗ đen)".to_string()
            } else if c == "Parent TLD lacks IPv6 AAAA Glue" {
                "Thiếu bản ghi Glue IPv6 tại TLD cấp cao".to_string()
            } else if c == "Authoritative NS lacks AAAA" {
                "Máy chủ tên miền thẩm quyền (NS) thiếu AAAA".to_string()
            } else if c == "Mail MX lacks AAAA" {
                "Máy chủ thư điện tử (MX) thiếu AAAA".to_string()
            } else {
                c.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn localize_record<'a>(
    record: &'a AuditReport,
    lang: ReportLang,
    waterfall_file: Option<String>,
    waterfall_kind: Option<&'static str>,
) -> TypstAuditRecord<'a> {
    let penalty_ms = record.fallback_penalty_ms.unwrap_or(0);
    let rtt_opt = effective_probe_rtt_ms(record);
    let is_he_penalty = has_happy_eyeballs_penalty(record);
    let mx_na = record_mx_not_applicable(record);
    let effective_mx_ok = record.mx_ipv6_ready || mx_na;
    let status = record.vulnerability_status.as_str();
    let (route_summary, route_state) = format_route_for_pdf(record, lang);

    // 1. Gate 1 Failure: Domain lacks native Web AAAA record (or only NAT64 was synthesized)
    if !record.web_ipv6_ready {
        let is_nat64 = status.contains("NAT64");
        let (badge, diag, base_rem, lat) = match (is_nat64, lang) {
            (true, ReportLang::Vi) => (
                "NGHIÊM TRỌNG: CHỈ NAT64 (IPV4)".to_string(),
                format!(
                    "Tên miền {} không có bản ghi AAAA IPv6 gốc — chỉ phát hiện địa chỉ biên dịch DNS64/NAT64 (64:ff9b::/96) trỏ về máy chủ IPv4 cũ.",
                    record.domain
                ),
                "Cấp phát địa chỉ Global Unicast IPv6 thực trên cân bằng tải/CDN biên và công bố bản ghi AAAA gốc thay vì phụ thuộc cổng biên dịch NAT64 của nhà mạng.".to_string(),
                "Chỉ NAT64 (Không AAAA gốc)".to_string(),
            ),
            (true, ReportLang::En) => (
                "CRITICAL: NAT64-ONLY (NO AAAA)".to_string(),
                format!(
                    "Domain {} publishes no native AAAA record—only DNS64/NAT64-synthesized IPv4 translation (64:ff9b::/96) was observed.",
                    record.domain
                ),
                "Provision native Global Unicast IPv6 VIPs on your edge load balancer or CDN and publish authoritative AAAA records.".to_string(),
                "NAT64-Only (No Native AAAA)".to_string(),
            ),
            (false, ReportLang::Vi) => (
                "NGHIÊM TRỌNG: CHỈ IPV4".to_string(),
                format!(
                    "Tên miền {} chưa công bố bản ghi định tuyến AAAA. Website sẽ mất kết nối hoàn toàn trên các mạng di động và FTTH thuần IPv6 theo lộ trình 2026–2030.",
                    record.domain
                ),
                "Cấp phát địa chỉ IPv6 tĩnh trên cân bằng tải/CDN biên, công bố bản ghi DNS AAAA và kiểm thử bắt tay TLS 1.3 trên cả TCP/443 lẫn UDP/443.".to_string(),
                "Không có AAAA".to_string(),
            ),
            (false, ReportLang::En) => (
                "CRITICAL: IPV4-ONLY".to_string(),
                format!(
                    "Domain {} publishes no AAAA routing record. The web service drops completely offline on IPv6-only mobile and broadband networks.",
                    record.domain
                ),
                "Provision dual-stack IPv6 VIPs on your edge load balancer or CDN, publish DNS AAAA records, and verify TLS 1.3 over TCP/443 and UDP/443.".to_string(),
                "No AAAA Route".to_string(),
            ),
        };
        let rem = append_pqc_remediation_hint(record, base_rem, lang);
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: record.web_ipv6_reachable,
            l7_state: "fail",
            mx_ipv6_ready: effective_mx_ok,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: record.fallback_penalty_ms,
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "crit",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
            waterfall_kind,
        };
    }

    // 2. Honest Vantage-Point Guard: Target has AAAA, but auditor host lacks IPv6 egress
    if is_vantage_ipv4_only(record) {
        let mut gaps_vi = Vec::new();
        if !effective_mx_ok {
            gaps_vi.push("MX thiếu AAAA");
        }
        if !record.ns_ipv6_ready {
            gaps_vi.push("NS thiếu AAAA");
        }
        if !record.strict_glue_ready {
            gaps_vi.push("thiếu Glue TLD");
        }
        let gap_note_vi = if gaps_vi.is_empty() {
            "Tất cả cổng DNS IPv6 áp dụng (AAAA, MX/NS, Glue TLD) đều đạt chuẩn".to_string()
        } else {
            format!(
                "Có bản ghi Web AAAA nhưng phát hiện thiếu sót DNS ({})",
                gaps_vi.join("; ")
            )
        };

        let (badge, diag, rem, lat) = match lang {
            ReportLang::Vi => (
                "MÁY TRẠM IPV4-ONLY".to_string(),
                format!(
                    "{gap_note_vi}. Tuy nhiên kết nối mạng hiện tại của máy trạm kiểm toán chưa có định tuyến IPv6 ra ngoài — tạm bỏ qua phép đo chủ động Lớp 7 TLS/QUIC."
                ),
                "Chạy lại phiên kiểm toán từ mạng Dual-Stack hoặc máy chủ tại HostingViet (Hà Nội) để xác thực đầy đủ độ trễ đua giao thức Lớp 7 HTTP/3 QUIC và Cổng 4.".to_string(),
                "Bỏ qua L7 (IPv4-Only)".to_string(),
            ),
            ReportLang::En => (
                "HOST IPV4-ONLY".to_string(),
                status.to_string(),
                "Re-run this audit from a Dual-Stack network or HostingViet (Hanoi) node to actively verify Layer-7 HTTP/3 QUIC handshakes and Gate-4 micro-burst stability.".to_string(),
                "L7 Skipped (IPv4-Only)".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: false,
            l7_state: "skipped",
            mx_ipv6_ready: effective_mx_ok,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: None,
            fallback_penalty_ms: None,
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file: None,
            waterfall_kind: None,
        };
    }

    // 3. Fatal Layer-7 Failure: H3 no-default-alpn Lockout, Blackhole Timeout, ECH Lockout, or Reject
    if !record.web_ipv6_reachable {
        if status.contains("no-default-alpn") {
            let lockout_stall = penalty_ms.max(250);
            let (badge, diag, rem, lat) = match lang {
                ReportLang::Vi => (
                    "KHÓA CỨNG NO-DEFAULT-ALPN".to_string(),
                    format!(
                        "Bản ghi DNS HTTPS của {} đặt `alpn=\"h3\"` kèm cờ `no-default-alpn` (RFC 9460 §7.1.2) trong khi cổng UDP/443 QUIC bị chặn — trình duyệt bị cấm rơi về TCP gây mất kết nối hoàn toàn (và treo thêm +2000 ms chờ tổng hợp NAT64 trên mạng 5G thuần IPv6).",
                        record.domain
                    ),
                    "Mở ngay lưu lượng inbound UDP/443 (QUIC HTTP/3) trên tường lửa biên/WAF, hoặc gỡ cờ `no-default-alpn` / bổ sung `h2` vào `alpn=\"h3,h2\"` trong bản ghi DNS HTTPS.".to_string(),
                    format!("Khóa cứng H3 (+{lockout_stall} ms)"),
                ),
                ReportLang::En => (
                    "H3 NO-DEFAULT-ALPN LOCKOUT".to_string(),
                    status.to_string(),
                    "Open inbound UDP/443 (HTTP/3 QUIC) on edge firewalls/WAFs immediately, or remove `no-default-alpn` / include `h2` in `alpn=\"h3,h2\"` within your DNS HTTPS record.".to_string(),
                    format!("H3 Lockout (+{lockout_stall} ms)"),
                ),
            };
            return TypstAuditRecord {
                domain: &record.domain,
                web_ipv6_ready: record.web_ipv6_ready,
                web_ipv6_reachable: false,
                l7_state: "fail",
                mx_ipv6_ready: effective_mx_ok,
                ns_ipv6_ready: record.ns_ipv6_ready,
                strict_glue_ready: record.strict_glue_ready,
                probe_rtt_ms: record.probe_rtt_ms,
                fallback_penalty_ms: record.fallback_penalty_ms,
                hev3_verdict: record.hev3_verdict,
                route_summary,
                route_state,
                vulnerability_status: status,
                severity: "crit",
                badge_label: badge,
                localized_diagnosis: diag,
                localized_remediation: rem,
                latency_summary: lat,
                waterfall_file,
                waterfall_kind,
            };
        }

        let is_blackhole = matches!(record.hev3_verdict, Some(Hev3Verdict::BlackholeTimeout))
            || penalty_ms >= 4500;
        let stall = if is_blackhole {
            penalty_ms.max(5000)
        } else {
            penalty_ms.max(1)
        };

        let (badge, diag, rem, lat) = match (is_blackhole, lang) {
            (true, ReportLang::Vi) => (
                format!("LỖ ĐEN IPV6 (+{stall} ms)"),
                format!(
                    "Phát hiện lỗ đen định tuyến IPv6: có bản ghi AAAA nhưng tường lửa/WAF làm rơi toàn bộ kết nối Lớp 7 suốt {stall} ms trước khi rơi về IPv4 (trên mạng di động 5G thuần IPv6 dùng NAT64, lỗi này gây treo thêm tối thiểu +2000 ms theo chuẩn IETF HEv3-06 §8)."
                ),
                "Mở lưu lượng IPv6 inbound trên cổng UDP/443 (QUIC HTTP/3), TCP/443 và ICMPv6 Type 2 (PMTUD) tại tường lửa biên/WAF; hoặc tạm gỡ bản ghi AAAA cho tới khi thông tuyến.".to_string(),
                format!("+{stall} ms (Lỗ đen)"),
            ),
            (true, ReportLang::En) => (
                format!("IPV6 BLACKHOLE (+{stall} ms)"),
                format!(
                    "Complete IPv6 Layer-7 blackhole: AAAA is advertised, but packets drop silently up to the {stall} ms ceiling before IPv4 fallback (adds >= +2000 ms Last Resort Local Synthesis Delay before NAT64 rescue on 5G IPv6-only networks per IETF HEv3-06 §8)."
                ),
                "Permit inbound IPv6 UDP/443 (HTTP/3 QUIC), TCP/443, and ICMPv6 Type 2 (PMTUD) across edge firewalls/WAFs, or withdraw the broken AAAA record.".to_string(),
                format!("+{stall} ms (Blackhole)"),
            ),
            (false, ReportLang::Vi) => (
                format!("TỪ CHỐI LỚP 7 ({stall} ms)"),
                format!(
                    "Có bản ghi AAAA nhưng máy chủ hoặc tường lửa chủ động từ chối bắt tay IPv6 TLS/QUIC sau {stall} ms."
                ),
                "Kiểm tra listener IPv6 `[::]:443` trên Nginx/Caddy/ALB, chứng chỉ TLS SNI và chính sách ACL tường lửa IPv6.".to_string(),
                format!("Từ chối L7 ({stall} ms)"),
            ),
            (false, ReportLang::En) => (
                format!("L7 REJECTED ({stall} ms)"),
                format!(
                    "Target publishes AAAA, but edge firewall or origin actively rejected IPv6 TLS/QUIC in {stall} ms ({status})."
                ),
                "Verify `[::]:443` listeners on your reverse proxy/load balancer, TLS SNI certificates, and IPv6 firewall ACLs.".to_string(),
                format!("L7 Rejected ({stall} ms)"),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: false,
            l7_state: "fail",
            mx_ipv6_ready: effective_mx_ok,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: record.fallback_penalty_ms,
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "crit",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
            waterfall_kind,
        };
    }

    // 4. Gate 3 QUIC Trap / Alt-Svc QUIC Trap (`fallback_penalty_ms > 0`)
    if is_he_penalty {
        let stall = penalty_ms.max(1);
        let is_alt_svc = matches!(record.hev3_verdict, Some(Hev3Verdict::AltSvcQuicTrap));

        let lat = match (is_alt_svc, rtt_opt, lang) {
            (true, Some(tcp_ms), ReportLang::Vi) => {
                format!("+{stall} ms lặp lại ({tcp_ms} ms TCP)")
            }
            (true, Some(tcp_ms), ReportLang::En) => {
                format!("+{stall} ms repeat ({tcp_ms} ms TCP)")
            }
            (false, Some(tot_ms), ReportLang::Vi) => {
                format!("+{stall} ms phạt ({tot_ms} ms tổng)")
            }
            (false, Some(tot_ms), ReportLang::En) => {
                format!("+{stall} ms stall ({tot_ms} ms total)")
            }
            (_, None, ReportLang::Vi) => format!("+{stall} ms (Phạt HEv3)"),
            (_, None, ReportLang::En) => format!("+{stall} ms (HEv3 Stall)"),
        };

        let (badge, diag, base_rem) = match (is_alt_svc, lang) {
            (true, ReportLang::Vi) => (
                format!("BẪY ALT-SVC QUIC (+{stall} ms)"),
                format!(
                    "Máy chủ quảng bá header HTTP `Alt-Svc: h3` nhưng tường lửa chặn ngầm cổng UDP/443 — khiến các lượt truy cập lặp lại bị treo +{stall} ms trước khi rơi về TCP."
                ),
                "Mở cổng inbound IPv6 UDP/443 tại tường lửa biên/WAF để thông tuyến HTTP/3 QUIC, hoặc tắt phát quảng bá `Alt-Svc: h3` trên web server.".to_string(),
            ),
            (true, ReportLang::En) => (
                format!("ALT-SVC QUIC TRAP (+{stall} ms)"),
                format!(
                    "Origin advertises HTTP `Alt-Svc: h3` while UDP/443 drops QUIC packets—stalling repeat browser visits by +{stall} ms before TCP fallback."
                ),
                "Open inbound IPv6 UDP/443 on edge firewalls/WAFs so HTTP/3 completes, or remove the broken `Alt-Svc: h3` response header.".to_string(),
            ),
            (false, ReportLang::Vi) => (
                format!("BẪY QUIC (+{stall} ms PHẠT)"),
                format!(
                    "Phát hiện Bẫy QUIC (QUIC Trap): bản ghi DNS HTTPS quảng bá `h3` nhưng gói tin UDP/443 bị rơi ngầm, làm trình duyệt bị treo +{stall} ms trước khi TCP dự phòng cứu kết nối."
                ),
                "Mở lưu lượng UDP/443 (QUIC) và ICMPv6 PMTUD trên tường lửa biên/load balancer, hoặc gỡ `alpn=\"h3\"` khỏi DNS HTTPS cho tới khi UDP/443 hoạt động.".to_string(),
            ),
            (false, ReportLang::En) => (
                format!("QUIC TRAP (+{stall} ms STALL)"),
                format!(
                    "QUIC Trap detected: DNS HTTPS advertises `alpn=\"h3\"` while UDP/443 silently drops packets, adding +{stall} ms of wasted Happy Eyeballs stall before TCP fallback."
                ),
                "Allow inbound UDP/443 and ICMPv6 PMTUD across edge firewalls/load balancers, or remove `alpn=\"h3\"` from DNS HTTPS until QUIC is operational.".to_string(),
            ),
        };
        let rem = append_pqc_remediation_hint(record, base_rem, lang);

        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: effective_mx_ok,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: Some(stall),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
            waterfall_kind,
        };
    }

    // Zero-stall reachable paths (`fallback_penalty_ms == 0`)
    let clean_lat = format_zero_penalty_latency(rtt_opt, lang);
    let rtt_lbl = match rtt_opt {
        Some(0) => "< 1".to_string(),
        Some(ms) => ms.to_string(),
        None => "0".to_string(),
    };

    // 5. Missing Parent TLD Glue
    if !record.strict_glue_ready && (status.contains("Glue") || status.starts_with("CRITICAL")) {
        let (badge, diag, base_rem) = match lang {
            ReportLang::Vi => (
                "CẢNH BÁO: THIẾU GLUE TLD".to_string(),
                "Web IPv6 phản hồi tốt (0 ms phạt), nhưng thiếu bản ghi Glue IPv6 cho Nameserver tại máy chủ tên miền cấp cao (VNNIC / TLD) — không phân giải được trên resolver thuần IPv6.".to_string(),
                "Đăng ký bản ghi Glue IPv6 (AAAA cho ns1/ns2...) tại nhà đăng ký tên miền để đồng bộ lên registry cấp cao (.vn / gTLD).".to_string(),
            ),
            ReportLang::En => (
                "WARN: MISSING TLD GLUE".to_string(),
                "Web IPv6 responds cleanly (0 ms penalty), but the parent TLD registry lacks IPv6 Glue records—breaking strict IPv6-only recursive resolution.".to_string(),
                "Register IPv6 Glue (AAAA host objects) for your authoritative nameservers at your domain registrar.".to_string(),
            ),
        };
        let rem = append_pqc_remediation_hint(record, base_rem, lang);
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: effective_mx_ok,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: false,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file,
            waterfall_kind,
        };
    }

    // 6. Missing MX IPv6 (suppressed when domain has zero MX or RFC 7505 Null MX)
    if !effective_mx_ok {
        let (badge, diag, base_rem) = match lang {
            ReportLang::Vi => (
                "CẢNH BÁO: THIẾU MX IPV6".to_string(),
                "Web IPv6 hoạt động ổn định (0 ms phạt), nhưng các máy chủ thư điện tử (Mail Exchange - MX) chưa hỗ trợ định tuyến AAAA IPv6.".to_string(),
                "Bổ sung bản ghi AAAA cho các hostname máy chủ MX và mở cổng SMTP/TLS qua IPv6 để nhận thư từ các hệ thống thuần IPv6.".to_string(),
            ),
            ReportLang::En => (
                "WARN: MISSING MX IPV6".to_string(),
                "Web IPv6 is healthy (0 ms penalty), but corporate Mail Exchange (MX) hosts lack IPv6 AAAA records.".to_string(),
                "Publish AAAA records for your MX mail hosts and enable dual-stack SMTP/TLS listeners.".to_string(),
            ),
        };
        let rem = append_pqc_remediation_hint(record, base_rem, lang);
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: false,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file,
            waterfall_kind,
        };
    }

    // 7. Route Locality (HKG/SIN CDN Edge or Off-Shore .vn) & Transport / Type-65 Warnings
    let status_is_non_mx_warn =
        status.starts_with("WARN:") && !(mx_na && status == "WARN: Mail MX lacks AAAA.");
    if status_is_non_mx_warn || route_state == "warn" {
        let is_route_warn = route_state == "warn";
        let (badge, diag, base_rem) = match (is_route_warn, lang) {
            (true, ReportLang::Vi) => (
                "CẢNH BÁO: LUỒNG QUA BIÊN QUỐC TẾ".to_string(),
                format!(
                    "Kết nối IPv6 thành công ({rtt_lbl} ms RTT, 0 ms phạt), nhưng lưu lượng đang đi qua trạm biên CDN hoặc máy chủ ngoài lãnh thổ Việt Nam ({route_summary}) — lưu ý rủi ro sự cố cáp quang biển và rà soát luồng trung chuyển dữ liệu qua biên giới theo Luật BVDLCN (PDPL)."
                ),
                "Quảng bá dải IPv6 qua trạm trung chuyển quốc gia VNIX / IDC nội địa (HAN/SGN) hoặc bật PoP CDN tại Việt Nam cho cả IPv4 lẫn IPv6.".to_string(),
            ),
            (true, ReportLang::En) => (
                "WARN: CROSS-BORDER / HAIRPIN ROUTE".to_string(),
                format!(
                    "IPv6 connection succeeded ({rtt_lbl} ms RTT, 0 ms penalty), but traffic transits an overseas CDN edge or off-shore host ({route_summary})—review submarine cable exposure and cross-border data-flow obligations under Vietnam's PDPL."
                ),
                "Peer IPv6 prefixes domestically at VNIX / Vietnam IDCs (HAN/SGN) or enable domestic Vietnam CDN edge PoPs on both IPv4 and IPv6.".to_string(),
            ),
            /*
            (false, ReportLang::Vi) => (
                "CẢNH BÁO: TỐI ƯU H3 / DNS".to_string(),
                format!(
                    "Kết nối IPv6 thành công ({rtt_lbl} ms RTT, 0 ms phạt), nhưng phát hiện điểm cần tối ưu HEv3 / DNS HTTPS (Type 65): {status}"
                ),
                "Công bố bản ghi DNS HTTPS (Type 65) với alpn=\"h3\" + ipv6hint đồng bộ, mở UDP/443 nếu quảng bá h3 và tối ưu định tuyến BGP nội địa (VNIX).".to_string(),
            ),
            */
            (false, ReportLang::Vi) => {
                let vi_clauses = translate_warn_clauses_vi(status);
                let pure_transport_jitter = status.contains("Unstable IPv6 transport")
                    && !status.contains("HTTPS")
                    && !status.contains("H3")
                    && !status.contains("stagger");
                if pure_transport_jitter {
                    (
                        "CẢNH BÁO: DAO ĐỘNG ĐƯỜNG TRUYỀN".to_string(),
                        format!(
                            "Kết nối IPv6 thành công ({rtt_lbl} ms RTT, 0 ms phạt), nhưng phát hiện biến động chất lượng truyền tải Lớp 7: {vi_clauses}."
                        ),
                        "Kiểm tra chất lượng định tuyến BGP IPv6 quốc tế, bộ đệm hàng đợi (bufferbloat) hoặc giới hạn tốc độ UDP/QUIC trên tường lửa biên.".to_string(),
                    )
                } else {
                    (
                        "CẢNH BÁO: TỐI ƯU H3 / DNS".to_string(),
                        format!(
                            "Kết nối IPv6 thành công ({rtt_lbl} ms RTT, 0 ms phạt), nhưng phát hiện điểm cần tối ưu HEv3 / DNS HTTPS (Type 65): {vi_clauses}."
                        ),
                        "Công bố bản ghi DNS HTTPS (Type 65) với alpn=\"h3\" + ipv6hint đồng bộ, mở UDP/443 nếu quảng bá h3 và tối ưu định tuyến BGP nội địa (VNIX).".to_string(),
                    )
                }
            },
            (false, ReportLang::En) => (
                "WARN: H3 / DNS HYGIENE".to_string(),
                status.to_string(),
                "Publish an RFC 9460 DNS HTTPS (Type 65) record with alpn=\"h3\" and symmetric ipv6hint, verify UDP/443 reachability, and optimize domestic VNIX peering.".to_string(),
            ),
        };
        let rem = append_pqc_remediation_hint(record, base_rem, lang);
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: effective_mx_ok,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file,
            waterfall_kind,
        };
    }

    // 8. Fully Compliant 2030 Mandate (`OptimalQuic` or `CleanTcp` with all applicable gates green)
    let proto_vi = if matches!(record.hev3_verdict, Some(Hev3Verdict::OptimalQuic)) {
        "IPv6 HTTP/3 QUIC"
    } else {
        "IPv6 HTTPS/TLS 1.3"
    };
    let proto_en = if matches!(record.hev3_verdict, Some(Hev3Verdict::OptimalQuic)) {
        "Native IPv6 HTTP/3 QUIC"
    } else {
        "Native IPv6 HTTPS/TLS 1.3"
    };

    let (badge, diag, base_rem) = match lang {
        ReportLang::Vi => (
            "ĐẠT CHUẨN LỘ TRÌNH 2030".to_string(),
            format!(
                "Hạ tầng tuân thủ lộ trình IPv6 Việt Nam 2026–2030 trên các hạng mục áp dụng (AAAA, MX/NS và Glue TLD). Bắt tay {proto_vi} hoàn tất trong {rtt_lbl} ms (0 ms độ trễ phạt)."
            ),
            "Duy trì giám sát định kỳ tự động gia hạn chứng chỉ TLS (<100 ngày theo chuẩn CA/B 2027), quy tắc tường lửa UDP/443 (HTTP/3) và bản ghi Glue tại nhà đăng ký tên miền.".to_string(),
        ),
        ReportLang::En => (
            "2030 MANDATE COMPLIANT".to_string(),
            format!(
                "Infrastructure satisfies Vietnam's 2026–2030 IPv6 Mandate across all applicable gates (AAAA, MX/NS, and TLD Glue). {proto_en} completed in {rtt_lbl} ms (0 ms penalty)."
            ),
            "Maintain automated TLS certificate renewal (<100-day CA/B 2027 lifecycle), UDP/443 HTTP/3 firewall rules, and registrar TLD Glue records.".to_string(),
        ),
    };
    let rem = append_pqc_remediation_hint(record, base_rem, lang);

    TypstAuditRecord {
        domain: &record.domain,
        web_ipv6_ready: record.web_ipv6_ready,
        web_ipv6_reachable: true,
        l7_state: "pass",
        mx_ipv6_ready: effective_mx_ok,
        ns_ipv6_ready: record.ns_ipv6_ready,
        strict_glue_ready: record.strict_glue_ready,
        probe_rtt_ms: rtt_opt,
        fallback_penalty_ms: Some(0),
        hev3_verdict: record.hev3_verdict,
        route_summary,
        route_state,
        vulnerability_status: status,
        severity: "pass",
        badge_label: badge,
        localized_diagnosis: diag,
        localized_remediation: rem,
        latency_summary: clean_lat,
        waterfall_file,
        waterfall_kind,
    }
}

/// Compiles the Typst dossier in memory using the default language (`ReportLang::Vi`).
pub fn render_pdf_bytes(dossier: &[AuditReport]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    render_pdf_bytes_with_lang(dossier, ReportLang::default())
}

fn sanitize_pdf_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for (idx, ch) in raw.chars().filter(|c| !c.is_control()).enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

/// Renders `glue_display` inside `TypstEnrichedRecord` using standard `N/A (.vn)` terminology.
fn format_glue_override_for_pdf(record: &AuditReport, lang: ReportLang) -> Option<String> {
    let host = record
        .domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.ends_with(".vn") {
        return None;
    }
    let is_vi = matches!(lang, ReportLang::Vi);
    if host.contains(':') || host.parse::<std::net::Ipv4Addr>().is_ok() || !host.contains('.') {
        return Some(if is_vi {
            "Không áp dụng (IP)".to_string()
        } else {
            "N/A (IP Literal)".to_string()
        });
    }
    let tld = host.rsplit('.').next().unwrap_or("gtld");
    Some(match (record.strict_glue_ready, is_vi) {
        (true, true) => format!("N/A (.vn) · ✓ Glue .{tld}"),
        (true, false) => format!("N/A (.vn) · ✓ .{tld} Glue"),
        (false, true) => format!("N/A (.vn) · ✕ Thiếu Glue .{tld}"),
        (false, false) => format!("N/A (.vn) · ✕ No .{tld} Glue"),
    })
}

/// Compiles the localized (`vi` or `en`) Typst template into raw PDF bytes in RAM.
pub fn render_pdf_bytes_with_lang(
    dossier: &[AuditReport],
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let logo_bytes = include_bytes!("../assets/logo.png");
    let mut builder =
        typst_bake::document!("audit_template.typ").add_file("logo.png", logo_bytes.to_vec())?;

    let is_vi = matches!(lang, ReportLang::Vi);
    let is_single_domain = dossier.len() == 1;
    let mut typst_records = Vec::with_capacity(dossier.len());
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut crit_count = 0usize;

    for (idx, record) in dossier.iter().enumerate() {
        let (waterfall_file, waterfall_kind) =
            if let Some(kind) = select_waterfall_kind(record, is_single_domain) {
                let png_res = match kind {
                    WaterfallKind::Trap {
                        wasted_stall_ms,
                        elapsed_ms,
                    } => {
                        let rescue_ms = elapsed_ms.saturating_sub(wasted_stall_ms).max(8);
                        generate_waterfall_chart_png(wasted_stall_ms, rescue_ms, lang)
                    }
                    WaterfallKind::Penalty {
                        stall_ms,
                        rescue_ms,
                    } => generate_waterfall_chart_png(stall_ms, rescue_ms, lang),
                    WaterfallKind::Headroom { rtt_ms, is_quic } => {
                        generate_headroom_chart_png(rtt_ms, is_quic, lang)
                    }
                };
                if let Ok(png_bytes) = png_res {
                    let safe_stem: String = record
                        .domain
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                        .collect();
                    let image_name = format!("{safe_stem}_{idx}_waterfall.png");
                    builder = builder.add_file(&image_name, png_bytes)?;
                    (Some(image_name), Some(kind.as_tag()))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };

        let mut view = localize_record(record, lang, waterfall_file, waterfall_kind);
        view.route_summary = sanitize_pdf_text(&view.route_summary, 253);
        view.localized_diagnosis = sanitize_pdf_text(&view.localized_diagnosis, 600);
        match view.severity {
            "pass" => pass_count += 1,
            "warn" => warn_count += 1,
            _ => crit_count += 1,
        }

        let mx_na = record_mx_not_applicable(record);
        let (mx_state, mx_display) = if mx_na {
            (
                "na",
                Some(if is_vi {
                    "— Không áp dụng (Không có Mail MX)".to_string()
                } else {
                    "— N/A (No Mail MX)".to_string()
                }),
            )
        } else if record.mx_ipv6_ready {
            ("pass", None)
        } else {
            ("fail", None)
        };

        /*
        let he_metric_label = record
            .pqc_detail
            .as_ref()
            .and_then(|m| m.audited_profile)
            .map(|prof| format_active_hev3_row_label(prof, lang));
        */

        // Check 'audited_profile_detail'
        let he_metric_label = record
            .audited_profile_detail
            .or_else(|| record.pqc_detail.as_ref().and_then(|m| m.audited_profile))
            .map(|prof| format_active_hev3_row_label(prof, lang));

        let (pqc_state, pqc_short, pqc_summary, pqc_card) = build_typst_pqc_fields(record, lang);
        typst_records.push(TypstEnrichedRecord {
            base: view,
            glue_display: format_glue_override_for_pdf(record, lang),
            mx_state,
            mx_display,
            he_metric_label,
            pqc_state,
            pqc_short,
            pqc_summary,
            pqc_card,
            burst_card: build_typst_burst_card(record, lang),
        });
    }

    let meta = TypstMeta {
        app_version: APP_VERSION,
        lang: lang.as_code(),
        generated_at_ict: crate::timezone::format_ict_report_stamp(
            crate::timezone::now_ict(),
            is_vi,
        ),
        total_domains: typst_records.len(),
        pass_count,
        warn_count,
        crit_count,
    };

    let meta_bytes = serde_json::to_vec(&meta)?;
    let dossier_bytes = serde_json::to_vec(&typst_records)?;

    builder = builder
        .add_file("meta.json", meta_bytes)?
        .add_file("dossier.json", dossier_bytes)?;

    let pdf_bytes = builder.to_pdf()?;
    Ok(pdf_bytes)
}

/// CLI helper: compiles the default-language PDF in memory and writes it to `output_path`.
pub fn generate_pdf(
    dossier: &[AuditReport],
    output_path: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    generate_pdf_with_lang(dossier, output_path, ReportLang::default())
}

/// CLI helper: compiles the localized (`vi` or `en`) PDF in memory and writes it to `output_path`.
pub fn generate_pdf_with_lang(
    dossier: &[AuditReport],
    output_path: &str,
    lang: ReportLang,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let pdf_bytes = render_pdf_bytes_with_lang(dossier, lang)?;
    fs::write(output_path, pdf_bytes)?;
    tracing::info!(
        lang = lang.as_code(),
        "✅ Executive PDF report saved (Zero external dependencies)."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_portfolio() -> Vec<AuditReport> {
        let mut fast_ok = AuditReport {
            domain: "google.com".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(24),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::OptimalQuic),
            route_locality: Some(RouteLocalityKind::DomesticVietnam),
            route_summary: Some("Domestic VN (HAN 24ms)".to_string()),
            rtt_delta_ms: Some(0),
            ..Default::default()
        };
        fast_ok.synthesize_diagnosis();

        let mut overseas_clean = AuditReport {
            domain: "us-origin.example.com".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(285),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::CleanTcp),
            route_locality: Some(RouteLocalityKind::OverseasLongHaul),
            route_summary: Some("Overseas Long-Haul (SJC 285ms)".to_string()),
            ..Default::default()
        };
        overseas_clean.synthesize_diagnosis();

        let mut firefox_trap = AuditReport {
            domain: "quic-trap.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(58),
            fallback_penalty_ms: Some(50),
            hev3_verdict: Some(Hev3Verdict::QuicTrap),
            ..Default::default()
        };
        firefox_trap.synthesize_full_diagnosis(BrowserProfile::Firefox, None, None);

        let mut vantage_skip = AuditReport {
            domain: "vnnic.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: false,
            mx_ipv6_ready: false,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            hev3_verdict: Some(Hev3Verdict::VantageIpv4Only),
            route_locality: Some(RouteLocalityKind::DomesticVietnam),
            route_summary: Some("Domestic VN (VN · AS24088 (9ms))".to_string()),
            ..Default::default()
        };
        vantage_skip.synthesize_diagnosis();

        let mut offshore_vn = AuditReport {
            domain: "saas-startup.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(44),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::OptimalQuic),
            route_locality: Some(RouteLocalityKind::OverseasRegional),
            route_summary: Some("Overseas Hub (SIN 44ms)".to_string()),
            ..Default::default()
        };
        offshore_vn.synthesize_diagnosis();

        let mut ipv4_only = AuditReport {
            domain: "dichvucong.gov.vn".to_string(),
            web_ipv6_ready: false,
            ..Default::default()
        };
        ipv4_only.synthesize_diagnosis();

        vec![
            fast_ok,
            overseas_clean,
            firefox_trap,
            vantage_skip,
            offshore_vn,
            ipv4_only,
        ]
    }

    #[test]
    fn pdf_text_sanitizer_strips_control_chars_and_truncates_utf8_cleanly() {
        let dirty = "Nội địa\r\nViệt\x00Nam";
        assert_eq!(sanitize_pdf_text(dirty, 253), "Nội địaViệtNam");
        assert_eq!(sanitize_pdf_text("Tiếng Việt", 5), "Tiếng…");
    }

    #[test]
    fn report_distinguishes_clean_overseas_rtt_quic_trap_offshore_vn_and_vantage_ipv4_only() {
        let portfolio = sample_portfolio();

        assert!(!has_happy_eyeballs_penalty(&portfolio[1]));
        assert_eq!(select_waterfall_kind(&portfolio[1], false), None);
        let overseas_view = localize_record(&portfolio[1], ReportLang::En, None, None);
        assert_eq!(overseas_view.severity, "pass");
        assert_eq!(overseas_view.route_state, "pass");
        assert_eq!(overseas_view.latency_summary, "285 ms RTT · 0 ms penalty");

        assert!(has_happy_eyeballs_penalty(&portfolio[2]));
        assert_eq!(
            select_waterfall_kind(&portfolio[2], false),
            Some(WaterfallKind::Trap {
                wasted_stall_ms: 50,
                elapsed_ms: 58,
            })
        );
        let trap_view = localize_record(
            &portfolio[2],
            ReportLang::En,
            Some("wf.png".to_string()),
            Some(
                WaterfallKind::Trap {
                    wasted_stall_ms: 50,
                    elapsed_ms: 58,
                }
                .as_tag(),
            ),
        );
        assert_eq!(trap_view.severity, "warn");
        assert_eq!(trap_view.latency_summary, "+50 ms stall (58 ms total)");

        assert!(!has_happy_eyeballs_penalty(&portfolio[3]));
        assert_eq!(select_waterfall_kind(&portfolio[3], true), None);
        let vantage_view = localize_record(&portfolio[3], ReportLang::Vi, None, None);
        assert_eq!(vantage_view.severity, "warn");
        assert_eq!(vantage_view.l7_state, "skipped");
        assert_eq!(vantage_view.route_state, "pass");

        assert!(!has_happy_eyeballs_penalty(&portfolio[4]));
        let offshore_view = localize_record(&portfolio[4], ReportLang::Vi, None, None);
        assert_eq!(offshore_view.severity, "warn");
        assert_eq!(offshore_view.route_state, "warn");
    }

    #[test]
    fn single_domain_quic_win_embeds_headroom_waterfall_even_when_mx_lacks_ipv6() {
        let mut quic_win_missing_mx = AuditReport {
            domain: "nhanhoa.com".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: false,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(86),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::OptimalQuic),
            ..Default::default()
        };
        quic_win_missing_mx.synthesize_diagnosis();

        assert_eq!(select_waterfall_kind(&quic_win_missing_mx, false), None);
        assert_eq!(
            select_waterfall_kind(&quic_win_missing_mx, true),
            Some(WaterfallKind::Headroom {
                rtt_ms: 86,
                is_quic: true,
            })
        );

        let png = generate_headroom_chart_png(86, true, ReportLang::Vi)
            .expect("headroom waterfall PNG should render");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

        let single_pdf = render_pdf_bytes_with_lang(&[quic_win_missing_mx], ReportLang::Vi)
            .expect("single-domain QUIC win PDF should compile");
        assert!(single_pdf.starts_with(b"%PDF-"));
        assert!(single_pdf.len() > 8_000);
    }

    #[test]
    fn compiles_vietnamese_and_english_executive_pdfs_in_ram() {
        let portfolio = sample_portfolio();

        let vi_pdf = render_pdf_bytes_with_lang(&portfolio, ReportLang::Vi)
            .expect("Vietnamese Typst PDF should compile cleanly");
        let en_pdf = render_pdf_bytes_with_lang(&portfolio, ReportLang::En)
            .expect("English Typst PDF should compile cleanly");

        assert!(vi_pdf.starts_with(b"%PDF-"));
        assert!(en_pdf.starts_with(b"%PDF-"));
        assert!(vi_pdf.len() > 5_000);
        assert!(en_pdf.len() > 5_000);
        assert_ne!(
            vi_pdf, en_pdf,
            "Vietnamese and English PDF payloads must render distinct localized copy"
        );
    }

    #[test]
    fn compiles_bilingual_pqc_readiness_card_in_typst_pdf() {
        let matrix = DualStackPqcMatrix {
            ipv6_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ipv6_quic: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ipv4_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            ipv4_quic: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC)),
            insists_on_pq: TriState::Verified(true),
            tls12_downgrade_accepted: TriState::Verified(true),
            cert_horizon: TriState::Verified(CertQuantumHorizon::ClassicalEccP256OrEd25519),
            cert_chain_bytes: 3840,
            https_rr_advertises_h3: false,
            pqc_pmtud_blackhole_detected: false,
            x509_assessment: Some(X509ChainAssessment {
                leaf_key: LeafKeyAlgorithm::EcdsaP256,
                sig_alg_label: "ecdsa-with-SHA256".to_string(),
                issuer_display: Some("Let's Encrypt".to_string()),
                validity_days: Some(90),
                days_remaining: Some(61),
                exceeds_cabf_2027_100d_cap: false,
                san_dns_count: 2,
                cert_count: 2,
                leaf_bytes: 1320,
                intermediate_bytes: 2520,
                bundled_root_bytes: 0,
                hybrid_mode: HybridCertMode::ClassicalStandard,
                chain_pqc_scope: ChainPqcScope::None,
                silent_promotion_risk: false,
                ..Default::default()
            }),
            mx_status: Some(MxIpv6Status::NotApplicable),
            audited_profile: Some(BrowserProfile::Chrome),
            ..Default::default()
        };
        let mut rep = AuditReport {
            domain: "new.ap.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: false,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(0),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::WastedFirstVisitH3),
            vulnerability_status: "WARN: Wasted First-Visit H3 RTT.".to_string(),
            ..Default::default()
        };
        rep.apply_pqc_telemetry(&matrix);

        let vi_pdf = render_pdf_bytes_with_lang(&[rep.clone()], ReportLang::Vi)
            .expect("Vietnamese PQC PDF should compile cleanly");
        let en_pdf = render_pdf_bytes_with_lang(&[rep], ReportLang::En)
            .expect("English PQC PDF should compile cleanly");
        assert!(vi_pdf.starts_with(b"%PDF-"));
        assert!(en_pdf.starts_with(b"%PDF-"));
    }

    #[test]
    fn stage1_aligns_legacy_tls12_x509_assessment_tcp_only_h3_and_vi_route_parity() {
        // 1. VI route localization eliminates English leftovers and nested `(.vn))` parens
        assert_eq!(
            localize_route_summary("Domestic VN (VN · Reverse DNS (.vn))", ReportLang::Vi),
            "Nội địa VN (PTR .vn)"
        );
        assert_eq!(
            localize_route_summary("Overseas Hub (HKG 22ms)", ReportLang::Vi),
            "Trạm biên quốc tế (HKG 22ms)"
        );

        // 2. Legacy TLS 1.2-only origin (`dichvucong.gov.vn`) never reports "unreachable"
        let tls12_matrix = DualStackPqcMatrix {
            tls12_downgrade_accepted: TriState::Verified(true),
            mx_status: Some(MxIpv6Status::NotApplicable),
            ..Default::default()
        };
        let mut tls12_rep = AuditReport {
            domain: "dichvucong.gov.vn".to_string(),
            web_ipv6_ready: false,
            ..Default::default()
        };
        tls12_rep.apply_pqc_telemetry(&tls12_matrix);
        let (_, short_vi, sum_vi, card_vi) = build_typst_pqc_fields(&tls12_rep, ReportLang::Vi);
        assert_eq!(short_vi, "✕ Chỉ TLS 1.2");
        assert!(sum_vi.unwrap().contains("Chưa hỗ trợ TLS 1.3"));
        let browsers = card_vi.unwrap().browsers_line;
        assert!(browsers.contains("Chỉ TLS 1.2"));
        assert!(!browsers.contains("unreachable"));

        // 3. TCP-only classical TLS 1.3 origin (`chinhphu.vn`) reports `(Cổ điển)` + `Chưa bật HTTP/3`
        let tcp_only_matrix = DualStackPqcMatrix {
            ipv4_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(0x001D)),
            tls12_downgrade_accepted: TriState::Verified(true),
            x509_assessment: Some(X509ChainAssessment {
                leaf_key: LeafKeyAlgorithm::Rsa {
                    bits: 2048,
                    shor_cuts_logical_qubits: 1388,
                    mod12_residue: 5,
                    prime_policy: RsaPrimePolicy::Fips186OrTwoTopBits,
                },
                hybrid_mode: HybridCertMode::SeparableCatalyst { critical: false },
                chain_pqc_scope: ChainPqcScope::LeafOnlyClassicalIssuer,
                silent_promotion_risk: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut tcp_rep = AuditReport {
            domain: "chinhphu.vn".to_string(),
            ..Default::default()
        };
        tcp_rep.apply_pqc_telemetry(&tcp_only_matrix);
        let (_, _, _, card_tcp) = build_typst_pqc_fields(&tcp_rep, ReportLang::Vi);
        let card_tcp = card_tcp.unwrap();
        assert!(card_tcp.v4_tcp_lbl.contains("(Cổ điển)"));
        assert!(card_tcp
            .browsers_line
            .contains("Chưa bật HTTP/3 (Chỉ TCP TLS)"));
        assert!(card_tcp.cert_badge.contains("RSA-2048 (~1388 Qubit logic"));
        assert!(card_tcp.cert_badge.contains("Hybrid tách rời"));
        // assert!(card_tcp.p2_contract_badge.contains("Chưa đạt PQC"));
        assert!(card_tcp.p2_contract_badge.contains("Thiếu ML-KEM"));
    }
}
