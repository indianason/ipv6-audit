// src/batch.rs

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use thiserror::Error;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use crate::domain::locality::inspect_target_route_locality;
use crate::domain::pqc::{
    DualStackPqcMatrix, DualStackPqcParity, PqcContractVerdict, RelyingPartyPqcPolicy,
};
use crate::domain::primitives::{
    build_ipv6_http_client, build_resilient_resolver, format_vantage_ipv4_only_diagnosis,
    has_vantage_ipv6_egress, DomainReport,
};
use crate::domain::target_sanitizer::extract_targets_from_line;
use crate::domain::BrowserProfile;
use crate::dto::AuditReport;
use crate::engine::scan_endpoint_with_profile;
use crate::quic_audit::QuicEndpointPool;
use crate::report::{self, ReportLang};

#[derive(Debug, Clone)]
pub struct BatchAuditConfig {
    pub input_file: Option<PathBuf>,
    pub single_domain: Option<String>,
    pub concurrency: u16,
    pub strict_compliance: bool,
    pub enable_hev3: bool,
    pub profile: BrowserProfile,
    pub pqc_policy: RelyingPartyPqcPolicy,
    /// Practical 2027-2030 TCVN transport policy (`--pqc-policy kem-tcvn`): checks ML-KEM transport parity.
    pub enforce_tcvn_kem_only: bool,
    /// When true, exits with a non-zero status if any target fails `--pqc-policy` (strict CI mode).
    pub enforce_pqc_gate: bool,
    pub lang: ReportLang,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TargetCollection {
    pub targets: BTreeSet<String>,
    pub non_empty_lines: usize,
    pub duplicates_removed: usize,
    pub skipped_prose_lines: usize,
}

#[derive(Debug, Error)]
pub enum BatchError {
    #[error("invalid target domain or URL: '{0}'")]
    InvalidTarget(String),
    #[error("failed to open input file '{path}': {source}")]
    InputFileOpen {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed reading input stream: {0}")]
    InputRead(#[from] io::Error),
    #[error("failed to initialize IPv6 HTTP client: {0}")]
    HttpClientInit(String),
    #[error("failed to initialize DNS resolver: {0}")]
    ResolverInit(String),
    #[error("audit cancelled by Ctrl+C")]
    Cancelled,
    #[error("failed to write CSV audit dossier: {0}")]
    CsvWrite(#[from] csv::Error),
    #[error("failed to generate Typst PDF report: {0}")]
    PdfRender(String),
    #[error("ETRI PQC policy gate ({policy}) failed for {failed}/{total} target(s): {summary}")]
    PqcPolicyGateFailed {
        policy: String,
        failed: usize,
        total: usize,
        summary: String,
    },
}

/// Sanitizes single-target domains or IPv6 literals (e.g. `2606:4700:4700::1111`)
/// into cross-platform filename stems so colons never trigger Windows NTFS errors.
#[must_use]
pub fn sanitize_filename_stem(raw: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = mapped.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        "audit_target".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Extracts and deduplicates valid domains/IPv6 literals from an arbitrary `BufRead` stream.
pub fn collect_targets_from_reader<R: BufRead>(reader: R) -> Result<TargetCollection, io::Error> {
    let mut targets = BTreeSet::new();
    let mut non_empty_lines = 0usize;
    let mut skipped_prose_lines = 0usize;
    let mut total_extracted = 0usize;

    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        non_empty_lines += 1;

        let extracted = extract_targets_from_line(trimmed);
        if extracted.is_empty() {
            skipped_prose_lines += 1;
        } else {
            total_extracted += extracted.len();
            targets.extend(extracted);
        }
    }

    let duplicates_removed = total_extracted.saturating_sub(targets.len());
    Ok(TargetCollection {
        targets,
        non_empty_lines,
        duplicates_removed,
        skipped_prose_lines,
    })
}

/// Converts a completed [`DomainReport`] into a localized-ready [`AuditReport`] DTO.
pub async fn synthesize_cli_audit_report(
    mut report: DomainReport,
    resolver: &TokioResolver,
    strict_compliance: bool,
    profile: BrowserProfile,
) -> AuditReport {
    if report.route_locality.is_none() && report.resolved_ipv4.is_some() {
        report.route_locality = Some(
            inspect_target_route_locality(
                Some(resolver),
                &report.domain,
                report.resolved_ipv4,
                report.resolved_ipv6,
                false,
                None,
            )
            .await,
        );
    }

    let mut recon_dto = AuditReport {
        domain: report.domain.as_str().to_string(),
        web_ipv6_ready: report.web_ipv6_ready,
        web_ipv6_reachable: report.web_ipv6_reachable,
        mx_ipv6_ready: report.mx_ipv6_ready,
        ns_ipv6_ready: report.ns_ipv6_ready,
        strict_glue_ready: report.strict_glue_ready.unwrap_or(!strict_compliance),
        probe_rtt_ms: report.probe_rtt_ms,
        fallback_penalty_ms: report.fallback_penalty_ms,
        hev3_verdict: Some(report.hev3_verdict),
        route_locality: report.route_locality.as_ref().map(|r| r.locality),
        route_summary: report
            .route_locality
            .as_ref()
            .map(|r| r.summary_label.clone()),
        rtt_delta_ms: report.route_locality.as_ref().and_then(|r| r.rtt_delta_ms),
        vulnerability_status: String::new(),
        mx_status_detail: Some(report.mx_status),
        audited_profile_detail: Some(profile),
        rolling_detail: report.rolling_metrics.clone(),
        ..Default::default()
    };

    recon_dto.synthesize_full_diagnosis(
        profile,
        Some(&report.https_rr),
        report.rolling_metrics.as_ref(),
    );

    if let Some(ref matrix) = report.pqc_matrix {
        recon_dto.apply_pqc_telemetry(matrix);
    }

    if recon_dto.web_ipv6_ready && !recon_dto.web_ipv6_reachable && !has_vantage_ipv6_egress().await
    {
        recon_dto.vulnerability_status = format_vantage_ipv4_only_diagnosis(
            recon_dto.mx_ipv6_ready,
            recon_dto.ns_ipv6_ready,
            recon_dto.strict_glue_ready,
            &report.https_rr,
        );
    }

    recon_dto
}

/// Runs the CLI single-target or bulk-file audit pipeline and writes CSV + Executive Typst PDF outputs.
pub async fn run_cli_batch(cfg: BatchAuditConfig) -> Result<(), BatchError> {
    let BatchAuditConfig {
        input_file,
        single_domain,
        concurrency,
        strict_compliance,
        enable_hev3,
        profile,
        pqc_policy,
        enforce_tcvn_kem_only,
        enforce_pqc_gate,
        lang,
    } = cfg;

    let target_display = single_domain.as_deref().unwrap_or("Bulk Mode");
    info!(
        concurrency,
        ?profile,
        ?pqc_policy,
        enforce_tcvn_kem_only,
        enforce_pqc_gate,
        version = env!("CARGO_PKG_VERSION"),
        "Starting IPv6 Audit Engine for target: {target_display}"
    );

    let mut unique_targets = BTreeSet::new();
    if let Some(raw_domain) = single_domain {
        let extracted = extract_targets_from_line(&raw_domain);
        if extracted.is_empty() {
            return Err(BatchError::InvalidTarget(raw_domain));
        }
        unique_targets.extend(extracted);
    } else if let Some(input_path) = input_file {
        let file = File::open(&input_path).map_err(|source| BatchError::InputFileOpen {
            path: input_path.display().to_string(),
            source,
        })?;
        let stats = collect_targets_from_reader(BufReader::new(file))?;
        info!(
            unique_targets = stats.targets.len(),
            non_empty_lines = stats.non_empty_lines,
            duplicates_removed = stats.duplicates_removed,
            skipped_prose_lines = stats.skipped_prose_lines,
            "Sanitized and deduplicated bulk target list"
        );
        unique_targets = stats.targets;
    }

    if unique_targets.is_empty() {
        warn!("No valid targets found in input. Exiting.");
        return Ok(());
    }

    let client = build_ipv6_http_client(Duration::from_secs(5))
        .map_err(|e| BatchError::HttpClientInit(e.to_string()))?;
    let resolver = build_resilient_resolver()
        .await
        .map_err(|e| BatchError::ResolverInit(e.to_string()))?;

    if !has_vantage_ipv6_egress().await {
        warn!(
            "Auditor host currently lacks outbound Global Unicast IPv6 routing; DNS/MX/NS/Glue will be audited via IPv4 and Layer-7 marked WARN [VANTAGE-IPV4-ONLY]"
        );
    }

    let desired_stripes = unique_targets
        .len()
        .min(usize::from(concurrency))
        .clamp(1, 16);

    let quic_pool = if enable_hev3 {
        match QuicEndpointPool::new(desired_stripes) {
            Ok(pool) => {
                info!(
                    stripes = pool.stripe_count(),
                    "HEv3 Audit enabled: Initialized striped IPv6 QUIC socket pool"
                );
                Some(pool)
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "IPv6 QUIC socket pool unavailable on this host; degrading gracefully to TCP+TLS / DNS-only mode"
                );
                None
            }
        }
    } else {
        info!("HEv3 QUIC racing disabled via --no-hev3; running strict TCP+TLS 1.3 checks");
        None
    };

    let target_count = unique_targets.len();
    let max_in_flight = usize::from(concurrency).min(target_count);
    let mut targets_iter = unique_targets.into_iter();
    let mut join_set: JoinSet<Option<DomainReport>> = JoinSet::new();

    let spawn_next = |set: &mut JoinSet<Option<DomainReport>>, target: String| {
        let resolver_clone = resolver.clone();
        let client_clone = client.clone();
        let quic_ref = quic_pool.as_ref().map(QuicEndpointPool::next_endpoint);

        set.spawn(async move {
            match scan_endpoint_with_profile(
                &client_clone,
                &resolver_clone,
                &target,
                strict_compliance,
                quic_ref.as_deref(),
                profile,
            )
            .await
            {
                Ok(report) => Some(report),
                Err(e) => {
                    warn!("Skipping target '{target}': {e}");
                    None
                }
            }
        });
    };

    for idx in 0..max_in_flight {
        if let Some(target) = targets_iter.next() {
            if idx > 0 && max_in_flight > 1 {
                tokio::time::sleep(Duration::from_millis(12)).await;
            }
            spawn_next(&mut join_set, target);
        }
    }

    let mut dossier: Vec<AuditReport> = Vec::with_capacity(target_count);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    while !join_set.is_empty() {
        let res = tokio::select! {
            biased;
            _ = &mut ctrl_c => {
                warn!(
                    completed = dossier.len(),
                    inflight = join_set.len(),
                    "Received Ctrl+C; aborting in-flight audit tasks cleanly"
                );
                join_set.abort_all();
                return Err(BatchError::Cancelled);
            }
            next_done = join_set.join_next() => {
                let Some(r) = next_done else { break };
                r
            }
        };

        if let Some(next_target) = targets_iter.next() {
            spawn_next(&mut join_set, next_target);
        }

        match res {
            Ok(Some(mut report)) => {
                if let Some(ref mut m) = report.pqc_matrix {
                    m.evaluated_policy = Some(pqc_policy);
                }
                dossier.push(
                    synthesize_cli_audit_report(report, &resolver, strict_compliance, profile)
                        .await,
                );
            }
            Ok(None) => {}
            Err(join_err) if !join_err.is_cancelled() => {
                error!("Audit worker task panicked: {join_err}");
            }
            Err(_) => {}
        }
    }

    dossier.sort_by(|a, b| a.domain.cmp(&b.domain));

    let base_filename = match dossier.as_slice() {
        [] => {
            warn!("No valid targets were scanned. Exiting.");
            return Ok(());
        }
        [single] => sanitize_filename_stem(&single.domain),
        _ => "bulk_audit_results".to_string(),
    };

    let csv_filename = format!("{base_filename}_audit.csv");
    let pdf_filename = format!("{base_filename}_audit.pdf");

    info!("Writing final report to: {csv_filename}");
    let mut wtr = csv::Writer::from_path(&csv_filename)?;
    for record in &dossier {
        wtr.serialize(record)?;
    }
    wtr.flush()?;
    info!("✅ Audit complete. CSV saved.");

    info!(
        ?lang,
        ?pqc_policy,
        "Compiling executive PDF report to: {pdf_filename}"
    );
    report::generate_pdf_with_lang(&dossier, &pdf_filename, lang).map_err(|e| {
        error!("❌ Failed to generate PDF report: {e}");
        BatchError::PdfRender(e.to_string())
    })?;
    info!("✅ Executive PDF report saved to {pdf_filename}.");

    // Summarize ETRI P0..P3 relying-party contract verdicts & transport ML-KEM readiness
    let mut accept_hybrid = 0usize;
    let mut accept_classical = 0usize;
    let mut indeterminate = 0usize;
    let mut rejected = 0usize;
    let mut tcvn_kem_ready = 0usize;
    let mut failing_gate_domains = Vec::new();

    for rec in &dossier {
        if rec.pqc_detail.as_ref().is_some_and(|m| {
            matches!(
                m.parity_verdict(),
                DualStackPqcParity::FullDualStackTcvn | DualStackPqcParity::SingleStackTcvn
            )
        }) {
            tcvn_kem_ready += 1;
        }
        let verdict = rec
            .pqc_detail
            .as_ref()
            .map_or(PqcContractVerdict::Reject, |m| {
                m.evaluate_pqc_policy(pqc_policy)
            });
        match verdict {
            PqcContractVerdict::AcceptHybrid => accept_hybrid += 1,
            PqcContractVerdict::AcceptClassical => accept_classical += 1,
            PqcContractVerdict::Indeterminate => indeterminate += 1,
            PqcContractVerdict::Reject => rejected += 1,
        }
        let kem_ok = rec.pqc_detail.as_ref().is_some_and(|m| {
            matches!(
                m.parity_verdict(),
                DualStackPqcParity::FullDualStackTcvn | DualStackPqcParity::SingleStackTcvn
            )
        });
        let fails_policy = if enforce_tcvn_kem_only {
            !kem_ok
        } else {
            match pqc_policy {
                RelyingPartyPqcPolicy::P0Legacy | RelyingPartyPqcPolicy::P1Opportunistic => {
                    matches!(
                        verdict,
                        PqcContractVerdict::Reject | PqcContractVerdict::Indeterminate
                    )
                }
                RelyingPartyPqcPolicy::P2HybridRequired | RelyingPartyPqcPolicy::P3Continuity => {
                    verdict != PqcContractVerdict::AcceptHybrid
                }
            }
        };
        if fails_policy {
            let reason = if enforce_tcvn_kem_only {
                format!(
                    "{:?}",
                    rec.pqc_detail.as_ref().map_or(
                        DualStackPqcParity::Undecided,
                        DualStackPqcMatrix::parity_verdict
                    )
                )
            } else {
                format!("{verdict:?}")
            };
            failing_gate_domains.push(format!("{} ({reason})", rec.domain));
        }
    }

    info!(
        ?pqc_policy,
        tcvn_kem_ready,
        accept_hybrid,
        accept_classical,
        indeterminate,
        rejected,
        total = dossier.len(),
        "ETRI X.509 & TCVN ML-KEM relying-party policy summary completed"
    );

    if !failing_gate_domains.is_empty() {
        if enforce_pqc_gate {
            return Err(BatchError::PqcPolicyGateFailed {
                policy: if enforce_tcvn_kem_only {
                    "KemTcvn".to_string()
                } else {
                    format!("{pqc_policy:?}")
                },
                failed: failing_gate_domains.len(),
                total: dossier.len(),
                summary: failing_gate_domains.join(", "),
            });
        }
        if matches!(
            pqc_policy,
            RelyingPartyPqcPolicy::P2HybridRequired | RelyingPartyPqcPolicy::P3Continuity
        ) {
            warn!(
                ?pqc_policy,
                tcvn_kem_ready,
                non_hybrid_targets = failing_gate_domains.len(),
                total_targets = dossier.len(),
                "Targets lack CA-issued PQC / LAMPS Atomic Composite X.509 certificates required for strict ETRI P2/P3 AcceptHybrid (pass --enforce-pqc-gate to fail CI exit)"
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn filename_stem_sanitizer_protects_windows_ntfs_from_ipv6_colons() {
        assert_eq!(sanitize_filename_stem("www.vnnic.vn"), "www.vnnic.vn");
        assert_eq!(
            sanitize_filename_stem("2606:4700:4700::1111"),
            "2606_4700_4700__1111"
        );
        assert_eq!(sanitize_filename_stem("..."), "audit_target");
    }

    #[test]
    fn reader_collector_skips_comments_prose_and_deduplicates() {
        let raw = "# Target manifest

https://new.ap.vn/login
Plain prose note
new.ap.vn
vnnic.vn
";
        let stats = collect_targets_from_reader(Cursor::new(raw)).unwrap();

        assert_eq!(stats.non_empty_lines, 4);
        assert_eq!(stats.skipped_prose_lines, 1);
        assert_eq!(stats.duplicates_removed, 1);
        assert_eq!(
            stats.targets,
            BTreeSet::from(["new.ap.vn".to_string(), "vnnic.vn".to_string()])
        );
    }
}
