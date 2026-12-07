// src/domain/primitives/svcb.rs

use std::net::Ipv6Addr;
use std::time::Duration;

use hickory_resolver::proto::rr::rdata::svcb::{SvcParamValue, SVCB};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use tokio::time::Instant;

use super::resolver::resilient_dns_lookup;
use super::types::{
    is_global_unicast_ipv6, is_nat64_ipv6, HttpsRrTelemetry, ValidatedDomain, MAX_HTTPS_ALIAS_HOPS,
};

/// Transient output of `inspect_https_record_recursive` so `HttpsRrTelemetry` stays `Copy`.
#[derive(Debug, Clone, Default)]
pub struct HttpsLookupOutcome {
    pub telemetry: HttpsRrTelemetry,
    pub effective_target: Option<String>,
    /// Highest-priority effective ServiceMode `TargetName` (when different from owner `.`).
    pub primary_service_target: Option<String>,
    pub fallback_targets: [Option<String>; 3],
    pub ipv6_hints: Vec<Ipv6Addr>,
    pub elapsed_ms: u64,
}

/// Parses RFC 7838 / RFC 9114 `Alt-Svc` header values without matching substrings inside hostnames.
pub(super) fn header_advertises_h3_alt_svc(raw: &str) -> bool {
    if raw.trim().eq_ignore_ascii_case("clear") {
        return false;
    }
    raw.split(',').any(|entry| {
        let proto_pair = entry.split(';').next().unwrap_or("").trim();
        proto_pair.starts_with("h3=") || proto_pair.starts_with("h3-")
    })
}

fn normalize_svcb_target_host(raw_target: &Name, current_qname: &str) -> Option<String> {
    let raw = raw_target.to_ascii();
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == current_qname {
        return None;
    }
    ValidatedDomain::try_new(&trimmed)
        .ok()
        .filter(|d| !d.is_ip_literal())
        .map(|d| d.as_str().to_string())
}

/// Pure sans-I/O RFC 9460 Type-65 `HTTPS` evaluator matching `mozilla/happy-eyeballs`:
/// 1. Sorts `ServiceMode` records by `svc_priority` ascending (`lib.rs:1047`).
/// 2. Applies `any_ech` filtering (`lib.rs:1045`): non-ECH sibling records are skipped when any has `ech`.
/// 3. Detects RFC 9460 §2.4.3 self-contradictory `no-default-alpn` without `alpn`.
pub fn evaluate_https_svcb_rdata(
    records: &[&SVCB],
    current_qname: &str,
) -> (HttpsRrTelemetry, Option<String>, Vec<Ipv6Addr>) {
    #[derive(Default)]
    struct ParsedServiceRec {
        priority: u16,
        target: Option<String>,
        has_any_alpn: bool,
        has_h3: bool,
        has_tcp_alpn: bool,
        no_default_alpn: bool,
        has_ech: bool,
        has_v4_hint: bool,
        v6_hints: Vec<Ipv6Addr>,
        custom_port: Option<u16>,
        params_empty: bool,
    }

    let mut telemetry = HttpsRrTelemetry::default();
    let mut ipv6_hints: Vec<Ipv6Addr> = Vec::new();
    if records.is_empty() {
        return (telemetry, None, ipv6_hints);
    }
    telemetry.record_present = true;

    let mut alias_target: Option<String> = None;
    let mut parsed_services: Vec<ParsedServiceRec> = Vec::with_capacity(records.len());

    for svcb in records {
        if svcb.svc_priority == 0 {
            if alias_target.is_none() {
                alias_target = normalize_svcb_target_host(&svcb.target_name, current_qname);
            }
            continue;
        }

        let mut rec = ParsedServiceRec {
            priority: svcb.svc_priority,
            target: normalize_svcb_target_host(&svcb.target_name, current_qname),
            params_empty: svcb.svc_params.is_empty(),
            ..Default::default()
        };

        for (key, val) in &svcb.svc_params {
            match (u16::from(*key), val) {
                // 1 = alpn
                (1, SvcParamValue::Alpn(alpn)) => {
                    if !alpn.0.is_empty() {
                        rec.has_any_alpn = true;
                    }
                    for proto in &alpn.0 {
                        if proto.eq_ignore_ascii_case("h3") {
                            rec.has_h3 = true;
                        } else if proto.eq_ignore_ascii_case("h2")
                            || proto.eq_ignore_ascii_case("http/1.1")
                        {
                            rec.has_tcp_alpn = true;
                        }
                    }
                }
                // 2 = no-default-alpn (RFC 9460 §7.1.2)
                (2, _) => {
                    rec.no_default_alpn = true;
                }
                // 3 = port (RFC 9460 §7.2)
                (3, SvcParamValue::Port(p)) if *p != 443 => {
                    rec.custom_port = Some(*p);
                }
                // 4 = ipv4hint
                (4, SvcParamValue::Ipv4Hint(hints)) => {
                    if !hints.0.is_empty() {
                        rec.has_v4_hint = true;
                    }
                }
                // 5 = ech
                (5, _) => {
                    rec.has_ech = true;
                }
                // 6 = ipv6hint
                (6, SvcParamValue::Ipv6Hint(hints)) => {
                    for aaaa in &hints.0 {
                        let v6 = aaaa.0;
                        if is_global_unicast_ipv6(v6)
                            && !is_nat64_ipv6(v6)
                            && !rec.v6_hints.contains(&v6)
                        {
                            rec.v6_hints.push(v6);
                        }
                    }
                }
                _ => {}
            }
        }

        parsed_services.push(rec);
    }

    parsed_services.sort_by_key(|r| r.priority);

    let any_ech = parsed_services.iter().any(|r| r.has_ech);
    let any_non_ech = parsed_services.iter().any(|r| !r.has_ech);
    telemetry.has_ech = any_ech;
    telemetry.has_partial_ech = any_ech && any_non_ech;

    let mut effective_count = 0usize;
    let mut any_effective_allows_tcp = false;
    let mut bare_service_target: Option<String> = None;

    // Mozilla `service_info_endpoints`: when `any_ech` is true, non-ECH ServiceInfos are skipped
    for rec in parsed_services.iter().filter(|r| !any_ech || r.has_ech) {
        effective_count += 1;
        if telemetry.custom_port.is_none() {
            telemetry.custom_port = rec.custom_port;
        }
        telemetry.has_no_default_alpn |= rec.no_default_alpn;

        // RFC 9460 §2.4.3: `no-default-alpn` with no `alpn` is self-contradictory and yields 0 endpoints
        if rec.no_default_alpn && !rec.has_any_alpn {
            telemetry.has_malformed_no_default_alpn = true;
            continue;
        }

        telemetry.advertises_h3 |= rec.has_h3;
        telemetry.has_ipv4_hint |= rec.has_v4_hint;
        for &v6 in &rec.v6_hints {
            telemetry.has_ipv6_hint = true;
            if !ipv6_hints.contains(&v6) {
                ipv6_hints.push(v6);
            }
        }

        if !rec.no_default_alpn || rec.has_tcp_alpn {
            any_effective_allows_tcp = true;
        }
        if rec.params_empty && bare_service_target.is_none() {
            bare_service_target.clone_from(&rec.target);
        }
    }

    telemetry.h3_only_no_default_alpn = effective_count > 0
        && telemetry.advertises_h3
        && telemetry.has_no_default_alpn
        && !any_effective_allows_tcp;

    let chase_target = if parsed_services.is_empty() {
        alias_target
    } else if !telemetry.advertises_h3 && !telemetry.has_ech && !telemetry.has_ipv6_hint {
        bare_service_target
    } else {
        None
    };

    (telemetry, chase_target, ipv6_hints)
}

/// Bounded 2-hop loop-guarded RFC 9460 `HTTPS` (`AliasMode` + `TargetName`) resolver (`HEv3-06` §4.2.1).
pub async fn inspect_https_record_recursive(
    resolver: &TokioResolver,
    domain: &str,
) -> HttpsLookupOutcome {
    let t0 = Instant::now();
    let base_qname = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut visited: [Option<String>; MAX_HTTPS_ALIAS_HOPS + 1] =
        [Some(base_qname.clone()), None, None];
    let mut current_qname = base_qname;
    let mut hops = 0u8;
    let mut final_telemetry = HttpsRrTelemetry::default();
    let mut final_hints: Vec<Ipv6Addr> = Vec::new();
    let mut effective_target: Option<String> = None;
    let mut primary_service_target: Option<String> = None;
    let mut fallback_targets: [Option<String>; 3] = [None, None, None];

    for hop_idx in 0..=MAX_HTTPS_ALIAS_HOPS {
        let lookup_res = tokio::time::timeout(
            Duration::from_millis(1200),
            resilient_dns_lookup(resolver, &current_qname, RecordType::HTTPS),
        )
        .await;

        let Ok(dns_res) = lookup_res else {
            final_telemetry.query_timed_out = true;
            break;
        };
        let Some(lookup) = dns_res.ok().flatten() else {
            break;
        };

        let mut svcb_refs: Vec<&SVCB> = lookup
            .answers()
            .iter()
            .filter_map(|rec| match &rec.data {
                RData::HTTPS(h) => Some(&h.0),
                _ => None,
            })
            .collect();

        if svcb_refs.is_empty() {
            break;
        }

        svcb_refs.sort_by_key(|s| s.svc_priority);
        let any_hop_ech = svcb_refs
            .iter()
            .filter(|s| s.svc_priority > 0)
            .any(|s| s.svc_params.iter().any(|(k, _)| u16::from(*k) == 5));

        primary_service_target = svcb_refs
            .iter()
            .filter(|s| s.svc_priority > 0)
            .filter(|s| !any_hop_ech || s.svc_params.iter().any(|(k, _)| u16::from(*k) == 5))
            .find_map(|s| normalize_svcb_target_host(&s.target_name, &current_qname));

        for svcb in &svcb_refs {
            if svcb.svc_priority > 0
                && any_hop_ech
                && !svcb.svc_params.iter().any(|(k, _)| u16::from(*k) == 5)
            {
                continue;
            }
            if let Some(target_host) = normalize_svcb_target_host(&svcb.target_name, &current_qname)
            {
                let already_queued = fallback_targets
                    .iter()
                    .flatten()
                    .any(|existing| existing == &target_host);
                if !already_queued {
                    if let Some(slot) = fallback_targets.iter_mut().find(|s| s.is_none()) {
                        *slot = Some(target_host);
                    }
                }
            }
        }

        let (parsed, next_target_opt, hints) =
            evaluate_https_svcb_rdata(&svcb_refs, &current_qname);
        final_telemetry = parsed;
        final_hints = hints;

        let Some(next_target) = next_target_opt else {
            break;
        };
        if hop_idx >= MAX_HTTPS_ALIAS_HOPS
            || visited.iter().flatten().any(|seen| seen == &next_target)
        {
            break;
        }

        hops = hops.saturating_add(1);
        visited[hop_idx + 1] = Some(next_target.clone());
        effective_target = Some(next_target.clone());
        current_qname = next_target;
    }

    let elapsed_ms = (t0.elapsed().as_millis() as u64).max(1);
    final_telemetry.alias_hops = hops;
    final_telemetry.lookup_ms = elapsed_ms;

    HttpsLookupOutcome {
        telemetry: final_telemetry,
        effective_target,
        primary_service_target,
        fallback_targets,
        ipv6_hints: final_hints,
        elapsed_ms,
    }
}

/// Inspects DNS `HTTPS` (SVCB Type 65, RFC 9460) records with bounded 2-hop AliasMode chasing.
pub async fn inspect_https_record(resolver: &TokioResolver, domain: &str) -> HttpsRrTelemetry {
    inspect_https_record_recursive(resolver, domain)
        .await
        .telemetry
}

/// Queries the HTTPS DNS record to check if the domain advertises HTTP/3 via ALPN.
pub async fn check_h3_alpn_advertisement(resolver: &TokioResolver, domain: &str) -> bool {
    inspect_https_record(resolver, domain).await.advertises_h3
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::rr::rdata::svcb::{Alpn, EchConfigList, IpHint, SvcParamKey};
    use hickory_resolver::proto::rr::rdata::AAAA;

    use super::*;

    #[test]
    fn rfc9460_https_rdata_distinguishes_alias_mode_from_service_mode_and_hints() {
        let alias_svcb = SVCB::new(0, Name::from_ascii("edge.cdn.vn.").unwrap(), vec![]);
        let (alias_tel, alias_target, alias_hints) =
            evaluate_https_svcb_rdata(&[&alias_svcb], "shop.vn");
        assert!(alias_tel.record_present);
        assert!(!alias_tel.advertises_h3);
        assert_eq!(alias_target.as_deref(), Some("edge.cdn.vn"));
        assert!(alias_hints.is_empty());

        let svc_svcb = SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_string(), "h2".to_string()])),
                ),
                (
                    SvcParamKey::Ipv6Hint,
                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(
                        "2001:ee0:4f9b::1".parse().unwrap(),
                    )])),
                ),
            ],
        );
        let (svc_tel, svc_target, svc_hints) =
            evaluate_https_svcb_rdata(&[&svc_svcb], "viettel.vn");
        assert!(svc_tel.record_present);
        assert!(svc_tel.advertises_h3);
        assert!(svc_tel.has_ipv6_hint);
        assert!(!svc_tel.has_asymmetric_v4_only_hint());
        assert!(svc_target.is_none());
        assert_eq!(svc_hints.len(), 1);
    }

    #[test]
    fn alt_svc_parser_ignores_substrings_in_hostnames_and_clear_directives() {
        assert!(header_advertises_h3_alt_svc(
            "h2=\":443\", h3=\":443\"; ma=86400"
        ));
        assert!(header_advertises_h3_alt_svc("h3-29=\":443\"; ma=3600"));
        assert!(!header_advertises_h3_alt_svc("clear"));
        assert!(!header_advertises_h3_alt_svc(
            "h2=\"h3-edge.example.vn:443\""
        ));
    }

    #[test]
    fn p0_no_default_alpn_distinguishes_h3_exclusive_lockout_from_explicit_h2() {
        let h3_locked = SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_string()])),
                ),
                (SvcParamKey::NoDefaultAlpn, SvcParamValue::NoDefaultAlpn),
            ],
        );
        let (t_locked, next, _) = evaluate_https_svcb_rdata(&[&h3_locked], "locked.vn");
        assert!(t_locked.record_present);
        assert!(next.is_none());
        assert!(t_locked.has_no_default_alpn);
        assert!(t_locked.h3_only_no_default_alpn);

        let h3_h2 = SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_string(), "h2".to_string()])),
                ),
                (SvcParamKey::NoDefaultAlpn, SvcParamValue::NoDefaultAlpn),
            ],
        );
        let (t_dual, _, _) = evaluate_https_svcb_rdata(&[&h3_h2], "dual.vn");
        assert!(t_dual.has_no_default_alpn);
        assert!(!t_dual.h3_only_no_default_alpn);
    }

    #[test]
    fn mozilla_hev3_partial_ech_malformed_alpn_and_nodata_https_skew(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let svc1_ech_h3 = SVCB::new(
            1,
            Name::from_ascii("svc1.example.vn.")?,
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_string()])),
                ),
                (SvcParamKey::NoDefaultAlpn, SvcParamValue::NoDefaultAlpn),
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3, 4])),
                ),
            ],
        );
        let svc2_plain_h2 = SVCB::new(
            2,
            Name::from_ascii("svc2.example.vn.")?,
            vec![(
                SvcParamKey::Alpn,
                SvcParamValue::Alpn(Alpn(vec!["h2".to_string()])),
            )],
        );

        let (partial, _, _) =
            evaluate_https_svcb_rdata(&[&svc2_plain_h2, &svc1_ech_h3], "example.vn");
        assert!(partial.has_ech);
        assert!(partial.has_partial_ech);
        assert!(partial.h3_only_no_default_alpn);

        let malformed = SVCB::new(
            1,
            Name::root(),
            vec![(SvcParamKey::NoDefaultAlpn, SvcParamValue::NoDefaultAlpn)],
        );
        let (mal_t, _, _) = evaluate_https_svcb_rdata(&[&malformed], "broken.vn");
        assert!(mal_t.has_malformed_no_default_alpn);
        assert!(!mal_t.advertises_h3);

        let mut nodata_rr = HttpsRrTelemetry {
            record_present: false,
            aaaa_lookup_ms: Some(5),
            a_lookup_ms: None,
            ..Default::default()
        };
        nodata_rr.reconcile_p0_hints_and_skew(&[], &[], 45);
        assert_eq!(nodata_rr.https_skew_ms, Some(40));

        Ok(())
    }
}
