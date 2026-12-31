// src/domain/primitives/svcb.rs

#![forbid(unsafe_code)]

use std::net::Ipv6Addr;
use std::num::NonZeroU16;
use std::time::Duration;

use hickory_resolver::proto::rr::rdata::svcb::{SvcParamValue, SVCB};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use tokio::time::Instant;

use super::resolver::resilient_dns_lookup;
pub use super::types::{
    https_rr_qname_for_origin, split_https_attrleaf_prefix, strip_https_attrleaf_prefix,
};
use super::types::{
    is_publicly_auditable_ipv4, is_publicly_routable_hint_ipv6, HttpsRrTelemetry, ValidatedDomain,
    MAX_HTTPS_ALIAS_HOPS,
};

/// RFC 9848 §4 TLS Encrypted Client Hello (`ECHConfig`) standard wire version (`0xfe0d`).
pub const RFC9848_ECH_VERSION_V1: u16 = 0xfe0d;

/// Zero-allocation wire inspection result for an RFC 9848 §4 `ECHConfigList` (`SvcParamKey = 5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EchConfigListAnalysis {
    pub frame_well_formed: bool,
    pub rfc9848_v1_count: u8,
    pub critical_ext_skipped_count: u8,
    pub legacy_draft_count: u8,
    pub grease_or_unknown_count: u8,
    pub has_pq_hpke_kem: bool,
    pub primary_kem_id: Option<u16>,
}

impl EchConfigListAnalysis {
    /// True when the outer `ECHConfigList` frames cleanly and contains >= 1 usable RFC 9848 `0xfe0d` entry.
    #[must_use]
    pub const fn is_rfc9848_usable(self) -> bool {
        self.frame_well_formed && self.rfc9848_v1_count > 0
    }
}

/// Transient output of `inspect_https_record_recursive` so `HttpsRrTelemetry` stays `Copy`.
#[derive(Debug, Clone, Default)]
pub struct HttpsLookupOutcome {
    pub telemetry: HttpsRrTelemetry,
    pub effective_target: Option<String>,
    /// Highest-priority effective ServiceMode `TargetName` (when different from audited origin).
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

/// Validates RFC 9848 §4 & §6.1.7 `ECHConfigContents.public_name`: ASCII LDH DNS labels (`1..=63` B),
/// total `1..=253` B, no leading or trailing dot (`.`), and never an IPv4/numeric-TLD literal.
#[must_use]
pub fn is_valid_rfc9848_public_name(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.len() > 253 || raw.starts_with(b".") || raw.ends_with(b".") {
        return false;
    }
    let mut last_label_all_digits = true;
    for label in raw.split(|&b| b == b'.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with(b"-")
            || label.ends_with(b"-")
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        last_label_all_digits = label.iter().all(u8::is_ascii_digit);
    }
    !last_label_all_digits
}

const fn expected_hpke_public_key_len(kem_id: u16) -> Option<usize> {
    match kem_id {
        0x0010 => Some(65),            // DHKEM(P-256, HKDF-SHA256)
        0x0011 => Some(97),            // DHKEM(P-384, HKDF-SHA384)
        0x0012 => Some(133),           // DHKEM(P-521, HKDF-SHA512)
        0x0020 => Some(32),            // DHKEM(X25519, HKDF-SHA256)
        0x0021 => Some(56),            // DHKEM(X448, HKDF-SHA512)
        0x0030 | 0x647a => Some(1216), // MLKEM768-X25519 (X-Wing / X25519MLKEM768 hybrid HPKE)
        0x0031 => Some(1249),          // MLKEM768-P256 hybrid HPKE
        0x0032 => Some(1665),          // MLKEM1024-P384 hybrid HPKE
        0x0040 => Some(800),           // ML-KEM-512
        0x0041 => Some(1184),          // ML-KEM-768
        0x0042 => Some(1568),          // ML-KEM-1024
        _ => None,
    }
}

const fn is_pq_hpke_kem(kem_id: u16) -> bool {
    matches!(kem_id, 0x0030..=0x0032 | 0x0040..=0x004f | 0x647a)
}

#[derive(Clone, Copy)]
struct ParsedV1EchContents {
    kem_id: u16,
    is_pq_kem: bool,
    has_unknown_critical_ext: bool,
}

fn parse_rfc9848_v1_contents(contents: &[u8]) -> Option<ParsedV1EchContents> {
    // 1. HpkeKeyConfig: config_id (1B) + kem_id (2B) + public_key<1..2^16-1>
    if contents.len() < 5 {
        return None;
    }
    let kem_id = u16::from_be_bytes([contents[1], contents[2]]);
    let pk_len = u16::from_be_bytes([contents[3], contents[4]]) as usize;
    if kem_id == 0 || pk_len == 0 {
        return None;
    }
    if expected_hpke_public_key_len(kem_id).is_some_and(|expected_pk| pk_len != expected_pk) {
        return None;
    }

    // 2. cipher_suites: HpkeSymmetricCipherSuite<4..2^16-4>
    let cs_hdr = 5usize.checked_add(pk_len)?;
    let cs_len = u16::from_be_bytes([*contents.get(cs_hdr)?, *contents.get(cs_hdr + 1)?]) as usize;
    if cs_len < 4 || !cs_len.is_multiple_of(4) {
        return None;
    }
    let cs_start = cs_hdr.checked_add(2)?;
    let cs_end = cs_start.checked_add(cs_len)?;
    let cs_bytes = contents.get(cs_start..cs_end)?;
    for &[k0, k1, a0, a1] in cs_bytes.as_chunks::<4>().0 {
        let kdf_id = u16::from_be_bytes([k0, k1]);
        let aead_id = u16::from_be_bytes([a0, a1]);
        if kdf_id == 0 || aead_id == 0 {
            return None;
        }
    }

    // 3. maximum_name_length (1B) + public_name<1..255>
    let _max_name_len = *contents.get(cs_end)?;
    let pn_len = *contents.get(cs_end.checked_add(1)?)? as usize;
    let pn_start = cs_end.checked_add(2)?;
    let pn_end = pn_start.checked_add(pn_len)?;
    let public_name = contents.get(pn_start..pn_end)?;
    if !is_valid_rfc9848_public_name(public_name) {
        return None;
    }

    // 4. extensions: ECHConfigExtension<0..2^16-1> (RFC 9848 §4.2 duplicate & 0x8000 mandatory rules)
    let ext_len = u16::from_be_bytes([
        *contents.get(pn_end)?,
        *contents.get(pn_end.checked_add(1)?)?,
    ]) as usize;
    let ext_start = pn_end.checked_add(2)?;
    let ext_end = ext_start.checked_add(ext_len)?;
    if ext_end != contents.len() {
        return None;
    }

    let ext_all = &contents[ext_start..ext_end];
    let mut ext_cursor = ext_all;
    let mut seen_fast = [0u16; 16];
    let mut seen_count = 0usize;
    let mut has_unknown_critical_ext = false;
    let mut parsed_offset = 0usize;

    while !ext_cursor.is_empty() {
        if ext_cursor.len() < 4 {
            return None;
        }
        let ext_type = u16::from_be_bytes([ext_cursor[0], ext_cursor[1]]);
        let item_len = u16::from_be_bytes([ext_cursor[2], ext_cursor[3]]) as usize;
        let step = 4usize.checked_add(item_len)?;
        let next_cursor = ext_cursor.get(step..)?;

        if seen_count < seen_fast.len() {
            if seen_fast[..seen_count].contains(&ext_type) {
                return None;
            }
            seen_fast[seen_count] = ext_type;
        } else {
            // Zero-alloc fallback scan if an ECHConfig ever carries >16 distinct extensions
            let mut scan = &ext_all[..parsed_offset];
            while scan.len() >= 4 {
                let prev_t = u16::from_be_bytes([scan[0], scan[1]]);
                if prev_t == ext_type {
                    return None;
                }
                let prev_l = u16::from_be_bytes([scan[2], scan[3]]) as usize;
                scan = &scan[4 + prev_l..];
            }
        }
        seen_count += 1;
        parsed_offset += step;

        if (ext_type & 0x8000) != 0 {
            has_unknown_critical_ext = true;
        }
        ext_cursor = next_cursor;
    }

    Some(ParsedV1EchContents {
        kem_id,
        is_pq_kem: is_pq_hpke_kem(kem_id),
        has_unknown_critical_ext,
    })
}

/// Zero-copy, panic-free RFC 9848 §4 `ECHConfigList` wire-format validator.
#[must_use]
pub fn parse_rfc9848_ech_config_list(raw: &[u8]) -> EchConfigListAnalysis {
    if raw.len() < 6 {
        return EchConfigListAnalysis::default();
    }
    let total_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if total_len < 4 || 2usize.checked_add(total_len) != Some(raw.len()) {
        return EchConfigListAnalysis::default();
    }

    let mut out = EchConfigListAnalysis::default();
    let mut cursor = &raw[2..];

    while !cursor.is_empty() {
        if cursor.len() < 4 {
            return EchConfigListAnalysis::default();
        }
        let version = u16::from_be_bytes([cursor[0], cursor[1]]);
        let cfg_len = u16::from_be_bytes([cursor[2], cursor[3]]) as usize;
        if cfg_len == 0 {
            return EchConfigListAnalysis::default();
        }
        let Some(end_idx) = 4usize.checked_add(cfg_len) else {
            return EchConfigListAnalysis::default();
        };
        let Some(contents) = cursor.get(4..end_idx) else {
            return EchConfigListAnalysis::default();
        };
        cursor = &cursor[end_idx..];

        if version == RFC9848_ECH_VERSION_V1 {
            let Some(parsed) = parse_rfc9848_v1_contents(contents) else {
                return EchConfigListAnalysis::default();
            };
            if parsed.has_unknown_critical_ext {
                out.critical_ext_skipped_count = out.critical_ext_skipped_count.saturating_add(1);
            } else {
                out.rfc9848_v1_count = out.rfc9848_v1_count.saturating_add(1);
                out.has_pq_hpke_kem |= parsed.is_pq_kem;
                if out.primary_kem_id.is_none() {
                    out.primary_kem_id = Some(parsed.kem_id);
                }
            }
        } else if (0xfe00..=0xfe0c).contains(&version) {
            out.legacy_draft_count = out.legacy_draft_count.saturating_add(1);
        } else {
            out.grease_or_unknown_count = out.grease_or_unknown_count.saturating_add(1);
        }
    }

    out.frame_well_formed = true;
    out
}

/// Normalizes an `AliasMode` (`SvcPriority == 0`) `TargetName` into `(next_https_qname, underlying_host)`,
/// supporting RFC 9460 §9.2 port-prefixed alias targets (`_8443._https.svc.example.vn.`).
fn normalize_alias_target_qname(
    raw_target: &Name,
    current_qname: &str,
    current_host: &str,
) -> Option<(String, String)> {
    let raw = raw_target.to_ascii();
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == current_qname || trimmed == current_host {
        return None;
    }
    if let Some((inner_host, port)) = split_https_attrleaf_prefix(&trimmed) {
        let valid = ValidatedDomain::try_new(inner_host)
            .ok()
            .filter(|d| !d.is_ip_literal())?;
        let next_qname = https_rr_qname_for_origin(valid.as_str(), Some(port));
        if next_qname == current_qname {
            return None;
        }
        return Some((next_qname, valid.as_str().to_string()));
    }
    ValidatedDomain::try_new(&trimmed)
        .ok()
        .filter(|d| !d.is_ip_literal())
        .map(|d| {
            let s = d.as_str().to_string();
            (s.clone(), s)
        })
}

/// Normalizes a `ServiceMode` (`SvcPriority > 0`) `TargetName`:
/// - `Ok(None)` when `TargetName` is `.` (root) or equals `current_host` (meaning use `current_host`).
/// - `Ok(Some(target_host))` when `TargetName` is a valid distinct DNS hostname.
/// - `Err(())` when `TargetName` is an invalid hostname, attrleaf, or forbidden IP literal (RFC 9460 §2.5.2).
fn normalize_service_target_host(
    raw_target: &Name,
    current_qname: &str,
    current_host: &str,
) -> Result<Option<String>, ()> {
    let raw = raw_target.to_ascii();
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == current_qname || trimmed == current_host {
        return Ok(None);
    }
    if split_https_attrleaf_prefix(&trimmed).is_some() {
        return Err(());
    }
    ValidatedDomain::try_new(&trimmed)
        .ok()
        .filter(|d| !d.is_ip_literal())
        .map(|d| Some(d.as_str().to_string()))
        .ok_or(())
}

#[derive(Default)]
struct EvaluatedHttpsHop {
    telemetry: HttpsRrTelemetry,
    chase_qname: Option<String>,
    winning_service_host: Option<String>,
    candidate_hosts: [Option<String>; 3],
    ipv6_hints: Vec<Ipv6Addr>,
}

fn push_bounded_host(slots: &mut [Option<String>; 3], candidate: &str, skip_origin: &str) {
    if candidate.is_empty() || candidate == skip_origin {
        return;
    }
    if slots.iter().flatten().any(|existing| existing == candidate) {
        return;
    }
    if let Some(empty_slot) = slots.iter_mut().find(|s| s.is_none()) {
        *empty_slot = Some(candidate.to_string());
    }
}

fn evaluate_https_svcb_hop(
    records: &[&SVCB],
    current_qname: &str,
    base_origin_host: &str,
    default_port: u16,
) -> EvaluatedHttpsHop {
    #[derive(Default)]
    struct ParsedServiceRec {
        priority: u16,
        target: Option<String>,
        invalid_target: bool,
        has_duplicate_or_unsorted_key: bool,
        invalid_mandatory: bool,
        malformed_alpn_param: bool,
        has_any_alpn: bool,
        has_h3: bool,
        has_tcp_alpn: bool,
        no_default_alpn: bool,
        has_ech: bool,
        ech_analysis: Option<EchConfigListAnalysis>,
        has_v4_hint: bool,
        v6_hints: Vec<Ipv6Addr>,
        custom_port: Option<u16>,
        has_tls_supported_groups: bool,
        params_empty: bool,
    }

    impl ParsedServiceRec {
        const fn is_rfc9460_usable(&self) -> bool {
            !self.invalid_target
                && !self.has_duplicate_or_unsorted_key
                && !self.invalid_mandatory
                && !self.malformed_alpn_param
                && !(self.no_default_alpn && !self.has_any_alpn)
        }
    }

    let mut out = EvaluatedHttpsHop::default();
    if records.is_empty() {
        return out;
    }
    out.telemetry.record_present = true;

    let clean_qname = current_qname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let current_host = strip_https_attrleaf_prefix(&clean_qname);

    let mut saw_alias_mode = false;
    let mut saw_service_mode = false;
    let mut alias_target: Option<(String, String)> = None;
    let mut parsed_services: Vec<ParsedServiceRec> = Vec::with_capacity(records.len());

    for svcb in records {
        if svcb.svc_priority == 0 {
            saw_alias_mode = true;
            // RFC 9460 §2.4.2: AliasMode MUST NOT target `.`/self and SHOULD NOT carry SvcParams.
            if !svcb.svc_params.is_empty() {
                out.telemetry.has_malformed_alias = true;
            }
            match normalize_alias_target_qname(&svcb.target_name, &clean_qname, current_host) {
                Some(pair) => {
                    if alias_target.is_none() {
                        alias_target = Some(pair);
                    }
                }
                None => {
                    out.telemetry.has_malformed_alias = true;
                }
            }
            continue;
        }

        saw_service_mode = true;
        let (target, invalid_target) =
            match normalize_service_target_host(&svcb.target_name, &clean_qname, current_host) {
                Ok(t) => (t, false),
                Err(()) => (None, true),
            };

        let mut rec = ParsedServiceRec {
            priority: svcb.svc_priority,
            target,
            invalid_target,
            params_empty: svcb.svc_params.is_empty(),
            ..Default::default()
        };

        let mut prev_key_id: Option<u16> = None;
        let mut present_keys = [0u16; 24];
        let mut present_count = 0usize;
        let mut mandatory_keys = [0u16; 16];
        let mut mandatory_count = 0usize;

        for (key, val) in &svcb.svc_params {
            let key_id = u16::from(*key);
            if prev_key_id.is_some_and(|prev| key_id <= prev) {
                rec.has_duplicate_or_unsorted_key = true;
            }
            prev_key_id = Some(key_id);
            if present_count < present_keys.len() {
                present_keys[present_count] = key_id;
                present_count += 1;
            }

            match (key_id, val) {
                // 0 = mandatory (RFC 9460 §7 & §8)
                (0, SvcParamValue::Mandatory(m)) => {
                    if m.0.is_empty() {
                        rec.invalid_mandatory = true;
                    }
                    let mut prev_mand: Option<u16> = None;
                    for req_key in &m.0 {
                        let req_id = u16::from(*req_key);
                        // Standard HTTPS keys understood by RFC 9460 / RFC 9848 clients: 1..=6.
                        if req_id == 0
                            || !(1..=6).contains(&req_id)
                            || prev_mand.is_some_and(|p| req_id <= p)
                        {
                            rec.invalid_mandatory = true;
                        }
                        prev_mand = Some(req_id);
                        if mandatory_count < mandatory_keys.len() {
                            mandatory_keys[mandatory_count] = req_id;
                            mandatory_count += 1;
                        } else {
                            rec.invalid_mandatory = true;
                        }
                    }
                }
                (0, _) => {
                    rec.invalid_mandatory = true;
                }
                // 1 = alpn (RFC 9460 §7.1.1)
                (1, SvcParamValue::Alpn(alpn)) => {
                    if alpn.0.is_empty() {
                        rec.malformed_alpn_param = true;
                    } else {
                        for proto in &alpn.0 {
                            let clean = proto.trim();
                            if clean.is_empty() {
                                rec.malformed_alpn_param = true;
                            } else {
                                rec.has_any_alpn = true;
                                if clean.eq_ignore_ascii_case("h3") {
                                    rec.has_h3 = true;
                                } else if clean.eq_ignore_ascii_case("h2")
                                    || clean.eq_ignore_ascii_case("http/1.1")
                                {
                                    rec.has_tcp_alpn = true;
                                }
                            }
                        }
                    }
                }
                // 2 = no-default-alpn (RFC 9460 §7.1.2)
                (2, _) => {
                    rec.no_default_alpn = true;
                }
                // 3 = port (RFC 9460 §7.2)
                (3, SvcParamValue::Port(p)) => {
                    if *p != default_port && *p >= 1 {
                        rec.custom_port = Some(*p);
                    }
                }
                // 4 = ipv4hint (RFC 9460 §7.3 — filtered through RFC 6890 anti-SSRF guard)
                (4, SvcParamValue::Ipv4Hint(hints)) => {
                    if hints.0.iter().any(|a| is_publicly_auditable_ipv4(a.0)) {
                        rec.has_v4_hint = true;
                    }
                }
                // 5 = ech (RFC 9460 §9 / RFC 9848 §4)
                (5, SvcParamValue::EchConfigList(ech)) => {
                    rec.has_ech = true;
                    rec.ech_analysis = Some(parse_rfc9848_ech_config_list(&ech.0));
                }
                (5, _) => {
                    rec.has_ech = true;
                    rec.ech_analysis = Some(EchConfigListAnalysis::default());
                }
                // 6 = ipv6hint (RFC 9460 §7.3 — filtered for native public GUA, non-NAT64/6to4/Teredo)
                (6, SvcParamValue::Ipv6Hint(hints)) => {
                    for aaaa in &hints.0 {
                        let v6 = aaaa.0;
                        if is_publicly_routable_hint_ipv6(v6) && !rec.v6_hints.contains(&v6) {
                            rec.v6_hints.push(v6);
                        }
                    }
                }
                // 9 = tls-supported-groups (`draft-ietf-tls-svcb-pq-kem`)
                (9, _) => {
                    rec.has_tls_supported_groups = true;
                }
                _ => {}
            }
        }

        for &req_id in &mandatory_keys[..mandatory_count] {
            let present = if present_count <= present_keys.len() {
                present_keys[..present_count].contains(&req_id)
            } else {
                svcb.svc_params.iter().any(|(k, _)| u16::from(*k) == req_id)
            };
            if !present {
                rec.invalid_mandatory = true;
            }
        }

        if rec.has_duplicate_or_unsorted_key {
            out.telemetry.rfc_wire_flags |= HttpsRrTelemetry::WIRE_FLAG_DUPLICATE_SVC_PARAM;
        }
        out.telemetry.has_invalid_mandatory |= rec.invalid_mandatory;
        if rec.no_default_alpn && !rec.has_any_alpn {
            out.telemetry.has_no_default_alpn = true;
            out.telemetry.has_malformed_no_default_alpn = true;
        }

        parsed_services.push(rec);
    }

    if saw_alias_mode && saw_service_mode {
        out.telemetry.rfc_wire_flags |= HttpsRrTelemetry::WIRE_FLAG_MIXED_ALIAS_SERVICE;
        out.telemetry.has_malformed_alias = true;
    }

    parsed_services.sort_by_key(|r| r.priority);

    // RFC 9460 §8: filter down to usable ServiceMode records BEFORE evaluating `any_ech`
    // so invalid mandatory / self-contradictory RRs never lock out valid fallback priorities.
    let usable_any_ech = parsed_services
        .iter()
        .filter(|r| r.is_rfc9460_usable())
        .any(|r| r.has_ech);
    let usable_any_non_ech = parsed_services
        .iter()
        .filter(|r| r.is_rfc9460_usable())
        .any(|r| !r.has_ech);

    out.telemetry.has_ech = usable_any_ech;
    out.telemetry.has_partial_ech = usable_any_ech && usable_any_non_ech;

    let mut effective_count = 0usize;
    let mut any_effective_allows_tcp = false;
    let mut bare_service_target: Option<String> = None;

    // Mozilla `service_info_endpoints`: when `any_ech` is true, non-ECH ServiceInfos are skipped
    for rec in parsed_services
        .iter()
        .filter(|r| r.is_rfc9460_usable())
        .filter(|r| !usable_any_ech || r.has_ech)
    {
        effective_count += 1;
        let effective_rec_host = rec.target.as_deref().unwrap_or(current_host);
        if out.winning_service_host.is_none() {
            out.winning_service_host = Some(effective_rec_host.to_string());
        }
        push_bounded_host(
            &mut out.candidate_hosts,
            effective_rec_host,
            base_origin_host,
        );

        if out.telemetry.custom_port.is_none() {
            out.telemetry.custom_port = rec.custom_port;
        }
        out.telemetry.has_no_default_alpn |= rec.no_default_alpn;
        out.telemetry.advertises_h3 |= rec.has_h3;
        out.telemetry.has_ipv4_hint |= rec.has_v4_hint;
        if rec.has_tls_supported_groups {
            out.telemetry.rfc_wire_flags |= HttpsRrTelemetry::WIRE_FLAG_TLS_SUPPORTED_GROUPS;
        }

        if let Some(ech_info) = rec.ech_analysis {
            if ech_info.is_rfc9848_usable() {
                out.telemetry.has_pq_ech_kem |= ech_info.has_pq_hpke_kem;
                if out.telemetry.ech_kem_id.is_none() {
                    out.telemetry.ech_kem_id = ech_info.primary_kem_id.and_then(NonZeroU16::new);
                }
            } else {
                out.telemetry.has_malformed_ech = true;
                if ech_info.frame_well_formed && ech_info.legacy_draft_count > 0 {
                    out.telemetry.rfc_wire_flags |= HttpsRrTelemetry::WIRE_FLAG_LEGACY_DRAFT_ECH;
                }
            }
        }

        for &v6 in &rec.v6_hints {
            out.telemetry.has_ipv6_hint = true;
            if !out.ipv6_hints.contains(&v6) {
                out.ipv6_hints.push(v6);
            }
        }

        if !rec.no_default_alpn || rec.has_tcp_alpn {
            any_effective_allows_tcp = true;
        }
        if rec.params_empty && bare_service_target.is_none() {
            bare_service_target.clone_from(&rec.target);
        }
    }

    out.telemetry.h3_only_no_default_alpn = effective_count > 0
        && out.telemetry.advertises_h3
        && out.telemetry.has_no_default_alpn
        && !any_effective_allows_tcp;

    out.chase_qname = if parsed_services.is_empty() {
        alias_target.map(|(next_qname, alias_host)| {
            push_bounded_host(&mut out.candidate_hosts, &alias_host, base_origin_host);
            next_qname
        })
    } else if !out.telemetry.advertises_h3 && !out.telemetry.has_ech && !out.telemetry.has_ipv6_hint
    {
        bare_service_target
    } else {
        None
    };

    out
}

/// Pure sans-I/O RFC 9460 & RFC 9848 Type-65 `HTTPS` evaluator matching `mozilla/happy-eyeballs`:
/// 1. Enforces RFC 9460 §2.2 key ordering, §2.4.2 `AliasMode` hygiene, and §8 `mandatory` client-skip rules.
/// 2. Sorts valid `ServiceMode` records by `svc_priority` ascending (`lib.rs:1047`).
/// 3. Applies `any_ech` filtering (`lib.rs:1045`) and RFC 9848 §4 `0xfe0d` `ECHConfigList` inspection.
/// 4. Detects RFC 9460 §2.4.3 self-contradictory `no-default-alpn` without `alpn`.
pub fn evaluate_https_svcb_rdata(
    records: &[&SVCB],
    current_qname: &str,
) -> (HttpsRrTelemetry, Option<String>, Vec<Ipv6Addr>) {
    let clean = current_qname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let (base_host, attr_port) = match split_https_attrleaf_prefix(&clean) {
        Some((h, p)) => (h, p),
        None => (clean.as_str(), 443),
    };
    let mut hop = evaluate_https_svcb_hop(records, &clean, base_host, attr_port);
    if attr_port != 443 {
        hop.telemetry.queried_port_prefix = NonZeroU16::new(attr_port);
    }
    (hop.telemetry, hop.chase_qname, hop.ipv6_hints)
}

/// Bounded 2-hop loop-guarded RFC 9460 `HTTPS` (`AliasMode` + `TargetName`) resolver (`HEv3-06` §4.2.1),
/// supporting non-default origin ports via `_<port>._https.<host>` (RFC 9460 §9.1).
pub async fn inspect_https_record_for_origin(
    resolver: &TokioResolver,
    domain: &str,
    origin_port: Option<u16>,
) -> HttpsLookupOutcome {
    let t0 = Instant::now();
    let raw_clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let (base_host_str, effective_origin_port) = match split_https_attrleaf_prefix(&raw_clean) {
        Some((h, p)) => (
            h.to_string(),
            origin_port
                .or(Some(p))
                .filter(|&port| port != 443 && port >= 1),
        ),
        None => (
            raw_clean,
            origin_port.filter(|&port| port != 443 && port >= 1),
        ),
    };
    let default_port = effective_origin_port.unwrap_or(443);
    let queried_nz_port = effective_origin_port.and_then(NonZeroU16::new);
    let initial_qname = https_rr_qname_for_origin(&base_host_str, effective_origin_port);

    let mut visited: [Option<String>; MAX_HTTPS_ALIAS_HOPS + 1] =
        [Some(initial_qname.clone()), None, None];
    let mut current_qname = initial_qname;
    let mut hops = 0u8;
    let mut final_telemetry = HttpsRrTelemetry {
        queried_port_prefix: queried_nz_port,
        ..Default::default()
    };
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

        let svcb_refs: Vec<&SVCB> = lookup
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

        let hop_port = split_https_attrleaf_prefix(&current_qname).map_or(default_port, |(_, p)| p);
        let mut hop_eval =
            evaluate_https_svcb_hop(&svcb_refs, &current_qname, &base_host_str, hop_port);
        hop_eval.telemetry.queried_port_prefix = queried_nz_port;

        for host in hop_eval.candidate_hosts.iter().flatten() {
            push_bounded_host(&mut fallback_targets, host, &base_host_str);
        }

        // Only promote `primary_service_target` when the winning highest-priority record
        // resolves to a distinct host != `base_host_str` (never letting Priority-2 override Priority-1 `.`).
        if let Some(ref win_host) = hop_eval.winning_service_host {
            primary_service_target = (win_host != &base_host_str).then(|| win_host.clone());
        }

        final_telemetry = hop_eval.telemetry;
        final_hints = hop_eval.ipv6_hints;

        let Some(next_qname) = hop_eval.chase_qname else {
            break;
        };
        if hop_idx >= MAX_HTTPS_ALIAS_HOPS
            || visited.iter().flatten().any(|seen| seen == &next_qname)
        {
            break;
        }

        let next_host = strip_https_attrleaf_prefix(&next_qname).to_string();
        if next_host != base_host_str && primary_service_target.is_none() {
            // RFC 9460 §2.4.2: if the chased AliasMode target publishes A/AAAA with NODATA for HTTPS,
            // clients connect directly to the AliasMode TargetName.
            primary_service_target = Some(next_host.clone());
        }

        hops = hops.saturating_add(1);
        visited[hop_idx + 1] = Some(next_qname.clone());
        effective_target = Some(next_host);
        current_qname = next_qname;
    }

    let elapsed_ms = (t0.elapsed().as_millis() as u64).max(1);
    final_telemetry.alias_hops = hops;
    final_telemetry.lookup_ms = u32::try_from(elapsed_ms).unwrap_or(u32::MAX);

    HttpsLookupOutcome {
        telemetry: final_telemetry,
        effective_target,
        primary_service_target,
        fallback_targets,
        ipv6_hints: final_hints,
        elapsed_ms,
    }
}

/// Bounded 2-hop loop-guarded RFC 9460 `HTTPS` (`AliasMode` + `TargetName`) resolver (`HEv3-06` §4.2.1).
pub async fn inspect_https_record_recursive(
    resolver: &TokioResolver,
    domain: &str,
) -> HttpsLookupOutcome {
    inspect_https_record_for_origin(resolver, domain, None).await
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
    use hickory_resolver::proto::rr::rdata::svcb::{
        Alpn, EchConfigList, IpHint, Mandatory, SvcParamKey,
    };
    use hickory_resolver::proto::rr::rdata::{A, AAAA};
    use proptest::prelude::*;

    use super::*;

    fn build_rfc9848_ech_list(
        version: u16,
        kem_id: u16,
        pk_bytes: &[u8],
        public_name: &[u8],
        extensions: &[u8],
    ) -> Vec<u8> {
        let mut contents =
            Vec::with_capacity(16 + pk_bytes.len() + public_name.len() + extensions.len());
        contents.push(0x42); // config_id
        contents.extend_from_slice(&kem_id.to_be_bytes());
        contents.extend_from_slice(&(pk_bytes.len() as u16).to_be_bytes());
        contents.extend_from_slice(pk_bytes);
        contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len = 4
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
        contents.push(64); // maximum_name_length
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name);
        contents.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        contents.extend_from_slice(extensions);

        let mut entry = Vec::with_capacity(4 + contents.len());
        entry.extend_from_slice(&version.to_be_bytes());
        entry.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        entry.extend_from_slice(&contents);

        let mut list = Vec::with_capacity(2 + entry.len());
        list.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        list.extend_from_slice(&entry);
        list
    }

    #[test]
    fn rfc9460_https_rdata_distinguishes_alias_mode_from_service_mode_and_hints() {
        let alias_svcb = SVCB::new(0, Name::from_ascii("edge.cdn.vn.").unwrap(), vec![]);
        let (alias_tel, alias_target, alias_hints) =
            evaluate_https_svcb_rdata(&[&alias_svcb], "shop.vn");
        assert!(alias_tel.record_present);
        assert!(!alias_tel.has_malformed_alias);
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
        assert!(partial.has_malformed_ech);
        assert!(!partial.has_valid_rfc9848_ech());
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

    #[test]
    fn stage3_rfc9848_ech_wire_parser_handles_pq_hpke_drafts_and_critical_extensions() {
        assert_eq!(https_rr_qname_for_origin("New.Ap.VN.", None), "new.ap.vn");
        assert_eq!(
            https_rr_qname_for_origin("New.Ap.VN.", Some(443)),
            "new.ap.vn"
        );
        assert_eq!(
            https_rr_qname_for_origin("portal.gov.vn", Some(8443)),
            "_8443._https.portal.gov.vn"
        );
        assert_eq!(
            strip_https_attrleaf_prefix("_8443._HTTPS.portal.gov.vn."),
            "portal.gov.vn"
        );

        // 1. Valid RFC 9848 (0xfe0d) X25519 (0x0020, 32 B) ECHConfigList
        let cf_ech =
            build_rfc9848_ech_list(0xfe0d, 0x0020, &[0x42; 32], b"cloudflare-ech.com", &[]);
        let ok_cf = parse_rfc9848_ech_config_list(&cf_ech);
        assert!(ok_cf.is_rfc9848_usable());
        assert_eq!(ok_cf.rfc9848_v1_count, 1);
        assert_eq!(ok_cf.primary_kem_id, Some(0x0020));
        assert!(!ok_cf.has_pq_hpke_kem);

        // 2. Hybrid Post-Quantum HPKE X-Wing / X25519MLKEM768 (0x0030 & 0x647a, 1216 B)
        for pq_kem in [0x0030u16, 0x647au16] {
            let pq_ech =
                build_rfc9848_ech_list(0xfe0d, pq_kem, &[0xAB; 1216], b"pq-ech.transvina.vn", &[]);
            let ok_pq = parse_rfc9848_ech_config_list(&pq_ech);
            assert!(ok_pq.is_rfc9848_usable());
            assert!(ok_pq.has_pq_hpke_kem);
            assert_eq!(ok_pq.primary_kem_id, Some(pq_kem));
        }

        // 3. Wrong X25519 key length (16 B), trailing-dot public_name, or IPv4 public_name -> rejected
        let bad_pk = build_rfc9848_ech_list(0xfe0d, 0x0020, &[0x42; 16], b"ech.vn", &[]);
        assert!(!parse_rfc9848_ech_config_list(&bad_pk).frame_well_formed);

        let trailing_dot = build_rfc9848_ech_list(0xfe0d, 0x0020, &[0x42; 32], b"ech.vn.", &[]);
        assert!(!parse_rfc9848_ech_config_list(&trailing_dot).frame_well_formed);

        let ipv4_pub = build_rfc9848_ech_list(0xfe0d, 0x0020, &[0x42; 32], b"192.0.2.1", &[]);
        assert!(!parse_rfc9848_ech_config_list(&ipv4_pub).frame_well_formed);

        // 4. Duplicate extension types are malformed; unknown critical (0x8001) extension skips config
        let dup_ext = [0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
        let bad_dup = build_rfc9848_ech_list(0xfe0d, 0x0020, &[0x42; 32], b"ech.vn", &dup_ext);
        assert!(!parse_rfc9848_ech_config_list(&bad_dup).frame_well_formed);

        let crit_ext = [0x80, 0x01, 0x00, 0x01, 0xff];
        let skipped_crit =
            build_rfc9848_ech_list(0xfe0d, 0x0020, &[0x42; 32], b"ech.vn", &crit_ext);
        let crit_res = parse_rfc9848_ech_config_list(&skipped_crit);
        assert!(crit_res.frame_well_formed);
        assert!(!crit_res.is_rfc9848_usable());
        assert_eq!(crit_res.critical_ext_skipped_count, 1);

        // 5. Legacy draft version (`0xfe0c`) frames cleanly as legacy draft (not RFC 9848 v1 usable)
        let draft_ech = build_rfc9848_ech_list(0xfe0c, 0x0020, &[0x42; 32], b"ech.vn", &[]);
        let draft_res = parse_rfc9848_ech_config_list(&draft_ech);
        assert!(draft_res.frame_well_formed);
        assert!(!draft_res.is_rfc9848_usable());
        assert_eq!(draft_res.legacy_draft_count, 1);
    }

    #[test]
    fn stage3_rfc9460_mandatory_alias_hygiene_and_priority1_root_precedence(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // 1. Unsupported mandatory key on Priority 1 is skipped without poisoning Priority 2
        let pq_ech =
            build_rfc9848_ech_list(0xfe0d, 0x0030, &[0x22; 1216], b"pq-ech.new.ap.vn", &[]);
        let unknown_key = SvcParamKey::from(65400u16);
        let rejected_p1 = SVCB::new(
            1,
            Name::from_ascii("exp.new.ap.vn.")?,
            vec![
                (
                    SvcParamKey::Mandatory,
                    SvcParamValue::Mandatory(Mandatory(vec![SvcParamKey::Alpn, unknown_key])),
                ),
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_string()])),
                ),
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
                ),
                (unknown_key, SvcParamValue::NoDefaultAlpn),
            ],
        );
        let valid_p2 = SVCB::new(
            2,
            Name::root(),
            vec![
                (
                    SvcParamKey::Mandatory,
                    SvcParamValue::Mandatory(Mandatory(vec![
                        SvcParamKey::Alpn,
                        SvcParamKey::EchConfigList,
                    ])),
                ),
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_string(), "h2".to_string()])),
                ),
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(pq_ech)),
                ),
            ],
        );

        let (tel_port, _, _) =
            evaluate_https_svcb_rdata(&[&rejected_p1, &valid_p2], "_8443._https.new.ap.vn");
        assert_eq!(tel_port.queried_origin_port(), Some(8443));

        let hop = evaluate_https_svcb_hop(
            &[&rejected_p1, &valid_p2],
            "_8443._https.new.ap.vn",
            "new.ap.vn",
            8443,
        );
        assert!(hop.telemetry.has_invalid_mandatory);
        assert!(hop.telemetry.advertises_h3);
        assert!(hop.telemetry.has_ech);
        assert!(hop.telemetry.has_valid_rfc9848_ech());
        assert!(!hop.telemetry.has_malformed_ech);
        assert!(hop.telemetry.has_pq_ech_kem);
        assert_eq!(hop.telemetry.ech_kem_codepoint(), Some(0x0030));
        assert_eq!(hop.winning_service_host.as_deref(), Some("new.ap.vn"));

        // 2. Priority-1 `.` (`Name::root()`) is never overridden by Priority-2 backup CDN,
        // and RFC 1918 private `ipv4hint` (`10.0.0.1`) / 6to4 `ipv6hint` (`2002::1`) are rejected
        let prio1_origin = SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_string(), "h2".to_string()])),
                ),
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![A("10.0.0.1".parse()?)])),
                ),
                (
                    SvcParamKey::Ipv6Hint,
                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA("2002:c000:0201::1".parse()?)])),
                ),
            ],
        );
        let prio2_backup = SVCB::new(
            2,
            Name::from_ascii("backup.cdn.vn.")?,
            vec![(
                SvcParamKey::Alpn,
                SvcParamValue::Alpn(Alpn(vec!["h2".to_string()])),
            )],
        );
        let multi_hop = evaluate_https_svcb_hop(
            &[&prio2_backup, &prio1_origin],
            "viettel.vn",
            "viettel.vn",
            443,
        );
        assert_eq!(
            multi_hop.winning_service_host.as_deref(),
            Some("viettel.vn")
        );
        assert_eq!(
            multi_hop.candidate_hosts[0].as_deref(),
            Some("backup.cdn.vn")
        );
        assert!(!multi_hop.telemetry.has_ipv4_hint);
        assert!(!multi_hop.telemetry.has_ipv6_hint);

        // 3. Malformed AliasMode (`HTTPS 0 . alpn="h3"`) flags `has_malformed_alias` and does not advertise H3
        let bad_alias = SVCB::new(
            0,
            Name::root(),
            vec![(
                SvcParamKey::Alpn,
                SvcParamValue::Alpn(Alpn(vec!["h3".to_string()])),
            )],
        );
        let (alias_t, next_hop, _) = evaluate_https_svcb_rdata(&[&bad_alias], "broken-alias.vn");
        assert!(alias_t.has_malformed_alias);
        assert!(!alias_t.advertises_h3);
        assert!(next_hop.is_none());

        Ok(())
    }

    proptest! {
        #[test]
        fn rfc9848_ech_and_attrleaf_parsers_never_panic_on_arbitrary_inputs(
            raw in prop::collection::vec(any::<u8>(), 0..512),
            qname in "\\PC*",
            port in any::<Option<u16>>(),
        ) {
            let _ = parse_rfc9848_ech_config_list(&raw);
            let _ = is_valid_rfc9848_public_name(&raw);
            let _ = split_https_attrleaf_prefix(&qname);
            let _ = strip_https_attrleaf_prefix(&qname);
            let _ = https_rr_qname_for_origin(&qname, port);
        }

        #[test]
        fn valid_synthesized_rfc9848_ech_configs_always_parse_as_usable(
            pub_host in "[a-z0-9]{1,16}\\.[a-z]{2,5}",
            kem_choice in 0u8..3u8,
        ) {
            let (kem_id, pk) = match kem_choice {
                0 => (0x0020u16, vec![0x5Au8; 32]),
                1 => (0x0030u16, vec![0x5Au8; 1216]),
                _ => (0x647au16, vec![0x5Au8; 1216]),
            };
            let wire = build_rfc9848_ech_list(0xfe0d, kem_id, &pk, pub_host.as_bytes(), &[]);
            let res = parse_rfc9848_ech_config_list(&wire);
            prop_assert!(res.is_rfc9848_usable());
            prop_assert_eq!(res.rfc9848_v1_count, 1);
            prop_assert_eq!(res.has_pq_hpke_kem, kem_choice > 0);
            prop_assert_eq!(res.primary_kem_id, Some(kem_id));
        }
    }
}
