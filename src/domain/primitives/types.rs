// src/domain/primitives/types.rs

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::domain::errors::AuditError;
use crate::domain::locality::RouteLocalityReport;
use crate::domain::metrics::RollingWindowMetrics;
use crate::domain::pqc::{DualStackPqcMatrix, MxIpv6Status};

/// IETF `draft-ietf-happy-happyeyeballs-v3-06` §4.1, §4.2 & §10:
/// Recommended `Resolution Delay` lowered from 50ms (RFC 8305) to 25ms.
pub const HEV3_RESOLUTION_DELAY_MS: u64 = 25;

/// Maximum recursive RFC 9460 `AliasMode` (`SvcPriority=0`) / `TargetName` hops (`P0-3`).
pub const MAX_HTTPS_ALIAS_HOPS: usize = 2;

/// True only for routable IANA Global Unicast IPv6 (`2000::/3`), rejecting loopback (`::1`),
/// link-local (`fe80::/10`), ULA LAN/VPN bridges (`fc00::/7`), and documentation (`2001:db8::/32`).
#[inline]
pub fn is_global_unicast_ipv6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    (seg[0] & 0xe000) == 0x2000 && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
}

/// True only for publicly routable IPv4 unicast targets (RFC 6890), blocking RFC 1918 LANs,
/// loopback (`127.0.0.0/8`), CGNAT (`100.64.0.0/10`), cloud IMDS/link-local (`169.254.0.0/16`),
/// benchmarking (`198.18.0.0/15`), TEST-NET documentation blocks, and multicast/reserved ranges.
#[inline]
#[must_use]
pub const fn is_publicly_auditable_ipv4(v4: Ipv4Addr) -> bool {
    match v4.octets() {
        [0, ..]
        | [10, ..]
        | [127, ..]
        | [169, 254, ..]
        | [192, 0, 0, ..]
        | [192, 0, 2, ..]
        | [192, 88, 99, ..]
        | [192, 168, ..]
        | [198, 18 | 19, ..]
        | [198, 51, 100, ..]
        | [203, 0, 113, ..]
        | [224..=255, ..] => false,
        [100, b, ..] if (b & 0b1100_0000) == 0b0100_0000 => false,
        [172, b, ..] if b >= 16 && b <= 31 => false,
        _ => true,
    }
}

/// RFC 6052 §2.1 (`64:ff9b::/96` Well-Known Prefix) & RFC 8215 (`64:ff9b:1::/48` Local-Use NAT64).
/// Synthesized NAT64 addresses translate IPv4 endpoints and MUST NOT count as native IPv6.
#[inline]
pub const fn is_nat64_ipv6(ip: Ipv6Addr) -> bool {
    matches!(
        ip.segments(),
        [0x0064, 0xff9b, 0, 0, 0, 0, _, _] | [0x0064, 0xff9b, 0x0001, _, _, _, _, _]
    )
}

/// Checks `64:ff9b::/96`, `64:ff9b:1::/48`, and any auto-discovered carrier DNS64 `/96` prefix.
#[inline]
pub fn is_synthesized_nat64_aaaa(ip: Ipv6Addr, custom_pref96: Option<[u16; 6]>) -> bool {
    if is_nat64_ipv6(ip) {
        return true;
    }
    if let Some(pref) = custom_pref96 {
        return ip.segments()[..6] == pref;
    }
    false
}

/// All VNNIC second-level `.vn` public suffixes under Circular 48/2025/TT-BKHCN (Art. 5 & Appendix I)
/// and Mozilla PSL (Nov 2026): 18 functional SLDs (`.ap.vn`, `.ad.vn`, `.on.vn`, `.io.vn`, `.ai.vn`,
/// `.id.vn`, etc.) + 64 provincial/municipal administrative SLDs (`.hanoi.vn`, `.hue.vn`, etc.).
#[inline]
pub(super) fn is_vnnic_second_level_suffix(second: &str) -> bool {
    matches!(
        second,
        // 18 Functional second-level .vn registries
        "ac" | "ad"
            | "ai"
            | "ap"
            | "biz"
            | "com"
            | "edu"
            | "gov"
            | "health"
            | "id"
            | "info"
            | "int"
            | "io"
            | "name"
            | "net"
            | "on"
            | "org"
            | "pro"
            // 64 Administrative / provincial second-level .vn registries (Appendix I & legacy PSL)
            | "angiang"
            | "bacgiang"
            | "backan"
            | "baclieu"
            | "bacninh"
            | "baria-vungtau"
            | "bentre"
            | "binhdinh"
            | "binhduong"
            | "binhphuoc"
            | "binhthuan"
            | "camau"
            | "cantho"
            | "caobang"
            | "daklak"
            | "daknong"
            | "danang"
            | "dienbien"
            | "dongnai"
            | "dongthap"
            | "gialai"
            | "hagiang"
            | "haiduong"
            | "haiphong"
            | "hanam"
            | "hanoi"
            | "hatinh"
            | "haugiang"
            | "hoabinh"
            | "hue"
            | "hungyen"
            | "khanhhoa"
            | "kiengiang"
            | "kontum"
            | "laichau"
            | "lamdong"
            | "langson"
            | "laocai"
            | "longan"
            | "namdinh"
            | "nghean"
            | "ninhbinh"
            | "ninhthuan"
            | "phutho"
            | "phuyen"
            | "quangbinh"
            | "quangnam"
            | "quangngai"
            | "quangninh"
            | "quangtri"
            | "soctrang"
            | "sonla"
            | "tayninh"
            | "thaibinh"
            | "thainguyen"
            | "thanhhoa"
            | "thanhphohochiminh"
            | "thuathienhue"
            | "tiengiang"
            | "travinh"
            | "tuyenquang"
            | "vinhlong"
            | "vinhphuc"
            | "yenbai"
    )
}

fn is_two_label_public_suffix(second: &str, tld: &str) -> bool {
    match tld {
        // VNNIC Circular 24/2015 & Circular 20/2023 (.vn second-level registries)
        "vn" => is_vnnic_second_level_suffix(second),
        "sg" | "au" | "my" | "hk" | "tw" | "cn" => {
            matches!(
                second,
                "com" | "net" | "org" | "edu" | "gov" | "idv" | "per"
            )
        }
        "uk" | "jp" | "kr" | "id" | "th" | "nz" | "in" => {
            matches!(
                second,
                "co" | "or" | "ne" | "ac" | "go" | "org" | "gov" | "edu" | "in"
            )
        }
        _ => false,
    }
}

/// Extracts the registrable zone apex (`&str` slice, zero heap allocations) for MX, NS,
/// and parent-TLD Glue lookups while preserving the full hostname for Web AAAA/L7 probes.
pub fn zone_apex_for_delegation(host: &str) -> &str {
    let clean = host.trim_end_matches('.');
    if clean.is_empty() || clean.contains(':') {
        return clean;
    }

    let mut dot_positions = clean.rmatch_indices('.').map(|(idx, _)| idx);
    let Some(last_dot) = dot_positions.next() else {
        return clean;
    };
    let Some(second_last_dot) = dot_positions.next() else {
        return clean;
    };

    let tld = &clean[last_dot + 1..];
    let second_level = &clean[second_last_dot + 1..last_dot];

    if is_two_label_public_suffix(second_level, tld) {
        match dot_positions.next() {
            Some(third_last_dot) => &clean[third_last_dot + 1..],
            None => clean,
        }
    } else {
        &clean[second_last_dot + 1..]
    }
}

/// HEv3-06 §4.2: Flags unhinted `AAAA` lag exceeding the 25ms `Resolution Delay`.
#[inline]
pub fn has_unhinted_aaaa_resolution_skew(
    a_lookup_ms: Option<u64>,
    aaaa_lookup_ms: Option<u64>,
    has_valid_ipv6_hint: bool,
) -> Option<u64> {
    if has_valid_ipv6_hint {
        return None;
    }
    let skew = aaaa_lookup_ms?.saturating_sub(a_lookup_ms?);
    (skew > HEV3_RESOLUTION_DELAY_MS).then_some(skew)
}

/// HEv3-06 §5.1: Flags `ipv6hint` values that have zero `AAAA` backing or zero overlap with `AAAA`.
#[inline]
pub fn has_stale_or_divergent_ipv6_hint(
    ipv6_hints: &[Ipv6Addr],
    authoritative_aaaa: &[Ipv6Addr],
) -> bool {
    if ipv6_hints.is_empty() {
        return false;
    }
    if authoritative_aaaa.is_empty() {
        return true;
    }
    !ipv6_hints
        .iter()
        .any(|hint| authoritative_aaaa.contains(hint))
}

/// Formats an honest Vantage-Point diagnosis when target has AAAA, but the auditor host is IPv4-only.
pub fn format_vantage_ipv4_only_diagnosis(
    mx_ready: bool,
    ns_ready: bool,
    glue_ready: bool,
    https_rr: &HttpsRrTelemetry,
) -> String {
    let h3_note = if https_rr.advertises_h3 {
        " + HTTPS alpn=h3"
    } else {
        ""
    };
    let mut dns_gaps = Vec::new();
    if !mx_ready {
        dns_gaps.push("MX lacks AAAA");
    }
    if !ns_ready {
        dns_gaps.push("NS lacks AAAA");
    }
    if !glue_ready {
        dns_gaps.push("Parent TLD Glue missing");
    }

    if dns_gaps.is_empty() {
        format!(
            "WARN [VANTAGE-IPV4-ONLY]: All DNS IPv6 gates passed (AAAA{h3_note}, MX, NS, TLD Glue), but this auditor host lacks outbound IPv6 routing — active Layer-7 IPv6 QUIC/TLS probe skipped."
        )
    } else {
        format!(
            "WARN [VANTAGE-IPV4-ONLY]: Web AAAA{h3_note} present ({}), and this auditor host lacks outbound IPv6 routing — active Layer-7 IPv6 probe skipped.",
            dns_gaps.join("; ")
        )
    }
}

/// Zero-allocation DNS `HTTPS` (SVCB Type 65, RFC 9460) & resolution-delay telemetry (Gate 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpsRrTelemetry {
    pub record_present: bool,
    pub query_timed_out: bool,
    pub lookup_ms: u64,
    #[serde(default)]
    pub a_lookup_ms: Option<u64>,
    #[serde(default)]
    pub aaaa_lookup_ms: Option<u64>,
    pub advertises_h3: bool,
    pub has_ipv6_hint: bool,
    pub has_ipv4_hint: bool,
    pub has_ech: bool,
    pub wasted_first_visit_h3_rtt: bool,
    #[serde(default)]
    pub has_partial_ech: bool,
    #[serde(default)]
    pub has_malformed_no_default_alpn: bool,
    #[serde(default)]
    pub has_no_default_alpn: bool,
    #[serde(default)]
    pub h3_only_no_default_alpn: bool,
    #[serde(default)]
    pub https_skew_ms: Option<u64>,
    #[serde(default)]
    pub alias_hops: u8,
    #[serde(default)]
    pub has_stale_ipv6_hint: bool,
    #[serde(default)]
    pub nat64_synthesized: bool,
    #[serde(default)]
    pub custom_port: Option<u16>,
}

impl HttpsRrTelemetry {
    /// True when HTTP/3 works on UDP/443 (or via `Alt-Svc`), yet DNS omits `HTTPS alpn="h3"`.
    pub const fn wastes_first_visit_h3_rtt(self, quic_or_alt_svc_active: bool) -> bool {
        quic_or_alt_svc_active && !self.advertises_h3
    }

    /// True when `HTTPS` publishes `ipv4hint` without `ipv6hint`, biasing HEv3 away from IPv6.
    pub const fn has_asymmetric_v4_only_hint(self) -> bool {
        self.has_ipv4_hint && !self.has_ipv6_hint
    }

    /// Returns `Some(lag_ms)` if `AAAA` arrived slower than `A` by more than `resolution_delay_ms`.
    /// Stale/divergent `ipv6hint`s (`has_stale_ipv6_hint`) do NOT mask real `AAAA` resolution lag.
    pub const fn aaaa_resolution_skew_ms(self, resolution_delay_ms: u64) -> Option<u64> {
        if self.has_ipv6_hint && !self.has_stale_ipv6_hint {
            return None;
        }
        match (self.a_lookup_ms, self.aaaa_lookup_ms) {
            (Some(a_ms), Some(aaaa_ms)) => {
                let lag = aaaa_ms.saturating_sub(a_ms);
                if lag > resolution_delay_ms {
                    Some(lag)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Reconciles `has_stale_ipv6_hint` and `https_skew_ms` against `mozilla/happy-eyeballs` `delay()`:
    /// Browsers gate connection startup on `DnsRecordType::Https` even when `HTTPS` returns `NODATA`,
    /// starting the 25ms `Resolution Delay` timer from `min(aaaa_lookup_ms, a_lookup_ms)`.
    pub fn reconcile_p0_hints_and_skew(
        &mut self,
        ipv6_hints: &[Ipv6Addr],
        authoritative_aaaa: &[Ipv6Addr],
        https_elapsed_ms: u64,
    ) {
        self.has_stale_ipv6_hint = has_stale_or_divergent_ipv6_hint(ipv6_hints, authoritative_aaaa);

        let earliest_addr_ms = match (self.aaaa_lookup_ms, self.a_lookup_ms) {
            (Some(v6_ms), Some(v4_ms)) => Some(v6_ms.min(v4_ms)),
            (Some(v6_ms), None) => Some(v6_ms),
            (None, Some(v4_ms)) => Some(v4_ms),
            (None, None) => None,
        };

        if let Some(addr_ms) = earliest_addr_ms {
            let h_skew = https_elapsed_ms.saturating_sub(addr_ms);
            if h_skew > HEV3_RESOLUTION_DELAY_MS {
                self.https_skew_ms = Some(h_skew);
            }
        }
    }
}

/// Firefox Glean / GLAM end-to-end connection latency percentiles (`end_to_end_time_succeeded`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlamLatencyTier {
    DomesticTier1P25,
    GlobalMedianP50,
    RegionalP75,
    SlowTailOverP75,
}

impl GlamLatencyTier {
    pub const fn from_ms(elapsed_ms: u64) -> Self {
        match elapsed_ms {
            0..=40 => Self::DomesticTier1P25,
            41..=74 => Self::GlobalMedianP50,
            75..=161 => Self::RegionalP75,
            _ => Self::SlowTailOverP75,
        }
    }

    pub const fn as_badge(self) -> &'static str {
        match self {
            Self::DomesticTier1P25 => "GLAM P25 <=40ms Domestic Tier-1",
            Self::GlobalMedianP50 => "GLAM P50 <=74ms",
            Self::RegionalP75 => "GLAM P75 <=161ms Regional",
            Self::SlowTailOverP75 => "GLAM >P75 Slow Tail",
        }
    }
}

/// GLAM-aligned Happy Eyeballs v3 socket attempt accounting (Gate 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hev3RaceMetrics {
    pub attempts_fired: u8,
    pub winning_attempt: Option<u8>,
    pub cancelled_attempts: u8,
    pub glam_tier: Option<GlamLatencyTier>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ValidatedDomain(String);

impl ValidatedDomain {
    /// Parse, don't validate: sanitizes dirty URLs or bracketed IPv6 literals at the edge.
    ///
    /// # Examples
    ///
    /// ```
    /// use ipv6_audit::domain::primitives::ValidatedDomain;
    ///
    /// let target = ValidatedDomain::try_new("[https://viettel.vn/cloud?utm=1](https://viettel.vn/cloud?utm=1)").unwrap();
    /// assert_eq!(target.as_str(), "viettel.vn");
    ///
    /// let ipv6_target = ValidatedDomain::try_new("[http://[2001:db8::1]:8080/index.html](http://[2001:db8::1]:8080/index.html)").unwrap();
    /// assert_eq!(ipv6_target.as_str(), "2001:db8::1");
    /// ```
    pub fn try_new(raw: &str) -> Result<Self, AuditError> {
        let trimmed = raw.trim().to_lowercase();

        // 0. Unwrap Markdown links (`[label](https://domain.vn/path)`) with zero allocations
        let candidate = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(')'))
            .and_then(|s| s.rsplit_once("]("))
            .map(|(_, url)| url.trim())
            .unwrap_or(trimmed.as_str());

        // 1. Strip protocol schemes
        let mut host = candidate
            .strip_prefix("https://")
            .or_else(|| candidate.strip_prefix("http://"))
            .unwrap_or(candidate);

        // 2. Strip paths, queries, and fragments
        host = host.split(['/', '?', '#']).next().unwrap_or(host);

        // 3. Handle IPv6 brackets and ports
        let is_ipv6_literal = if host.starts_with('[') {
            let Some(end_bracket) = host.find(']') else {
                return Err(AuditError::InvalidDomain(raw.to_string()));
            };
            host = &host[1..end_bracket];
            true
        } else {
            host = host.split(':').next().unwrap_or(host).trim_end_matches('.');
            false
        };

        // 4. Final invariant checks
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            return Err(AuditError::InvalidDomain(raw.to_string()));
        }

        if is_ipv6_literal {
            if !host.contains(':') {
                return Err(AuditError::InvalidDomain(raw.to_string()));
            }
        } else if !host.contains('.') || host.split('.').any(str::is_empty) {
            return Err(AuditError::InvalidDomain(raw.to_string()));
        }

        Ok(Self(host.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_ip_literal(&self) -> bool {
        self.0.contains(':')
    }
}

/// Canonical Gate-3 Happy Eyeballs v3 verdict preserved across Domain, DTO, Web JSON, CSV, and PDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hev3Verdict {
    Ipv4OnlyNoAaaa,
    VantageIpv4Only,
    OptimalQuic,
    SlowQuicAfterStagger,
    QuicRejectedFastTcp,
    QuicTrap,
    CleanTcp,
    WastedFirstVisitH3,
    AltSvcQuicTrap,
    Layer7Rejected,
    BlackholeTimeout,
}

/// Deterministic outcome of racing IPv6 UDP/QUIC against delayed IPv6 TCP fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hev3Outcome {
    QuicConnected {
        elapsed_ms: u64,
        beat_timer: bool,
    },
    TcpFastFallback {
        elapsed_ms: u64,
    },
    TcpAfterQuicTrap {
        elapsed_ms: u64,
        wasted_stall_ms: u64,
    },
    BothFailed {
        elapsed_ms: u64,
    },
    BlackholeTimeout {
        timeout_ms: u64,
    },
}

impl Hev3Outcome {
    pub const fn to_race_metrics(self) -> Hev3RaceMetrics {
        match self {
            Self::QuicConnected {
                elapsed_ms,
                beat_timer: true,
            } => Hev3RaceMetrics {
                attempts_fired: 1,
                winning_attempt: Some(1),
                cancelled_attempts: 0,
                glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
            },
            Self::QuicConnected {
                elapsed_ms,
                beat_timer: false,
            } => Hev3RaceMetrics {
                attempts_fired: 2,
                winning_attempt: Some(1),
                cancelled_attempts: 1,
                glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
            },
            Self::TcpFastFallback { elapsed_ms } => Hev3RaceMetrics {
                attempts_fired: 2,
                winning_attempt: Some(2),
                cancelled_attempts: 0,
                glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
            },
            Self::TcpAfterQuicTrap { elapsed_ms, .. } => Hev3RaceMetrics {
                attempts_fired: 2,
                winning_attempt: Some(2),
                cancelled_attempts: 1,
                glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
            },
            Self::BothFailed { .. } => Hev3RaceMetrics {
                attempts_fired: 2,
                winning_attempt: None,
                cancelled_attempts: 0,
                glam_tier: None,
            },
            Self::BlackholeTimeout { .. } => Hev3RaceMetrics {
                attempts_fired: 2,
                winning_attempt: None,
                cancelled_attempts: 2,
                glam_tier: None,
            },
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DomainReport {
    pub domain: ValidatedDomain,
    pub resolved_ipv4: Option<Ipv4Addr>,
    pub resolved_ipv6: Option<Ipv6Addr>,
    pub web_ipv6_ready: bool,
    pub web_ipv6_reachable: bool,
    pub mx_ipv6_ready: bool,
    #[serde(default)]
    pub mx_status: MxIpv6Status,
    pub ns_ipv6_ready: bool,
    pub strict_glue_ready: Option<bool>,
    pub probe_rtt_ms: Option<u64>,
    pub fallback_penalty_ms: Option<u64>,
    pub hev3_verdict: Hev3Verdict,
    pub vulnerability_status: String,
    pub https_rr: HttpsRrTelemetry,
    pub hev3_race: Option<Hev3RaceMetrics>,
    pub rolling_metrics: Option<RollingWindowMetrics>,
    pub route_locality: Option<RouteLocalityReport>,
    #[serde(default)]
    pub pqc_matrix: Option<DualStackPqcMatrix>, // New for Post-Quantum Cryptography.
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn test_validated_domain_never_panics(raw_input in "\\PC*") {
            let _ = ValidatedDomain::try_new(&raw_input);
        }

        #[test]
        fn test_valid_domains_are_accepted(domain in "[a-z0-9-]+\\.[a-z]{2,4}") {
            let validated = ValidatedDomain::try_new(&domain);
            prop_assert!(validated.is_ok());
            if let Ok(valid_domain) = validated {
                prop_assert_eq!(valid_domain.as_str(), domain.as_str());
            }
        }

        #[test]
        fn test_fuzz_ipv6_bracket_extraction(
            ip in "[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){7}",
            port in 1..65535u16,
            path in "/[a-z0-9]+"
        ) {
            let raw_url = format!("https://[{ip}]:{port}{path}");
            let validated = ValidatedDomain::try_new(&raw_url);
            prop_assert!(validated.is_ok());
            if let Ok(extracted) = validated {
                let expected_ip = ip.to_lowercase();
                prop_assert_eq!(extracted.as_str(), expected_ip.as_str());
            }
        }

        #[test]
        fn p0_nat64_bitmask_never_matches_global_unicast_2000_slash_3(
            s0 in 0x2000u16..=0x3fffu16,
            s1 in any::<u16>(),
            s2 in any::<u16>(),
            s3 in any::<u16>(),
            tail in any::<u64>(),
        ) {
            let ip = Ipv6Addr::new(
                s0, s1, s2, s3,
                (tail >> 48) as u16,
                (tail >> 32) as u16,
                (tail >> 16) as u16,
                tail as u16,
            );
            prop_assert!(!is_nat64_ipv6(ip));
        }
    }

    #[test]
    fn global_unicast_ipv6_guard_rejects_non_routable_prefixes() {
        assert!(is_global_unicast_ipv6("2001:ee0:4f9b::1".parse().unwrap()));
        assert!(is_global_unicast_ipv6("2402:800:6105::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fd00:1234::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn vantage_ipv4_only_formatter_preserves_dns_gate_findings() {
        let h3_tel = HttpsRrTelemetry {
            record_present: true,
            advertises_h3: true,
            ..HttpsRrTelemetry::default()
        };
        let all_ok = format_vantage_ipv4_only_diagnosis(true, true, true, &h3_tel);
        assert!(all_ok.starts_with("WARN [VANTAGE-IPV4-ONLY]: All DNS IPv6 gates passed"));
        assert!(all_ok.contains("HTTPS alpn=h3"));

        let with_gaps = format_vantage_ipv4_only_diagnosis(false, true, false, &h3_tel);
        assert!(with_gaps.contains("MX lacks AAAA"));
        assert!(with_gaps.contains("Parent TLD Glue missing"));
    }

    #[test]
    fn test_dirty_urls_and_vnnic_zone_apex_extraction() {
        let domain1 =
            ValidatedDomain::try_new("  https://nordangliaeducation.com/bis-hanoi  ").unwrap();
        assert_eq!(domain1.as_str(), "nordangliaeducation.com");

        let domain2 = ValidatedDomain::try_new("http://viettel.vn?utm_source=sales").unwrap();
        assert_eq!(domain2.as_str(), "viettel.vn");

        let domain3 = ValidatedDomain::try_new("saomocmedia.com/").unwrap();
        assert_eq!(domain3.as_str(), "saomocmedia.com");

        assert_eq!(zone_apex_for_delegation("www.canhcam.vn"), "canhcam.vn");
        assert_eq!(zone_apex_for_delegation("web.kiotviet.vn"), "kiotviet.vn");
        assert_eq!(zone_apex_for_delegation("ebank.vcb.com.vn"), "vcb.com.vn");
        assert_eq!(
            zone_apex_for_delegation("api.v2.dichvucong.gov.vn"),
            "dichvucong.gov.vn"
        );
        assert_eq!(
            zone_apex_for_delegation("app.startup.io.vn"),
            "startup.io.vn"
        );
        // Circular 48/2025/TT-BKHCN Nov 2026 suffixes (.ap.vn, .ad.vn, .on.vn, .hue.vn)
        assert_eq!(zone_apex_for_delegation("new.ap.vn"), "new.ap.vn");
        assert_eq!(zone_apex_for_delegation("ip6.new.ap.vn"), "new.ap.vn");
        assert_eq!(zone_apex_for_delegation("reflect.new.ap.vn"), "new.ap.vn");
        assert_eq!(zone_apex_for_delegation("shop.brand.on.vn"), "brand.on.vn");
        assert_eq!(
            zone_apex_for_delegation("media.agency.ad.vn"),
            "agency.ad.vn"
        );
        assert_eq!(
            zone_apex_for_delegation("dichvucong.hue.vn"),
            "dichvucong.hue.vn"
        );
    }

    #[test]
    fn test_regression_issue_42_bracketed_ipv6() {
        let url = "https://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:443/dashboard";
        let target = ValidatedDomain::try_new(url)
            .expect("Engine incorrectly rejected a valid IPv6 literal");
        assert_eq!(target.as_str(), "2001:0db8:85a3:0000:0000:8a2e:0370:7334");
    }

    #[test]
    fn resolution_skew_flags_slow_aaaa_when_unhinted_or_stale_hint() {
        let mut tel = HttpsRrTelemetry {
            a_lookup_ms: Some(6),
            aaaa_lookup_ms: Some(42),
            ..HttpsRrTelemetry::default()
        };
        assert_eq!(tel.aaaa_resolution_skew_ms(25), Some(36));
        assert_eq!(tel.aaaa_resolution_skew_ms(50), None);

        tel.has_ipv6_hint = true;
        assert_eq!(tel.aaaa_resolution_skew_ms(25), None);

        // Stale/divergent ipv6hint MUST NOT mask real AAAA resolution skew
        tel.has_stale_ipv6_hint = true;
        assert_eq!(tel.aaaa_resolution_skew_ms(25), Some(36));
    }

    #[test]
    fn glam_latency_tier_boundaries_match_firefox_percentiles() {
        assert_eq!(
            GlamLatencyTier::from_ms(12),
            GlamLatencyTier::DomesticTier1P25
        );
        assert_eq!(
            GlamLatencyTier::from_ms(40),
            GlamLatencyTier::DomesticTier1P25
        );
        assert_eq!(
            GlamLatencyTier::from_ms(41),
            GlamLatencyTier::GlobalMedianP50
        );
        assert_eq!(
            GlamLatencyTier::from_ms(74),
            GlamLatencyTier::GlobalMedianP50
        );
        assert_eq!(GlamLatencyTier::from_ms(120), GlamLatencyTier::RegionalP75);
        assert_eq!(
            GlamLatencyTier::from_ms(162),
            GlamLatencyTier::SlowTailOverP75
        );
    }

    #[test]
    fn p0_nat64_guard_catches_rfc6052_rfc8215_and_custom_dns64_prefixes() {
        let wkp: Ipv6Addr = "64:ff9b::192.0.2.33".parse().unwrap();
        let local_nat64: Ipv6Addr = "64:ff9b:1:ff00::203.0.113.5".parse().unwrap();
        let google_dns64: Ipv6Addr = "2001:4860:4860::6464:c000:0201".parse().unwrap();
        let native_fpt: Ipv6Addr = "2405:4803:fcde::1".parse().unwrap();

        assert!(is_nat64_ipv6(wkp));
        assert!(is_nat64_ipv6(local_nat64));
        assert!(!is_nat64_ipv6(native_fpt));

        let custom_pref = Some([0x2001, 0x4860, 0x4860, 0, 0, 0x6464]);
        assert!(is_synthesized_nat64_aaaa(google_dns64, custom_pref));
        assert!(!is_synthesized_nat64_aaaa(native_fpt, custom_pref));
    }

    #[test]
    fn p0_hev3_06_25ms_skew_and_stale_ipv6hint_evaluators() {
        assert_eq!(
            has_unhinted_aaaa_resolution_skew(Some(8), Some(38), false),
            Some(30)
        );
        assert_eq!(
            has_unhinted_aaaa_resolution_skew(Some(8), Some(28), false),
            None
        );
        assert_eq!(
            has_unhinted_aaaa_resolution_skew(Some(8), Some(38), true),
            None
        );

        let hint: Ipv6Addr = "2606:4700::1".parse().unwrap();
        let rotated_aaaa: Ipv6Addr = "2400:cb00::99".parse().unwrap();
        assert!(has_stale_or_divergent_ipv6_hint(&[hint], &[]));
        assert!(has_stale_or_divergent_ipv6_hint(&[hint], &[rotated_aaaa]));
        assert!(!has_stale_or_divergent_ipv6_hint(
            &[hint],
            &[hint, rotated_aaaa]
        ));
    }
}
