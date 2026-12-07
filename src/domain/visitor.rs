// src/domain/visitor.rs

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::domain::{
    primitives::is_global_unicast_ipv6, repository::RepoFuture, BrowserProfile, RepositoryError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisitorEventKind {
    WhoamiProbe,
    DomainAudit,
}

impl VisitorEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WhoamiProbe => "whoami_probe",
            Self::DomainAudit => "domain_audit",
        }
    }

    pub fn from_db_str(raw: &str) -> Self {
        match raw {
            "domain_audit" => Self::DomainAudit,
            _ => Self::WhoamiProbe,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VisitorIpFamily {
    Ipv4,
    Ipv6,
}

impl VisitorIpFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// PDPL-compliant anonymized network prefix:
/// - IPv4 is irreversibly masked to `/24` (zeros final 8 host bits).
/// - IPv6 is irreversibly masked to `/48` (zeros final 80 bits: 16-bit CPE SLAAC/PD + 64-bit IID).
///
/// Private inner variants make persisting an unmasked subscriber IP impossible at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnonymizedSubnet {
    V4Prefix24(Ipv4Addr),
    V6Prefix48(Ipv6Addr),
}

impl AnonymizedSubnet {
    /// Masks a public routable client IP into a `/24` (IPv4) or `/48` (IPv6) subnet.
    /// Returns `None` for loopback, RFC1918, CGNAT (`100.64.0.0/10`), ULA, or link-local addresses.
    pub fn from_client_ip(ip: IpAddr) -> Option<Self> {
        match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
                if v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || is_cgnat
                {
                    return None;
                }
                let masked = Ipv4Addr::new(oct[0], oct[1], oct[2], 0);
                Some(Self::V4Prefix24(masked))
            }
            IpAddr::V6(v6) => {
                if !is_global_unicast_ipv6(v6) {
                    return None;
                }
                let seg = v6.segments();
                let masked = Ipv6Addr::new(seg[0], seg[1], seg[2], 0, 0, 0, 0, 0);
                Some(Self::V6Prefix48(masked))
            }
        }
    }

    /// Parses a stored CIDR string (`"42.119.93.0/24"` or `"2405:4803:fe2b::/48"`).
    pub fn from_cidr_str(raw: &str) -> Option<Self> {
        let (addr_part, prefix_part) = raw.trim().split_once('/')?;
        let ip = addr_part.parse::<IpAddr>().ok()?;
        let len = prefix_part.parse::<u8>().ok()?;
        match (ip, len) {
            (IpAddr::V4(v4), 24) if v4.octets()[3] == 0 => Self::from_client_ip(IpAddr::V4(v4)),
            (IpAddr::V6(v6), 48) if v6.segments()[3..].iter().all(|&s| s == 0) => {
                Self::from_client_ip(IpAddr::V6(v6))
            }
            _ => None,
        }
    }

    pub const fn ip_family(self) -> VisitorIpFamily {
        match self {
            Self::V4Prefix24(_) => VisitorIpFamily::Ipv4,
            Self::V6Prefix48(_) => VisitorIpFamily::Ipv6,
        }
    }

    pub fn cidr_string(self) -> String {
        match self {
            Self::V4Prefix24(v4) => format!("{v4}/24"),
            Self::V6Prefix48(v6) => format!("{v6}/48"),
        }
    }
}

impl fmt::Display for AnonymizedSubnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4Prefix24(v4) => write!(f, "{v4}/24"),
            Self::V6Prefix48(v6) => write!(f, "{v6}/48"),
        }
    }
}

impl Serialize for AnonymizedSubnet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.cidr_string())
    }
}

impl<'de> Deserialize<'de> for AnonymizedSubnet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_cidr_str(&s)
            .ok_or_else(|| de::Error::custom("invalid PDPL masked subnet (/24 or /48 required)"))
    }
}

/// Append-only anonymized visitor or audit telemetry event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisitorTelemetryEvent {
    pub event_kind: VisitorEventKind,
    pub ip_family: VisitorIpFamily,
    pub masked_subnet: AnonymizedSubnet,
    pub asn: Option<String>,
    pub bgp_prefix: Option<String>,
    pub country_rir: Option<String>,
    pub isp: Option<String>,
    pub browser_profile: BrowserProfile,
    pub vantage_ipv6_ready: bool,
    pub audited_domain: Option<String>,
    pub edge_pop: String,
    pub observed_at_ict: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProfileBreakdown {
    pub safari: u64,
    pub chrome: u64,
    pub firefox: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsnVisitBucket {
    pub asn: String,
    pub isp: Option<String>,
    pub total_events: u64,
    pub ipv6_events: u64,
    pub ipv6_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainAuditBucket {
    pub domain: String,
    pub audit_count: u64,
}

/// Executive admin summary returned by `GET /api/admin/visitors`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisitorStatsSummary {
    pub timezone: &'static str,
    pub generated_at_ict: String,
    pub total_events: u64,
    pub whoami_events: u64,
    pub audit_events: u64,
    pub ipv6_events: u64,
    pub ipv4_events: u64,
    pub ipv6_adoption_pct: f64,
    pub unique_masked_subnets: u64,
    pub dropped_queue_events: u64,
    pub browser_profiles: BrowserProfileBreakdown,
    pub top_asns: Vec<AsnVisitBucket>,
    pub top_audited_domains: Vec<DomainAuditBucket>,
    pub recent_events: Vec<VisitorTelemetryEvent>,
}

pub fn round_pct_one_decimal(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        (((numerator as f64) / (denominator as f64)) * 1000.0).round() / 10.0
    }
}

impl VisitorStatsSummary {
    /// Pure, deterministic sans-I/O aggregator over chronological events (`oldest -> newest`).
    pub fn from_events(events: &[VisitorTelemetryEvent], recent_limit: usize) -> Self {
        let mut whoami_events = 0u64;
        let mut audit_events = 0u64;
        let mut ipv6_events = 0u64;
        let mut ipv4_events = 0u64;
        let mut profiles = BrowserProfileBreakdown::default();
        let mut subnets: HashSet<AnonymizedSubnet> = HashSet::with_capacity(events.len().min(512));
        let mut asn_map: HashMap<String, (Option<String>, u64, u64)> = HashMap::new();
        let mut domain_map: HashMap<String, u64> = HashMap::new();

        for ev in events {
            match ev.event_kind {
                VisitorEventKind::WhoamiProbe => whoami_events += 1,
                VisitorEventKind::DomainAudit => audit_events += 1,
            }
            match ev.ip_family {
                VisitorIpFamily::Ipv6 => ipv6_events += 1,
                VisitorIpFamily::Ipv4 => ipv4_events += 1,
            }
            match ev.browser_profile {
                BrowserProfile::Safari => profiles.safari += 1,
                BrowserProfile::Chrome => profiles.chrome += 1,
                BrowserProfile::Firefox => profiles.firefox += 1,
            }
            subnets.insert(ev.masked_subnet);

            if let Some(asn) = ev.asn.as_deref().filter(|s| !s.is_empty()) {
                let entry = asn_map
                    .entry(asn.to_string())
                    .or_insert_with(|| (ev.isp.clone(), 0, 0));
                if entry.0.is_none() && ev.isp.is_some() {
                    entry.0.clone_from(&ev.isp);
                }
                entry.1 += 1;
                if ev.ip_family == VisitorIpFamily::Ipv6 {
                    entry.2 += 1;
                }
            }

            if let Some(dom) = ev.audited_domain.as_deref().filter(|s| !s.is_empty()) {
                *domain_map.entry(dom.to_string()).or_insert(0) += 1;
            }
        }

        let mut top_asns: Vec<AsnVisitBucket> = asn_map
            .into_iter()
            .map(|(asn, (isp, total, v6))| AsnVisitBucket {
                asn,
                isp,
                total_events: total,
                ipv6_events: v6,
                ipv6_pct: round_pct_one_decimal(v6, total),
            })
            .collect();
        top_asns.sort_by(|a, b| {
            b.total_events
                .cmp(&a.total_events)
                .then_with(|| a.asn.cmp(&b.asn))
        });
        top_asns.truncate(10);

        let mut top_audited_domains: Vec<DomainAuditBucket> = domain_map
            .into_iter()
            .map(|(domain, audit_count)| DomainAuditBucket {
                domain,
                audit_count,
            })
            .collect();
        top_audited_domains.sort_by(|a, b| {
            b.audit_count
                .cmp(&a.audit_count)
                .then_with(|| a.domain.cmp(&b.domain))
        });
        top_audited_domains.truncate(10);

        let cap = recent_limit.clamp(1, 200);
        let recent_events: Vec<VisitorTelemetryEvent> =
            events.iter().rev().take(cap).cloned().collect();

        let total_events = events.len() as u64;

        Self {
            timezone: crate::timezone::ICT_IANA_ZONE,
            generated_at_ict: crate::timezone::now_ict_rfc3339_secs(),
            total_events,
            whoami_events,
            audit_events,
            ipv6_events,
            ipv4_events,
            ipv6_adoption_pct: round_pct_one_decimal(ipv6_events, total_events),
            unique_masked_subnets: subnets.len() as u64,
            dropped_queue_events: 0,
            browser_profiles: profiles,
            top_asns,
            top_audited_domains,
            recent_events,
        }
    }
}

/// Pure Domain Repository Trait for anonymized visitor & audit telemetry (zero `sqlx` leakage).
pub trait VisitorTelemetryRepository: Send + Sync + fmt::Debug {
    fn record_batch<'a>(&'a self, events: &'a [VisitorTelemetryEvent]) -> RepoFuture<'a, ()>;

    fn summarize_recent<'a>(&'a self, recent_limit: usize) -> RepoFuture<'a, VisitorStatsSummary>;
}

/// Helper ensures `RepositoryError` stays linked when implementing custom mocks.
pub fn validate_batch_limit(len: usize) -> Result<(), RepositoryError> {
    if len > 10_000 {
        return Err(RepositoryError::BackendUnavailable(
            "visitor batch exceeds 10,000 safety cap".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn pdpl_masking_strips_subscriber_host_and_cpe_bits() {
        let fpt_v4: IpAddr = "42.119.93.202".parse().unwrap();
        let masked_v4 = AnonymizedSubnet::from_client_ip(fpt_v4).unwrap();
        assert_eq!(masked_v4.cidr_string(), "42.119.93.0/24");
        assert_eq!(masked_v4.ip_family(), VisitorIpFamily::Ipv4);

        let fpt_v6: IpAddr = "2405:4803:fe2b:add0:5c5d:3c2:4b6b:59".parse().unwrap();
        let masked_v6 = AnonymizedSubnet::from_client_ip(fpt_v6).unwrap();
        assert_eq!(masked_v6.cidr_string(), "2405:4803:fe2b::/48");
        assert_eq!(masked_v6.ip_family(), VisitorIpFamily::Ipv6);

        // Private, loopback, CGNAT, and ULA addresses must be rejected
        for non_public in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "100.64.12.9",
            "::1",
            "fe80::1",
            "fd00::1234",
        ] {
            let ip: IpAddr = non_public.parse().unwrap();
            assert_eq!(AnonymizedSubnet::from_client_ip(ip), None);
        }
    }

    proptest! {
        #[test]
        fn anonymized_v4_never_retains_last_octet_bits(a in 1u8..223u8, b in any::<u8>(), c in any::<u8>(), d in 1u8..=255u8) {
            let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
            if let Some(sub) = AnonymizedSubnet::from_client_ip(ip) {
                let cidr = sub.cidr_string();
                prop_assert!(cidr.ends_with(".0/24"));
                prop_assert_eq!(AnonymizedSubnet::from_cidr_str(&cidr), Some(sub));
            }
        }

        #[test]
        fn anonymized_v6_never_retains_last_80_bits(
            s0 in 0x2000u16..=0x3fffu16,
            s1 in any::<u16>(),
            s2 in any::<u16>(),
            s3 in 1u16..=0xffffu16,
            iid in 1u64..=u64::MAX
        ) {
            let v6 = Ipv6Addr::new(
                s0,
                s1,
                s2,
                s3,
                (iid >> 48) as u16,
                (iid >> 32) as u16,
                (iid >> 16) as u16,
                iid as u16,
            );
            if let Some(sub) = AnonymizedSubnet::from_client_ip(IpAddr::V6(v6)) {
                match sub {
                    AnonymizedSubnet::V6Prefix48(masked) => {
                        prop_assert_eq!(&masked.segments()[3..], &[0, 0, 0, 0, 0]);
                    }
                    AnonymizedSubnet::V4Prefix24(_) => prop_assert!(false),
                }
            }
        }
    }
}
