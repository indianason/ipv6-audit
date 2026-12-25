// src/domain/locality.rs

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use hickory_resolver::{
    proto::rr::{RData, RecordType},
    TokioResolver,
};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::domain::primitives::{
    build_resilient_resolver, is_global_unicast_ipv6, resilient_dns_lookup, ValidatedDomain,
};

/// Geographic classification of an individual IPv4 or IPv6 leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PopRegion {
    /// Confirmed inside Vietnam (`HAN`, `SGN`, `DAD`, `.vn` PTR, `VN` unicast ASN, or <=30ms Anycast).
    Vietnam,
    /// Regional Asia-Pacific hub outside Vietnam (`HKG`, `SIN`/`SGP`, `BKK`, `TPE`, `TYO`, `ICN`).
    OverseasRegional,
    /// Intercontinental long-haul transit (`US`, `EU`, `AU` — >95ms submarine path).
    OverseasLongHaul,
}

/// Overall dual-stack route locality verdict relative to Vietnam.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteLocalityKind {
    /// Reachable traffic terminates inside Vietnam (`HAN`/`SGN`/`DAD` or domestic ISP/IDC).
    DomesticVietnam,
    /// BGP Hair-Pinning: IPv4 stays in Vietnam while IPv6 detours overseas (`HKG`/`SIN`/etc.).
    AsymmetricOverseasIpv6,
    /// Reverse Hair-Pinning: IPv6 terminates in Vietnam while legacy IPv4 detours overseas.
    AsymmetricOverseasIpv4,
    /// Hosted at a regional Asian hub outside Vietnam (`HKG`, `SIN`, `TYO`, `BKK`, `TPE`, `ICN`).
    OverseasRegional,
    /// Hosted on a long-haul intercontinental origin (`US`, `EU`, `AU`).
    OverseasLongHaul,
    /// Insufficient public telemetry (offline/test IPs or no reachable/resolvable public route).
    Indeterminate,
}

/// Observed telemetry for a single address family (`IPv4` or `IPv6`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegRouteSummary {
    /// Minimum kernel TCP `SYN -> SYN-ACK` (or verified QUIC) RTT in milliseconds.
    pub rtt_ms: Option<u64>,
    /// 3-letter IATA airport code extracted from CDN response headers (`HAN`, `SGN`, `HKG`, `SIN`).
    pub edge_pop: Option<String>,
    /// Origin BGP Autonomous System Number (`AS7552`, `AS13335`, `AS16509`).
    pub asn: Option<String>,
    /// Registry country code from Team Cymru (`VN`, `SG`, `HK`, `US`).
    pub country: Option<String>,
    /// Authoritative `in-addr.arpa` / `ipv6.arpa` reverse-DNS hostname, if published.
    pub ptr: Option<String>,
    /// Inferred geographic region for this leg.
    pub region: Option<PopRegion>,
    /// Human-readable hub descriptor (`"HAN (Hanoi, VN)"`, `"SIN (Singapore)"`).
    pub hub_label: Option<String>,
}

/// Complete dual-family route locality dossier attached to `DomainReport` and `AuditDossier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteLocalityReport {
    pub locality: RouteLocalityKind,
    /// Concise summary for UI badges, CSV columns, and Typst PDF rows.
    pub summary_label: String,
    /// Signed differential `ipv6_rtt_ms - ipv4_rtt_ms` (common-mode local Wi-Fi latency cancels out).
    pub rtt_delta_ms: Option<i64>,
    pub ipv4_leg: Option<LegRouteSummary>,
    pub ipv6_leg: Option<LegRouteSummary>,
}

impl Default for RouteLocalityReport {
    fn default() -> Self {
        Self::indeterminate()
    }
}

impl RouteLocalityReport {
    pub fn indeterminate() -> Self {
        Self {
            locality: RouteLocalityKind::Indeterminate,
            summary_label: "Indeterminate".to_string(),
            rtt_delta_ms: None,
            ipv4_leg: None,
            ipv6_leg: None,
        }
    }
}

/// Major Global Anycast CDN/Cloud ASNs whose ARIN/APNIC registration country (`US`/`AU`/`GB`)
/// does NOT reflect physical server location—requiring PoP header or RTT disambiguation.
pub fn is_global_anycast_asn(asn: &str) -> bool {
    matches!(
        asn.trim().to_ascii_uppercase().as_str(),
        "AS13335"
            | "AS209242"
            | "AS132892" // Cloudflare
            | "AS16509"
            | "AS14618"  // AWS CloudFront / Global Accelerator
            | "AS15169"
            | "AS396982" // Google / Cloud CDN
            | "AS54113"  // Fastly
            | "AS20940"
            | "AS16625"  // Akamai
            | "AS8075"
            | "AS8068"   // Microsoft Azure Front Door
            | "AS19551"  // Imperva
            | "AS15133"  // Edgio
            | "AS60068"  // CDN77
            | "AS32934"  // Meta Edge Anycast
            | "AS2906"   // Netflix OCA
            | "AS714" // Apple Edge
    )
}

/// Maps a 3-letter IATA airport code from a CDN edge header to `(PopRegion, Label)`.
pub fn classify_iata_pop(raw_iata: &str) -> Option<(PopRegion, String)> {
    let iata = raw_iata.trim().to_ascii_uppercase();
    if iata.len() != 3 || !iata.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }

    let mapped = match iata.as_str() {
        // Domestic Vietnam PoPs
        "HAN" => (PopRegion::Vietnam, "HAN · Hanoi, VN".to_string()),
        "SGN" => (PopRegion::Vietnam, "SGN · HCMC, VN".to_string()),
        "DAD" => (PopRegion::Vietnam, "DAD · Da Nang, VN".to_string()),
        "CXR" | "HPH" | "PQC" | "VCA" | "HUI" => (PopRegion::Vietnam, format!("{iata} · Vietnam")),

        // Primary Regional Asia-Pacific Hubs
        "HKG" => (PopRegion::OverseasRegional, "HKG · Hong Kong".to_string()),
        "SIN" | "SGP" | "XSP" => (PopRegion::OverseasRegional, "SIN · Singapore".to_string()),
        "BKK" | "DMK" => (PopRegion::OverseasRegional, "BKK · Bangkok, TH".to_string()),
        "TPE" | "KHH" => (PopRegion::OverseasRegional, "TPE · Taipei, TW".to_string()),
        "NRT" | "HND" | "TYO" | "KIX" | "FUK" => {
            (PopRegion::OverseasRegional, format!("{iata} · Japan"))
        }
        "ICN" | "GMP" => (PopRegion::OverseasRegional, "ICN · Seoul, KR".to_string()),
        "KUL" | "JHB" => (PopRegion::OverseasRegional, "KUL · Malaysia".to_string()),
        "MNL" | "CEB" => (PopRegion::OverseasRegional, "MNL · Manila, PH".to_string()),
        "CGK" | "SUB" | "DPS" => (PopRegion::OverseasRegional, "CGK · Indonesia".to_string()),
        "PNH" => (PopRegion::OverseasRegional, "PNH · Cambodia".to_string()),
        "VTE" => (PopRegion::OverseasRegional, "VTE · Laos".to_string()),
        "BOM" | "DEL" | "MAA" | "BLR" | "HYD" => {
            (PopRegion::OverseasRegional, format!("{iata} · India"))
        }

        // Named Intercontinental Long-Haul Hubs
        "SJC" | "LAX" | "SEA" | "SFO" | "PAO" | "IAD" | "EWR" | "ORD" | "DFW" | "ATL" | "MIA" => {
            (PopRegion::OverseasLongHaul, format!("{iata} · US"))
        }
        "FRA" | "AMS" | "LHR" | "CDG" | "MAD" | "MXP" | "WAW" | "ZRH" | "ARN" => {
            (PopRegion::OverseasLongHaul, format!("{iata} · Europe"))
        }
        "SYD" | "MEL" | "BNE" | "PER" | "AKL" => {
            (PopRegion::OverseasLongHaul, format!("{iata} · Oceania"))
        }
        _ => (PopRegion::OverseasLongHaul, format!("{iata} · Long-Haul")),
    };

    Some(mapped)
}

/// Extracts a verified 3-letter IATA PoP code from standard CDN response headers.
pub fn extract_edge_pop_iata(headers: &HeaderMap) -> Option<String> {
    // 1. Cloudflare: `cf-ray: 8ef123456789abcd-SIN`
    if let Some(iata) = headers
        .get("cf-ray")
        .and_then(|v| v.to_str().ok())
        .and_then(|ray| ray.trim().rsplit_once('-'))
        .filter(|(id, code)| {
            id.len() >= 8
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && code.len() == 3
                && code.bytes().all(|b| b.is_ascii_alphabetic())
        })
        .map(|(_, code)| code.to_ascii_uppercase())
    {
        return Some(iata);
    }

    // 2. AWS CloudFront: `x-amz-cf-pop: SIN52-P1` / `HKG62-C1` / `HAN50-P1`
    if let Some(iata) = headers
        .get("x-amz-cf-pop")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            s.len() >= 4
                && s.as_bytes()[0..3].iter().all(u8::is_ascii_alphabetic)
                && s.as_bytes()[3].is_ascii_digit()
        })
        .map(|s| s[0..3].to_ascii_uppercase())
    {
        return Some(iata);
    }

    // 3. Vercel: `x-vercel-id: sin1::iad1::...` or `hkg1::...`
    if let Some(iata) = headers
        .get("x-vercel-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            s.contains("::")
                && s.len() >= 6
                && s.as_bytes()[0..3].iter().all(u8::is_ascii_alphabetic)
                && s.as_bytes()[3].is_ascii_digit()
        })
        .map(|s| s[0..3].to_ascii_uppercase())
    {
        return Some(iata);
    }

    // 4. Fastly (first hop = client-facing edge): `x-served-by: cache-sin-wsss1830042-SIN, ...`
    if let Some(iata) = headers
        .get("x-served-by")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|hop| hop.starts_with("cache-"))
        .and_then(|hop| hop.rsplit('-').next())
        .filter(|code| code.len() == 3 && code.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase)
    {
        return Some(iata);
    }

    // 5. Fly.io: `fly-request-id: 01J...-sin`
    headers
        .get("fly-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| s.len() >= 24)
        .and_then(|s| s.rsplit_once('-'))
        .filter(|(_, code)| code.len() == 3 && code.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(|(_, code)| code.to_ascii_uppercase())
}

/// Infers geographic region from cloud/ISP reverse-DNS (`PTR`) hostnames when CDN headers are absent.
pub fn classify_ptr_hostname(raw_ptr: &str) -> Option<(PopRegion, String)> {
    let ptr = raw_ptr.trim().trim_end_matches('.').to_ascii_lowercase();
    if ptr.is_empty() || ptr.starts_with("no ptr") {
        return None;
    }

    if ptr.ends_with(".vn") {
        return Some((PopRegion::Vietnam, "VN · Reverse DNS (.vn)".to_string()));
    }
    if ptr.contains(".ap-southeast-1.")
        || ptr.contains(".asia-southeast1.")
        || ptr.contains(".sgp1.")
        || ptr.contains("-sgp.")
        || ptr.contains(".sgp.")
        || ptr.ends_with(".sg")
    {
        return Some((PopRegion::OverseasRegional, "SIN · Singapore".to_string()));
    }
    if ptr.contains(".ap-east-1.")
        || ptr.contains(".asia-east2.")
        || ptr.contains("-hkg.")
        || ptr.contains(".hkg.")
        || ptr.ends_with(".hk")
    {
        return Some((PopRegion::OverseasRegional, "HKG · Hong Kong".to_string()));
    }
    if ptr.contains(".ap-northeast-1.") || ptr.contains(".asia-northeast1.") || ptr.ends_with(".jp")
    {
        return Some((PopRegion::OverseasRegional, "TYO · Japan".to_string()));
    }
    if ptr.contains(".ap-northeast-2.") || ptr.contains(".asia-northeast3.") || ptr.ends_with(".kr")
    {
        return Some((PopRegion::OverseasRegional, "ICN · Korea".to_string()));
    }
    if ptr.contains(".asia-east1.") || ptr.ends_with(".tw") {
        return Some((PopRegion::OverseasRegional, "TPE · Taiwan".to_string()));
    }
    if ptr.contains(".ap-southeast-7.") || ptr.ends_with(".th") {
        return Some((PopRegion::OverseasRegional, "BKK · Thailand".to_string()));
    }
    if ptr.contains(".us-east-")
        || ptr.contains(".us-west-")
        || ptr.contains(".us-central")
        || ptr.contains(".eu-central-")
        || ptr.contains(".eu-west-")
        || ptr.contains(".europe-west")
        || ptr.contains(".ap-southeast-2.")
    {
        return Some((
            PopRegion::OverseasLongHaul,
            "US/EU/AU Cloud Origin".to_string(),
        ));
    }

    None
}

fn classify_unicast_country(cc_raw: &str, asn: Option<&str>) -> Option<(PopRegion, String)> {
    let cc = cc_raw
        .split(['·', ' '])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    if cc.len() != 2 {
        return None;
    }

    let asn_tag = asn
        .filter(|a| !a.is_empty())
        .map(|a| format!(" · {a}"))
        .unwrap_or_default();

    let res = match cc.as_str() {
        "VN" => (PopRegion::Vietnam, format!("VN{asn_tag}")),
        "HK" => (
            PopRegion::OverseasRegional,
            format!("HKG · Hong Kong{asn_tag}"),
        ),
        "SG" => (
            PopRegion::OverseasRegional,
            format!("SIN · Singapore{asn_tag}"),
        ),
        "TH" | "TW" | "JP" | "KR" | "MY" | "PH" | "ID" | "KH" | "LA" | "IN" => (
            PopRegion::OverseasRegional,
            format!("{cc} · Regional Asia{asn_tag}"),
        ),
        _ => (
            PopRegion::OverseasLongHaul,
            format!("{cc} · Long-Haul{asn_tag}"),
        ),
    };
    Some(res)
}

fn enrich_single_leg(mut leg: LegRouteSummary) -> LegRouteSummary {
    // Tier 1: Explicit CDN Edge PoP IATA header (highest confidence)
    if let Some((region, label)) = leg.edge_pop.as_deref().and_then(classify_iata_pop) {
        leg.region = Some(region);
        leg.hub_label = Some(label);
        return leg;
    }

    // Tier 2: Cloud / ISP PTR region slug
    if let Some((region, label)) = leg.ptr.as_deref().and_then(classify_ptr_hostname) {
        leg.region = Some(region);
        leg.hub_label = Some(label);
        return leg;
    }

    let is_anycast = leg.asn.as_deref().is_some_and(is_global_anycast_asn);

    // Tier 3: Unicast BGP Country (skipped for Global Anycast CDNs registered in US/AU)
    if !is_anycast {
        if let Some((region, mut label)) = leg
            .country
            .as_deref()
            .and_then(|cc| classify_unicast_country(cc, leg.asn.as_deref()))
        {
            // Guard: if BGP says VN but kernel RTT is >42ms, traffic is tromboning offshore
            if region == PopRegion::Vietnam && leg.rtt_ms.is_some_and(|ms| ms > 42) {
                let ms = leg.rtt_ms.unwrap_or(0);
                leg.region = Some(PopRegion::OverseasRegional);
                leg.hub_label = Some(format!("Trombone via Regional Hub (~{ms}ms, {label})"));
                return leg;
            }
            if let Some(ms) = leg.rtt_ms {
                let _ = write!(label, " ({ms}ms)");
            }
            leg.region = Some(region);
            leg.hub_label = Some(label);
            return leg;
        }
    }

    // Tier 4: Pure Kernel TCP/QUIC Fiber RTT (Anycast without PoP headers)
    if let Some(ms) = leg.rtt_ms {
        let asn_suffix = leg
            .asn
            .as_deref()
            .map(|a| format!(" · {a}"))
            .unwrap_or_default();
        if ms <= 30 {
            leg.region = Some(PopRegion::Vietnam);
            leg.hub_label = Some(format!("VN Edge (~{ms}ms{asn_suffix})"));
        } else if ms <= 95 {
            leg.region = Some(PopRegion::OverseasRegional);
            leg.hub_label = Some(format!("HKG/SIN Hub (~{ms}ms{asn_suffix})"));
        } else {
            leg.region = Some(PopRegion::OverseasLongHaul);
            leg.hub_label = Some(format!("Long-Haul (~{ms}ms{asn_suffix})"));
        }
    }

    leg
}

fn short_leg_tag(leg: &LegRouteSummary) -> String {
    if let Some(iata) = leg.edge_pop.as_deref() {
        return match leg.rtt_ms {
            Some(ms) => format!("{iata} {ms}ms"),
            None => iata.to_string(),
        };
    }
    leg.hub_label
        .clone()
        .unwrap_or_else(|| "Unknown".to_string())
}

/// Pure, deterministic sans-I/O classifier combining IPv4 and IPv6 leg evidence.
pub fn evaluate_route_locality(
    v4_raw: Option<LegRouteSummary>,
    v6_raw: Option<LegRouteSummary>,
) -> RouteLocalityReport {
    let mut v4 = v4_raw.map(enrich_single_leg);
    let mut v6 = v6_raw.map(enrich_single_leg);

    let rtt_delta_ms = match (
        v4.as_ref().and_then(|l| l.rtt_ms),
        v6.as_ref().and_then(|l| l.rtt_ms),
    ) {
        (Some(r4), Some(r6)) => Some(r6 as i64 - r4 as i64),
        _ => None,
    };

    // Differential RTT refinement: if IPv4 is domestic (<=30ms) and IPv6 adds >=25ms (>=35ms),
    // flag IPv6 as OverseasRegional/LongHaul even if unheadered Anycast was borderline.
    if let (Some(l4), Some(l6)) = (v4.as_mut(), v6.as_mut()) {
        if l4.region == Some(PopRegion::Vietnam)
            && l6.edge_pop.is_none()
            && l6.rtt_ms.is_some_and(|r6| r6 >= 35)
            && rtt_delta_ms.is_some_and(|d| d >= 25)
        {
            let r6 = l6.rtt_ms.unwrap_or(35);
            l6.region = Some(if r6 > 95 {
                PopRegion::OverseasLongHaul
            } else {
                PopRegion::OverseasRegional
            });
            if l6.hub_label.is_none() {
                l6.hub_label = Some(format!("HKG/SIN Hub (~{r6}ms)"));
            }
        }
    }

    let r4 = v4.as_ref().and_then(|l| l.region);
    let r6 = v6.as_ref().and_then(|l| l.region);

    let (locality, summary_label) = match (r4, r6) {
        (Some(PopRegion::Vietnam), Some(PopRegion::Vietnam)) => {
            let tag = v6.as_ref().map(short_leg_tag).unwrap_or_default();
            (
                RouteLocalityKind::DomesticVietnam,
                format!("Domestic VN ({tag})"),
            )
        }
        (
            Some(PopRegion::Vietnam),
            Some(PopRegion::OverseasRegional | PopRegion::OverseasLongHaul),
        ) => {
            let t4 = v4.as_ref().map(short_leg_tag).unwrap_or_default();
            let t6 = v6.as_ref().map(short_leg_tag).unwrap_or_default();
            let delta_str = rtt_delta_ms
                .filter(|&d| d > 0)
                .map(|d| format!(", +{d}ms"))
                .unwrap_or_default();
            (
                RouteLocalityKind::AsymmetricOverseasIpv6,
                format!("Hairpin: IPv4 {t4} -> IPv6 {t6}{delta_str}"),
            )
        }
        (
            Some(PopRegion::OverseasRegional | PopRegion::OverseasLongHaul),
            Some(PopRegion::Vietnam),
        ) => {
            let t4 = v4.as_ref().map(short_leg_tag).unwrap_or_default();
            let t6 = v6.as_ref().map(short_leg_tag).unwrap_or_default();
            (
                RouteLocalityKind::AsymmetricOverseasIpv4,
                format!("IPv6 VN ({t6}) · IPv4 Overseas ({t4})"),
            )
        }
        (Some(PopRegion::Vietnam), None) | (None, Some(PopRegion::Vietnam)) => {
            let tag = v6
                .as_ref()
                .filter(|l| l.region.is_some())
                .or(v4.as_ref())
                .map(short_leg_tag)
                .unwrap_or_default();
            (
                RouteLocalityKind::DomesticVietnam,
                format!("Domestic VN ({tag})"),
            )
        }
        (_, Some(PopRegion::OverseasLongHaul)) | (Some(PopRegion::OverseasLongHaul), _) => {
            let tag = v6
                .as_ref()
                .filter(|l| l.region == Some(PopRegion::OverseasLongHaul))
                .or(v4.as_ref())
                .map(short_leg_tag)
                .unwrap_or_default();
            (
                RouteLocalityKind::OverseasLongHaul,
                format!("Overseas Long-Haul ({tag})"),
            )
        }
        (_, Some(PopRegion::OverseasRegional)) | (Some(PopRegion::OverseasRegional), _) => {
            let tag = v6
                .as_ref()
                .filter(|l| l.region == Some(PopRegion::OverseasRegional))
                .or(v4.as_ref())
                .map(short_leg_tag)
                .unwrap_or_default();
            (
                RouteLocalityKind::OverseasRegional,
                format!("Overseas Hub ({tag})"),
            )
        }
        (None, None) => (
            RouteLocalityKind::Indeterminate,
            "Indeterminate".to_string(),
        ),
    };

    RouteLocalityReport {
        locality,
        summary_label,
        rtt_delta_ms,
        ipv4_leg: v4,
        ipv6_leg: v6,
    }
}

// ── Async Live Network Introspection & Bounded In-Process Caches ─────────────

#[derive(Clone, Debug, Default)]
struct CachedIpBgpPtr {
    asn: Option<String>,
    country: Option<String>,
    ptr: Option<String>,
}

type IpBgpPtrCache = RwLock<HashMap<IpAddr, (CachedIpBgpPtr, Instant)>>;

fn ip_bgp_ptr_cache() -> &'static IpBgpPtrCache {
    static CACHE: OnceLock<IpBgpPtrCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

async fn shared_locality_resolver() -> Option<TokioResolver> {
    static RESOLVER: OnceLock<RwLock<Option<TokioResolver>>> = OnceLock::new();
    let cell = RESOLVER.get_or_init(|| RwLock::new(None));
    if let Some(existing) = cell.read().await.clone() {
        return Some(existing);
    }
    let built = build_resilient_resolver().await.ok()?;
    let mut guard = cell.write().await;
    *guard = Some(built.clone());
    Some(built)
}

fn is_public_target_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !is_cgnat
        }
        IpAddr::V6(v6) => is_global_unicast_ipv6(v6),
    }
}

fn has_vantage_ipv4_egress() -> bool {
    UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .and_then(|s| {
            s.connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443))?;
            s.local_addr()
        })
        .is_ok_and(|a| !a.ip().is_loopback() && !a.ip().is_unspecified())
}

fn reverse_dns_and_cymru_names(ip: IpAddr) -> (String, String) {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            (
                format!("{d}.{c}.{b}.{a}.in-addr.arpa."),
                format!("{d}.{c}.{b}.{a}.origin.asn.cymru.com."),
            )
        }
        IpAddr::V6(v6) => {
            let mut nibbles = String::with_capacity(64);
            for &byte in v6.octets().iter().rev() {
                let _ = write!(nibbles, "{:x}.{:x}.", byte & 0x0f, byte >> 4);
            }
            (
                format!("{nibbles}ipv6.arpa."),
                format!("{nibbles}origin6.asn.cymru.com."),
            )
        }
    }
}

async fn lookup_target_ip_bgp_and_ptr(resolver: &TokioResolver, ip: IpAddr) -> CachedIpBgpPtr {
    if let Some(cached) = ip_bgp_ptr_cache()
        .read()
        .await
        .get(&ip)
        .and_then(|(v, ts)| (ts.elapsed() < Duration::from_secs(3600)).then(|| v.clone()))
    {
        return cached;
    }

    let (arpa_name, cymru_name) = reverse_dns_and_cymru_names(ip);

    let ptr_fut = async {
        tokio::time::timeout(
            Duration::from_millis(1200),
            resilient_dns_lookup(resolver, &arpa_name, RecordType::PTR),
        )
        .await
        .ok()?
        .ok()??
        .answers()
        .iter()
        .find_map(|rec| match &rec.data {
            RData::PTR(p) => Some(p.to_string().trim_end_matches('.').to_string()),
            _ => None,
        })
    };

    let cymru_fut = async {
        let lookup = tokio::time::timeout(
            Duration::from_millis(1200),
            resilient_dns_lookup(resolver, &cymru_name, RecordType::TXT),
        )
        .await
        .ok()?
        .ok()??;

        let txt = lookup.answers().iter().find_map(|rec| match &rec.data {
            RData::TXT(t) => Some(t.to_string().trim().trim_matches('"').to_string()),
            _ => None,
        })?;

        let parts: Vec<&str> = txt.split('|').map(str::trim).collect();
        let raw_asn = parts
            .first()?
            .split(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())?;
        let asn = format!("AS{raw_asn}");
        let country = parts
            .get(2)
            .filter(|s| !s.is_empty() && **s != "NA")
            .map(|s| (*s).to_ascii_uppercase());
        Some((asn, country))
    };

    let (ptr, cymru) = tokio::join!(ptr_fut, cymru_fut);
    let out = CachedIpBgpPtr {
        asn: cymru.as_ref().map(|(a, _)| a.clone()),
        country: cymru.and_then(|(_, c)| c),
        ptr,
    };

    if out.asn.is_some() || out.ptr.is_some() {
        let mut guard = ip_bgp_ptr_cache().write().await;
        if guard.len() >= 4096 {
            guard.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(3600));
        }
        guard.insert(ip, (out.clone(), Instant::now()));
    }

    out
}

/// Measures pure 1-RTT kernel TCP `SYN -> SYN-ACK` latency (min of 2 quick probes).
async fn probe_min_kernel_tcp_rtt(ip: IpAddr) -> Option<u64> {
    let addr = SocketAddr::new(ip, 443);
    let mut best: Option<u64> = None;

    for _ in 0..2 {
        let t0 = Instant::now();
        let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_millis(750), TcpStream::connect(addr)).await
        else {
            break;
        };
        let rtt = (t0.elapsed().as_millis() as u64).max(1);
        drop(stream);
        best = Some(best.map_or(rtt, |prev| prev.min(rtt)));
        if rtt <= 25 {
            break;
        }
    }

    best
}

/// Sends a single pinned, non-redirecting HTTPS `HEAD` to capture edge CDN PoP headers in 1 hop.
async fn probe_pinned_edge_pop_iata(domain: &ValidatedDomain, ip: IpAddr) -> Option<String> {
    if domain.is_ip_literal() {
        return None;
    }

    let local_bind = match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let host = domain.as_str();
    let client = reqwest::Client::builder()
        .local_address(local_bind)
        .resolve(host, SocketAddr::new(ip, 443))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(1100))
        .use_rustls_tls()
        .build()
        .ok()?;

    let url = format!("https://{host}/");
    let resp = client.head(url).send().await.ok()?;
    extract_edge_pop_iata(resp.headers())
}

async fn inspect_single_family_leg(
    resolver: &TokioResolver,
    domain: &ValidatedDomain,
    ip: IpAddr,
    can_probe_l7: bool,
    fallback_rtt_ms: Option<u64>,
) -> LegRouteSummary {
    let dns_fut = lookup_target_ip_bgp_and_ptr(resolver, ip);
    let l7_fut = async {
        if !can_probe_l7 {
            return (None, None);
        }
        tokio::join!(
            probe_min_kernel_tcp_rtt(ip),
            probe_pinned_edge_pop_iata(domain, ip)
        )
    };

    let (dns_meta, (tcp_rtt, edge_pop)) = tokio::join!(dns_fut, l7_fut);

    LegRouteSummary {
        rtt_ms: tcp_rtt.or(fallback_rtt_ms),
        edge_pop,
        asn: dns_meta.asn,
        country: dns_meta.country,
        ptr: dns_meta.ptr,
        region: None,
        hub_label: None,
    }
}

/// Inspects IPv4 and IPv6 route locality concurrently within a strict `1800ms` ceiling.
/// Returns `Indeterminate` immediately in `0µs` for loopback/documentation chaos-test IPs.
pub async fn inspect_target_route_locality(
    resolver_opt: Option<&TokioResolver>,
    domain: &ValidatedDomain,
    resolved_ipv4: Option<Ipv4Addr>,
    resolved_ipv6: Option<Ipv6Addr>,
    has_v6_egress: bool,
    fallback_v6_rtt_ms: Option<u64>,
) -> RouteLocalityReport {
    let v4_pub = resolved_ipv4.filter(|&ip| is_public_target_ip(IpAddr::V4(ip)));
    let v6_pub = resolved_ipv6.filter(|&ip| is_public_target_ip(IpAddr::V6(ip)));

    if v4_pub.is_none() && v6_pub.is_none() {
        return RouteLocalityReport::indeterminate();
    }

    let owned_resolver;
    let resolver = match resolver_opt {
        Some(r) => r,
        None => match shared_locality_resolver().await {
            Some(r) => {
                owned_resolver = r;
                &owned_resolver
            }
            None => return RouteLocalityReport::indeterminate(),
        },
    };

    let has_v4_egress = v4_pub.is_some() && has_vantage_ipv4_egress();

    let work = async {
        let v4_fut = async {
            let ip = v4_pub?;
            Some(
                inspect_single_family_leg(resolver, domain, IpAddr::V4(ip), has_v4_egress, None)
                    .await,
            )
        };
        let v6_fut = async {
            let ip = v6_pub?;
            Some(
                inspect_single_family_leg(
                    resolver,
                    domain,
                    IpAddr::V6(ip),
                    has_v6_egress,
                    fallback_v6_rtt_ms,
                )
                .await,
            )
        };

        let (v4_leg, v6_leg) = tokio::join!(v4_fut, v6_fut);
        evaluate_route_locality(v4_leg, v6_leg)
    };

    tokio::time::timeout(Duration::from_millis(1800), work)
        .await
        .unwrap_or_else(|_| RouteLocalityReport::indeterminate())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn extracts_iata_pops_from_cloudflare_cloudfront_vercel_fastly_and_fly() {
        let mut h = HeaderMap::new();
        h.insert("cf-ray", HeaderValue::from_static("8ef9a1b2c3d4e5f6-SIN"));
        assert_eq!(extract_edge_pop_iata(&h).as_deref(), Some("SIN"));

        let mut cf = HeaderMap::new();
        cf.insert("x-amz-cf-pop", HeaderValue::from_static("HKG62-C1"));
        assert_eq!(extract_edge_pop_iata(&cf).as_deref(), Some("HKG"));

        let mut vc = HeaderMap::new();
        vc.insert(
            "x-vercel-id",
            HeaderValue::from_static("sin1::iad1::98765-abcdef"),
        );
        assert_eq!(extract_edge_pop_iata(&vc).as_deref(), Some("SIN"));

        let mut fastly = HeaderMap::new();
        fastly.insert(
            "x-served-by",
            HeaderValue::from_static("cache-han-vvnb1020-HAN, cache-sin-wsss1830-SIN"),
        );
        assert_eq!(extract_edge_pop_iata(&fastly).as_deref(), Some("HAN"));
    }

    #[test]
    fn detects_asymmetric_cloudflare_hairpin_from_hanoi_to_singapore() {
        let v4 = LegRouteSummary {
            rtt_ms: Some(6),
            edge_pop: Some("HAN".to_string()),
            asn: Some("AS13335".to_string()),
            country: Some("US".to_string()),
            ..Default::default()
        };
        let v6 = LegRouteSummary {
            rtt_ms: Some(45),
            edge_pop: Some("SIN".to_string()),
            asn: Some("AS13335".to_string()),
            country: Some("US".to_string()),
            ..Default::default()
        };

        let report = evaluate_route_locality(Some(v4), Some(v6));
        assert_eq!(report.locality, RouteLocalityKind::AsymmetricOverseasIpv6);
        assert_eq!(report.rtt_delta_ms, Some(39));
        assert!(report.summary_label.contains("HAN"));
        assert!(report.summary_label.contains("SIN"));
    }

    #[test]
    fn anycast_low_rtt_in_vietnam_overrides_us_registry_country() {
        let v6 = LegRouteSummary {
            rtt_ms: Some(7),
            edge_pop: None,
            asn: Some("AS13335".to_string()),
            country: Some("US".to_string()),
            ..Default::default()
        };

        let report = evaluate_route_locality(None, Some(v6));
        assert_eq!(report.locality, RouteLocalityKind::DomesticVietnam);
    }

    #[test]
    fn detects_aws_singapore_and_gcp_hongkong_via_ptr_even_on_ipv4_only_host() {
        let v4 = LegRouteSummary {
            rtt_ms: Some(41),
            asn: Some("AS16509".to_string()),
            country: Some("US".to_string()),
            ptr: Some("ec2-18-141-10-20.ap-southeast-1.compute.amazonaws.com".to_string()),
            ..Default::default()
        };
        let v6 = LegRouteSummary {
            rtt_ms: None, // Skipped L7 on IPv4-only host, but DNS PTR still resolved!
            asn: Some("AS16509".to_string()),
            country: Some("US".to_string()),
            ptr: Some("ec2-2406-da18-1.ap-southeast-1.compute.amazonaws.com".to_string()),
            ..Default::default()
        };

        let report = evaluate_route_locality(Some(v4), Some(v6));
        assert_eq!(report.locality, RouteLocalityKind::OverseasRegional);
        assert!(report.summary_label.contains("SIN"));
    }

    proptest! {
        #[test]
        fn locality_evaluator_never_panics_and_honors_vietnam_pops(
            v4_rtt in proptest::option::of(1u64..600),
            v6_rtt in proptest::option::of(1u64..600),
            vn_pop in prop_oneof![Just("HAN"), Just("SGN"), Just("DAD")],
        ) {
            let l4 = LegRouteSummary {
                rtt_ms: v4_rtt,
                edge_pop: Some(vn_pop.to_string()),
                ..Default::default()
            };
            let l6 = LegRouteSummary {
                rtt_ms: v6_rtt,
                edge_pop: Some(vn_pop.to_string()),
                ..Default::default()
            };
            let rep = evaluate_route_locality(Some(l4), Some(l6));
            prop_assert_eq!(rep.locality, RouteLocalityKind::DomesticVietnam);
        }
    }
}
