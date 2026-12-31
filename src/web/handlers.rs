// src/web/handlers.rs

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State},
    http::{header, request::Parts, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Extension, Json,
};
use hickory_resolver::{
    proto::rr::{RData, RecordType},
    TokioResolver,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::domain::{
    pqc::RelyingPartyPqcPolicy,
    primitives::{
        format_vantage_ipv4_only_diagnosis, has_vantage_ipv6_egress, is_global_unicast_ipv6,
        resilient_a_lookup, resilient_aaaa_lookup, resilient_dns_lookup,
    },
    AuditDossier, BrowserProfile, TriggerSource,
};
use crate::dto::AuditReport;
use crate::engine::scan_endpoint_with_profile;
use crate::report::{render_pdf_bytes_with_lang, ReportLang};
use crate::web::{
    admin_auth::{has_csrf_admin_header, AdminAuthGuard},
    api_error::ApiError,
    commercial::{is_single_stack_probe_host_header, CommercialProfile},
    state::AppState,
};

/// Embeds the bilingual web portal and NOC admin console into the static binary at compile time.
const INDEX_HTML: &str = include_str!("../../web_templates/index1.html");
const ADMIN_HTML: &str = include_str!("../../web_templates/admin.html");

fn is_reserved_non_public_tld(tld: &str) -> bool {
    matches!(
        tld,
        "localhost"
            | "local"
            | "internal"
            | "arpa"
            | "lan"
            | "corp"
            | "home"
            | "intranet"
            | "onion"
            | "invalid"
    )
}

fn resolve_web_pqc_policy() -> RelyingPartyPqcPolicy {
    match std::env::var("TRANSVINA_PQC_POLICY")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some(v) if v.eq_ignore_ascii_case("p0") => RelyingPartyPqcPolicy::P0Legacy,
        Some(v) if v.eq_ignore_ascii_case("p2") => RelyingPartyPqcPolicy::P2HybridRequired,
        Some(v) if v.eq_ignore_ascii_case("p3") => RelyingPartyPqcPolicy::P3Continuity,
        _ => RelyingPartyPqcPolicy::P1Opportunistic,
    }
}

/// Strips optional URL schemes/paths/ports and enforces strict public RFC-1123 DNS hostname syntax,
/// blocking `@` userinfo confusion, IPv4/IPv6 literals, and RFC 6761/6762/8375 internal special-use zones.
fn normalize_domain_input(raw: &str) -> Result<String, ApiError> {
    const ERR_MSG: &str =
        "domain must be a valid publicly delegable RFC-1123 hostname (e.g., viettel.vn)";

    let trimmed = raw.trim().to_ascii_lowercase();
    let candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|s| s.rsplit_once("]("))
        .map(|(_, url)| url.trim())
        .unwrap_or(trimmed.as_str());

    let without_scheme = candidate
        .strip_prefix("https://")
        .or_else(|| candidate.strip_prefix("http://"))
        .unwrap_or(candidate);
    let authority = without_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("");

    if authority.is_empty() || authority.contains('@') || authority.starts_with('[') {
        return Err(ApiError::BadRequest(ERR_MSG.to_string()));
    }

    let raw_host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.parse::<u16>().ok().filter(|&p| p >= 1).is_none() {
                return Err(ApiError::BadRequest(ERR_MSG.to_string()));
            }
            h
        }
        None => authority,
    };

    let host = raw_host.trim_end_matches('.');
    let tld = host.rsplit('.').next().unwrap_or("");

    let is_invalid = host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || tld.bytes().all(|b| b.is_ascii_digit())
        || is_reserved_non_public_tld(tld)
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });

    if is_invalid {
        return Err(ApiError::BadRequest(ERR_MSG.to_string()));
    }

    Ok(host.to_string())
}

#[derive(Clone, Debug, Default)]
struct IpNetMeta {
    asn: Option<String>,
    bgp_prefix: Option<String>,
    country: Option<String>,
    org: Option<String>,
    isp: Option<String>,
    ptr: Option<String>,
}

impl IpNetMeta {
    /// Cache entry is complete whenever authoritative BGP metadata (`asn`, `bgp_prefix`, `org`)
    /// resolved—preventing lame ISP `ipv6.arpa` zones (e.g. FPT subscriber pools) from busting the cache.
    fn is_complete(&self) -> bool {
        self.asn.is_some() && self.bgp_prefix.is_some() && self.org.is_some()
    }
}

/// Normalizes lame/unassigned ISP reverse-DNS timeouts (`None`) into an explicit label
/// once authoritative BGP (`asn` + `org`) has already confirmed live DNS connectivity.
fn finalize_ptr_label(raw_ptr: Option<String>, has_bgp: bool) -> Option<String> {
    match raw_ptr {
        Some(s) if !s.trim().is_empty() && s.trim() != "unresolved" => Some(s.trim().to_string()),
        _ if has_bgp => Some("No PTR record (unassigned)".to_string()),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct CymruBgpFields {
    asn: String,
    bgp_prefix: Option<String>,
    country: Option<String>,
    org: Option<String>,
    isp: Option<String>,
}

#[derive(Clone, Debug)]
struct CachedAsnProfile {
    org: String,
    isp: String,
    cached_at: Instant,
}

type WhoamiMetaCache = RwLock<HashMap<IpAddr, (IpNetMeta, Instant)>>;
type AsnProfileCache = RwLock<HashMap<String, CachedAsnProfile>>;

fn whoami_meta_cache() -> &'static WhoamiMetaCache {
    static CACHE: OnceLock<WhoamiMetaCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn asn_profile_cache() -> &'static AsnProfileCache {
    static CACHE: OnceLock<AsnProfileCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Extracts the human-readable ISP name from a Team Cymru `AS Name` string while preserving
/// single-token ARIN/RIPE handles (e.g., `"CLOUDFLARENET, US"` stays `"CLOUDFLARENET, US"`).
fn clean_isp_from_org(org: &str) -> String {
    let strip_edges = |s: &str| -> String {
        s.trim_start_matches(|c: char| matches!(c, '-' | '–' | ',') || c.is_whitespace())
            .trim_end_matches(|c: char| matches!(c, '-' | '–') || c.is_whitespace())
            .to_string()
    };

    let trimmed = org.trim();
    if let Some((head, rest)) = trimmed.split_once(' ') {
        let rest_trimmed = rest.trim_start();
        let has_explicit_sep = rest_trimmed.starts_with('-') || rest_trimmed.starts_with('–');
        let is_rpsl_handle = !head.ends_with(',')
            && head.contains(['-', '_'])
            && head
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_');

        if has_explicit_sep || is_rpsl_handle {
            let cleaned = strip_edges(rest_trimmed);
            if !cleaned.is_empty() {
                return cleaned;
            }
            return strip_edges(head.trim_end_matches(','));
        }
    }
    strip_edges(trimmed)
}

fn is_public_routable_ip(ip: IpAddr) -> bool {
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

fn build_reverse_zones(ip: IpAddr) -> (String, String) {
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

fn first_txt_from_lookup(lookup: &hickory_resolver::lookup::Lookup) -> Option<String> {
    lookup.answers().iter().find_map(|rec| match &rec.data {
        RData::TXT(txt) => Some(
            txt.to_string()
                .trim()
                .trim_matches('"')
                .replace("\\\"", "\"")
                .replace("\\ ", " "),
        ),
        _ => None,
    })
}

async fn lookup_asn_org_and_isp(
    resolver: &TokioResolver,
    asn: &str,
) -> (Option<String>, Option<String>) {
    if let Some(cached) = asn_profile_cache().read().await.get(asn).and_then(|c| {
        (c.cached_at.elapsed() < Duration::from_secs(86_400))
            .then(|| (c.org.clone(), c.isp.clone()))
    }) {
        return (Some(cached.0), Some(cached.1));
    }

    let as_query = format!("{asn}.asn.cymru.com.");
    let Some(org) = tokio::time::timeout(
        Duration::from_millis(2500),
        resilient_dns_lookup(resolver, &as_query, RecordType::TXT),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .flatten()
    .and_then(|l| first_txt_from_lookup(&l))
    .and_then(|txt| {
        txt.split('|')
            .nth(4)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "NA")
    }) else {
        return (None, None);
    };

    let isp = clean_isp_from_org(&org);

    let mut guard = asn_profile_cache().write().await;
    if guard.len() >= 1024 {
        guard.retain(|_, v| v.cached_at.elapsed() < Duration::from_secs(86_400));
    }
    guard.insert(
        asn.to_string(),
        CachedAsnProfile {
            org: org.clone(),
            isp: isp.clone(),
            cached_at: Instant::now(),
        },
    );

    (Some(org), Some(isp))
}

/// Reliable TCP/43 fallback (`whois.cymru.com:43`) returning all 5 BGP fields in 1 RTT
/// whenever UDP/53 `origin.asn.cymru.com` experiences wireless packet loss or DNSBL filtering.
async fn lookup_cymru_tcp_whois(resolver: &TokioResolver, ip: IpAddr) -> Option<CymruBgpFields> {
    let whois_ip = if has_vantage_ipv6_egress().await {
        if let Ok(v6s) = resilient_aaaa_lookup(resolver, "whois.cymru.com").await {
            v6s.into_iter().next().map(IpAddr::V6)
        } else {
            None
        }
    } else {
        None
    };

    let target_ip = match whois_ip {
        Some(v6) => v6,
        None => resilient_a_lookup(resolver, "v4.whois.cymru.com")
            .await
            .ok()?
            .into_iter()
            .next()
            .map(IpAddr::V4)?,
    };

    let exchange = async {
        let mut stream = TcpStream::connect(SocketAddr::new(target_ip, 43))
            .await
            .ok()?;
        let _ = stream.set_nodelay(true);
        let cmd = format!(" -v {ip}\r\n");
        stream.write_all(cmd.as_bytes()).await.ok()?;

        let mut resp = String::with_capacity(256);
        stream.read_to_string(&mut resp).await.ok()?;
        Some(resp)
    };

    let raw = tokio::time::timeout(Duration::from_millis(2500), exchange)
        .await
        .ok()??;

    for line in raw.lines() {
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() < 7 {
            continue;
        }
        let raw_asn = cols[0];
        if raw_asn.is_empty() || !raw_asn.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }

        let asn = format!("AS{raw_asn}");
        let bgp_prefix = (!cols[2].is_empty() && cols[2] != "NA").then(|| cols[2].to_string());
        let country = (!cols[3].is_empty() && cols[3] != "NA").then(|| {
            let cc = cols[3];
            let rir = cols[4].to_ascii_uppercase();
            if rir.is_empty() || rir == "NA" {
                cc.to_string()
            } else {
                format!("{cc} · {rir}")
            }
        });
        let org = (!cols[6].is_empty() && cols[6] != "NA").then(|| cols[6].to_string());
        let isp = org.as_deref().map(clean_isp_from_org);

        return Some(CymruBgpFields {
            asn,
            bgp_prefix,
            country,
            org,
            isp,
        });
    }

    None
}

async fn lookup_cymru_dns_bgp(
    resolver: &TokioResolver,
    cymru_origin: &str,
) -> Option<CymruBgpFields> {
    let origin_lookup = tokio::time::timeout(
        Duration::from_millis(2500),
        resilient_dns_lookup(resolver, cymru_origin, RecordType::TXT),
    )
    .await
    .ok()?
    .ok()??;

    let origin_txt = first_txt_from_lookup(&origin_lookup)?;
    let parts: Vec<&str> = origin_txt.split('|').map(str::trim).collect();
    let raw_asn = parts
        .first()?
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())?;

    let asn = format!("AS{raw_asn}");
    let bgp_prefix = parts
        .get(1)
        .filter(|s| !s.is_empty() && **s != "NA")
        .map(|s| (*s).to_string());
    let country = parts
        .get(2)
        .filter(|s| !s.is_empty() && **s != "NA")
        .map(|s| {
            let rir = parts.get(3).copied().unwrap_or("").to_ascii_uppercase();
            if rir.is_empty() || rir == "NA" {
                (*s).to_string()
            } else {
                format!("{s} · {rir}")
            }
        });

    let (org, isp) = lookup_asn_org_and_isp(resolver, &asn).await;
    Some(CymruBgpFields {
        asn,
        bgp_prefix,
        country,
        org,
        isp,
    })
}

async fn lookup_live_ip_metadata(resolver: &TokioResolver, ip: IpAddr) -> IpNetMeta {
    if !is_public_routable_ip(ip) {
        return IpNetMeta::default();
    }

    if let Some(cached) = whoami_meta_cache()
        .read()
        .await
        .get(&ip)
        .and_then(|(m, ts)| (ts.elapsed() < Duration::from_secs(3600)).then(|| m.clone()))
    {
        return cached;
    }

    let (arpa_name, cymru_origin) = build_reverse_zones(ip);

    let ptr_fut = async {
        match tokio::time::timeout(
            Duration::from_millis(400),
            resilient_dns_lookup(resolver, &arpa_name, RecordType::PTR),
        )
        .await
        {
            Ok(Ok(Some(lookup))) => lookup
                .answers()
                .iter()
                .find_map(|rec| match &rec.data {
                    RData::PTR(p) => {
                        let clean: String = p
                            .to_string()
                            .trim_end_matches('.')
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(253)
                            .collect();
                        (!clean.is_empty()).then_some(clean)
                    }
                    _ => None,
                })
                .or_else(|| Some("No PTR record (NODATA)".to_string())),
            Ok(Ok(None)) => Some("No PTR record (NXDOMAIN)".to_string()),
            _ => None,
        }
    };

    let bgp_fut = async {
        if let Some(mut dns_bgp) = lookup_cymru_dns_bgp(resolver, &cymru_origin).await {
            if dns_bgp.org.is_none() {
                if let Some(tcp_bgp) = lookup_cymru_tcp_whois(resolver, ip).await {
                    dns_bgp.org = tcp_bgp.org;
                    dns_bgp.isp = tcp_bgp.isp;
                }
            }
            return Some(dns_bgp);
        }
        tracing::debug!("Cymru DNS TXT timed out; failing over to TCP/43 whois.cymru.com");
        lookup_cymru_tcp_whois(resolver, ip).await
    };

    let (raw_ptr, bgp_opt) = tokio::join!(ptr_fut, bgp_fut);

    let mut meta = IpNetMeta::default();
    if let Some(bgp) = bgp_opt {
        meta.asn = Some(bgp.asn);
        meta.bgp_prefix = bgp.bgp_prefix;
        meta.country = bgp.country;
        meta.org = bgp.org;
        meta.isp = bgp.isp;
    } else {
        tracing::warn!("Both DNS TXT and TCP/43 BGP metadata lookups timed out; skipping cache");
    }

    let has_bgp = meta.asn.is_some() && meta.org.is_some();
    meta.ptr = finalize_ptr_label(raw_ptr, has_bgp);

    if meta.is_complete() {
        let mut guard = whoami_meta_cache().write().await;
        if guard.len() >= 2048 {
            guard.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(3600));
        }
        guard.insert(ip, (meta.clone(), Instant::now()));
    }

    meta
}

#[derive(Clone, Copy, Debug)]
struct CachedWanEgress {
    ipv4: Option<IpAddr>,
    ipv6: Option<IpAddr>,
    v6_route_ready: bool,
    cached_at: Instant,
}

fn wan_egress_cache() -> &'static RwLock<Option<CachedWanEgress>> {
    static CACHE: OnceLock<RwLock<Option<CachedWanEgress>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(None))
}

async fn probe_cloudflare_trace_ip(
    local_bind: IpAddr,
    edge_addrs: [SocketAddr; 2],
) -> Option<IpAddr> {
    for edge in edge_addrs {
        let client = reqwest::Client::builder()
            .local_address(local_bind)
            .resolve("one.one.one.one", edge)
            .timeout(Duration::from_millis(1200))
            .use_rustls_tls()
            .build()
            .ok()?;

        if let Ok(res) = client
            .get("https://one.one.one.one/cdn-cgi/trace")
            .send()
            .await
        {
            if let Ok(body) = res.text().await {
                if let Some(ip) = body
                    .lines()
                    .find_map(|line| line.strip_prefix("ip="))
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
                {
                    return Some(ip);
                }
            }
        }
    }
    None
}

async fn probe_ipify_with_resilient_dns(
    resolver: &TokioResolver,
    want_ipv6: bool,
) -> Option<IpAddr> {
    let (local_bind, host, resolved_ip) = if want_ipv6 {
        let v6 = resilient_aaaa_lookup(resolver, "api6.ipify.org")
            .await
            .ok()?
            .into_iter()
            .next()?;
        (
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "api6.ipify.org",
            IpAddr::V6(v6),
        )
    } else {
        let v4 = resilient_a_lookup(resolver, "api.ipify.org")
            .await
            .ok()?
            .into_iter()
            .next()?;
        (
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "api.ipify.org",
            IpAddr::V4(v4),
        )
    };

    let client = reqwest::Client::builder()
        .local_address(local_bind)
        .resolve(host, SocketAddr::new(resolved_ip, 443))
        .timeout(Duration::from_millis(1500))
        .use_rustls_tls()
        .build()
        .ok()?;

    let url = format!("https://{host}");
    let txt = client.get(url).send().await.ok()?.text().await.ok()?;
    txt.trim().parse::<IpAddr>().ok()
}

/// Discovers workstation public WAN IPv4/IPv6 egress without ever touching OS `getaddrinfo`.
async fn discover_local_wan_egress(
    resolver: &TokioResolver,
    v6_route_ready: bool,
) -> (Option<IpAddr>, Option<IpAddr>) {
    let cache = wan_egress_cache();
    if let Some(entry) = *cache.read().await {
        if entry.v6_route_ready == v6_route_ready
            && entry.cached_at.elapsed() < Duration::from_secs(30)
        {
            return (entry.ipv4, entry.ipv6);
        }
    }

    let v4_fut = async {
        let cf_v4 = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 443),
        ];
        if let Some(ip) = probe_cloudflare_trace_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cf_v4).await
        {
            return Some(ip);
        }
        probe_ipify_with_resilient_dns(resolver, false).await
    };

    let v6_fut = async {
        if !v6_route_ready {
            return None;
        }
        let cf_v6 = [
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                443,
            ),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
                443,
            ),
        ];
        if let Some(ip) = probe_cloudflare_trace_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED), cf_v6).await
        {
            return Some(ip);
        }
        probe_ipify_with_resilient_dns(resolver, true).await
    };

    let (ipv4, ipv6) = tokio::join!(v4_fut, v6_fut);

    if ipv4.is_some() || ipv6.is_some() {
        *cache.write().await = Some(CachedWanEgress {
            ipv4,
            ipv6,
            v6_route_ready,
            cached_at: Instant::now(),
        });
    } else {
        tracing::warn!("Local WAN egress probe returned no public IPv4 or IPv6 address");
    }

    (ipv4, ipv6)
}

/// Zero-allocation check skipping `ipv4.` / `ipv6.` single-stack sub-probes so IPv6 adoption %
/// reflects authentic Dual-Stack Happy Eyeballs winners on the primary portal host.
#[inline]
fn is_forced_single_stack_host(headers: &HeaderMap) -> bool {
    is_single_stack_probe_host_header(headers)
}

fn extract_loopback_proxy_ip_raw(headers: &HeaderMap, connect_ip: Option<IpAddr>) -> Option<&str> {
    let trust_proxy_headers = connect_ip.is_none_or(|ip| ip.is_loopback());
    if !trust_proxy_headers {
        return None;
    }

    headers
        .get("x-real-client-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn extract_forwarded_or_peer_ip(headers: &HeaderMap, connect_ip: Option<IpAddr>) -> Option<IpAddr> {
    extract_loopback_proxy_ip_raw(headers, connect_ip)
        .and_then(|raw| {
            raw.parse::<IpAddr>()
                .or_else(|_| raw.parse::<SocketAddr>().map(|sa| sa.ip()))
                .ok()
        })
        .or(connect_ip)
}

fn resolve_edge_pop(is_local_workstation: bool) -> String {
    if let Ok(pop) = std::env::var("EDGE_POP") {
        let trimmed = pop.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if is_local_workstation {
        "Workstation · WAN Egress".to_string()
    } else {
        "HostingViet · HAN".to_string()
    }
}

/// Zero-clone `FromRequestParts` extractor reading client IP and `User-Agent` profile in-place
/// (gracefully returning `None` for peer IP in `oneshot` tests where `ConnectInfo` is absent).
#[derive(Debug, Clone, Copy)]
pub struct AuditClientMeta {
    pub peer_or_forwarded_ip: Option<IpAddr>,
    pub detected_profile: BrowserProfile,
}

impl<S: Send + Sync> FromRequestParts<S> for AuditClientMeta {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let connect_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        let peer_or_forwarded_ip = extract_forwarded_or_peer_ip(&parts.headers, connect_ip);
        let detected_profile = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(BrowserProfile::from_user_agent)
            .unwrap_or_default();

        Ok(Self {
            peer_or_forwarded_ip,
            detected_profile,
        })
    }
}

#[derive(Deserialize, Default)]
pub struct IndexLangQuery {
    pub lang: Option<String>,
}

/// `GET /` & `GET /?lang=en` — Serves the localized Vietnamese/English web portal with SSR SEO `<head>`.
pub async fn index_handler(
    Extension(commercial): Extension<Arc<CommercialProfile>>,
    Query(query): Query<IndexLangQuery>,
    req: Request,
) -> Response {
    let connect_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let headers = req.headers();
    let lang = query
        .lang
        .as_deref()
        .map_or(ReportLang::Vi, ReportLang::from_query);
    let is_probe_sub = is_forced_single_stack_host(headers);
    let body = commercial.render_index_bytes_with_lang(INDEX_HTML, headers, connect_ip, lang);

    let mut res = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_LANGUAGE, lang.as_code()),
            (header::CACHE_CONTROL, "no-store, max-age=0"),
            (
                header::HeaderName::from_static("content-security-policy"),
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' https: http:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            ),
        ],
        body,
    )
        .into_response();

    if is_probe_sub {
        res.headers_mut().insert(
            header::HeaderName::from_static("x-robots-tag"),
            header::HeaderValue::from_static("noindex, follow"),
        );
    }
    res
}

/// `GET /.well-known/appspecific/com.chrome.devtools.json` — Quiet `204` for Chrome DevTools workspace probes.
pub async fn chrome_devtools_well_known_handler() -> Response {
    (
        StatusCode::NO_CONTENT,
        [(header::CACHE_CONTROL, "public, max-age=86400")],
    )
        .into_response()
}

#[derive(Serialize)]
pub struct PingResponse {
    pub ok: bool,
    pub ts_ms: i64,
}

/// `GET /api/ping` — Minimal-overhead endpoint for HEv3 racing & jitter sparklines.
pub async fn ping_handler() -> Response {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store, max-age=0"),
            (header::HeaderName::from_static("timing-allow-origin"), "*"),
        ],
        Json(PingResponse { ok: true, ts_ms }),
    )
        .into_response()
}

#[derive(Serialize)]
pub struct WanPingResponse {
    pub ipv4_rtt_ms: Option<u64>,
    pub ipv6_rtt_ms: Option<u64>,
}

/// `GET /api/wan-ping` — Real Dual-Stack WAN TCP RTT probe for local workstation (`127.0.0.1`) sessions.
pub async fn wan_ping_handler() -> Response {
    let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443);
    let v6_a = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );

    let v4_fut = async {
        let t0 = Instant::now();
        let ok = tokio::time::timeout(Duration::from_millis(450), async {
            tokio::select! {
                Ok(_) = TcpStream::connect(v4_a) => true,
                Ok(_) = TcpStream::connect(v4_b) => true,
                else => false,
            }
        })
        .await
        .unwrap_or(false);
        ok.then(|| (t0.elapsed().as_millis() as u64).max(1))
    };

    let v6_fut = async {
        let has_v6_route = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
            .and_then(|s| {
                s.connect(v6_a)?;
                s.local_addr()
            })
            .is_ok_and(|a| match a.ip() {
                IpAddr::V6(v6) => is_global_unicast_ipv6(v6),
                IpAddr::V4(_) => false,
            });
        if !has_v6_route {
            return None;
        }
        let t0 = Instant::now();
        tokio::time::timeout(Duration::from_millis(450), TcpStream::connect(v6_a))
            .await
            .ok()?
            .ok()?;
        Some((t0.elapsed().as_millis() as u64).max(1))
    };

    let (ipv4_rtt_ms, ipv6_rtt_ms) = tokio::join!(v4_fut, v6_fut);

    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store, max-age=0"),
            (header::HeaderName::from_static("timing-allow-origin"), "*"),
        ],
        Json(WanPingResponse {
            ipv4_rtt_ms,
            ipv6_rtt_ms,
        }),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
pub struct WhoamiQuery {
    pub wan: Option<String>,
}

#[derive(Serialize)]
pub struct WhoamiResponse {
    pub timezone: &'static str,
    pub observed_at_ict: String,
    pub ip_family: &'static str,
    pub client_ip: String,
    pub protocol: &'static str,
    pub vantage_ipv6_ready: bool,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub http_proto: Option<String>,
    pub ipv4_egress: Option<String>,
    pub ipv6_egress: Option<String>,
    pub asn: Option<String>,
    pub bgp_prefix: Option<String>,
    pub country: Option<String>,
    pub org: Option<String>,
    pub isp: Option<String>,
    pub ptr: Option<String>,
    pub edge_pop: String,
}

/// `GET /api/whoami` — Reports observed IP family, TLS/ALPN, PTR & live BGP ASN metadata.
/// Raw client IP is returned to the caller only and NEVER recorded in tracing logs.
#[tracing::instrument(name = "http_whoami", skip_all)]
pub async fn whoami_handler(
    State(state): State<AppState>,
    Query(query): Query<WhoamiQuery>,
    req: Request,
) -> Response {
    let headers = req.headers();
    let connect_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    let forwarded_raw = extract_loopback_proxy_ip_raw(headers, connect_ip);
    let is_unproxied_local_dev = forwarded_raw.is_none();

    let parsed_ip: Result<IpAddr, ()> = match forwarded_raw {
        Some(raw) => raw
            .parse::<IpAddr>()
            .or_else(|_| raw.parse::<SocketAddr>().map(|sa| sa.ip()))
            .map_err(|_| ()),
        None => Ok(connect_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))),
    };

    let want_wan = is_unproxied_local_dev
        && query
            .wan
            .as_deref()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let vantage_ipv6_ready = has_vantage_ipv6_egress().await;

    let mut ipv4_egress: Option<String> = None;
    let mut ipv6_egress: Option<String> = None;

    let effective_ip = match parsed_ip {
        Ok(ip) if ip.is_loopback() && want_wan => {
            let (v4, v6) = discover_local_wan_egress(&state.resolver, vantage_ipv6_ready).await;
            ipv4_egress = v4.map(|a| a.to_string());
            ipv6_egress = v6.map(|a| a.to_string());
            Ok(v6.or(v4).unwrap_or(ip))
        }
        Ok(ip) => Ok(ip),
        Err(()) => Err(()),
    };

    let enrich_live = want_wan || headers.contains_key(header::USER_AGENT);

    let (ip_family, client_ip, meta) = match effective_ip {
        Ok(ip @ IpAddr::V6(_)) => {
            let m = if enrich_live {
                lookup_live_ip_metadata(&state.resolver, ip).await
            } else {
                IpNetMeta::default()
            };
            ("ipv6", ip.to_string(), m)
        }
        Ok(ip @ IpAddr::V4(_)) => {
            let m = if enrich_live {
                lookup_live_ip_metadata(&state.resolver, ip).await
            } else {
                IpNetMeta::default()
            };
            ("ipv4", ip.to_string(), m)
        }
        Err(()) => ("unknown", "unknown".to_string(), IpNetMeta::default()),
    };

    let trust_proxy_meta = connect_ip.is_none_or(|ip| ip.is_loopback());
    let protocol = match trust_proxy_meta
        .then(|| {
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
        })
        .flatten()
    {
        Some(p) if p.eq_ignore_ascii_case("http") => "http",
        Some(p) if p.eq_ignore_ascii_case("https") => "https",
        _ if !trust_proxy_meta => "http",
        _ => "https",
    };

    let header_str = |name: &str| -> Option<String> {
        if !trust_proxy_meta {
            return None;
        }
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 24
                    && s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b' ')
                    })
            })
            .map(ToOwned::to_owned)
    };

    let edge_pop = resolve_edge_pop(want_wan);
    let observed_at_ict = crate::timezone::now_ict_rfc3339_secs();

    if enrich_live {
        tracing::info!(
            ip_family,
            vantage_ipv6_ready,
            asn = meta.asn.as_deref().unwrap_or("unresolved"),
            bgp_prefix = meta.bgp_prefix.as_deref().unwrap_or("unresolved"),
            country_rir = meta.country.as_deref().unwrap_or("unresolved"),
            isp = meta.isp.as_deref().unwrap_or("unresolved"),
            org = meta.org.as_deref().unwrap_or("unresolved"),
            ptr = meta.ptr.as_deref().unwrap_or("unresolved"),
            edge_pop = %edge_pop,
            "Resolved Your Connection BGP & reverse-DNS telemetry"
        );

        if !is_forced_single_stack_host(headers) {
            if let Ok(ip) = effective_ip {
                if let Some(masked_subnet) =
                    crate::domain::visitor::AnonymizedSubnet::from_client_ip(ip)
                {
                    let browser_profile = headers
                        .get(header::USER_AGENT)
                        .and_then(|v| v.to_str().ok())
                        .map(BrowserProfile::from_user_agent)
                        .unwrap_or_default();

                    state
                        .visitor_sink
                        .try_record(crate::domain::visitor::VisitorTelemetryEvent {
                            event_kind: crate::domain::visitor::VisitorEventKind::WhoamiProbe,
                            ip_family: masked_subnet.ip_family(),
                            masked_subnet,
                            asn: meta.asn.clone(),
                            bgp_prefix: meta.bgp_prefix.clone(),
                            country_rir: meta.country.clone(),
                            isp: meta.isp.clone(),
                            browser_profile,
                            vantage_ipv6_ready,
                            audited_domain: None,
                            edge_pop: edge_pop.clone(),
                            observed_at_ict: observed_at_ict.clone(),
                        });
                }
            }
        }
    }

    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store, max-age=0")],
        Json(WhoamiResponse {
            timezone: crate::timezone::ICT_IANA_ZONE,
            observed_at_ict,
            ip_family,
            client_ip,
            protocol,
            vantage_ipv6_ready,
            tls_version: header_str("x-tls-version"),
            alpn: header_str("x-tls-alpn"),
            http_proto: header_str("x-http-proto"),
            ipv4_egress,
            ipv6_egress,
            asn: meta.asn,
            bgp_prefix: meta.bgp_prefix,
            country: meta.country,
            org: meta.org,
            isp: meta.isp,
            ptr: meta.ptr,
            edge_pop,
        }),
    )
        .into_response()
}

fn default_strict() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRequest {
    pub domain: String,
    pub profile: Option<BrowserProfile>,
    #[serde(default = "default_strict")]
    pub strict_compliance: bool,
}

/// `POST /api/audit` — Runs a live 6-Gate domain audit with Anycast DNS failover & Vantage-Point Guard.
#[tracing::instrument(
    name = "http_audit_domain",
    skip_all,
    fields(
        domain = tracing::field::Empty,
        profile = tracing::field::Empty,
        strict_compliance = payload.strict_compliance,
    )
)]
pub async fn audit_domain_handler(
    State(state): State<AppState>,
    client_meta: AuditClientMeta,
    Json(payload): Json<AuditRequest>,
) -> Result<Json<AuditDossier>, ApiError> {
    let domain = normalize_domain_input(&payload.domain)?;
    let profile = payload.profile.unwrap_or(client_meta.detected_profile);

    let span = tracing::Span::current();
    span.record("domain", domain.as_str());
    span.record("profile", tracing::field::debug(profile));

    let strict = payload.strict_compliance;
    let quic_endpoint = state.next_quic_endpoint();

    // Heap-pin (`Box::pin`) isolates `audit_domain_handler`'s frame from the Axum router stack.
    let mut report = Box::pin(scan_endpoint_with_profile(
        &state.http_client,
        &state.resolver,
        &domain,
        strict,
        quic_endpoint.as_deref(),
        profile,
    ))
    .await
    .map_err(|e| ApiError::from_audit_error(&domain, e))?;

    if !report.web_ipv6_ready
        && report.resolved_ipv4.is_none()
        && !report.ns_ipv6_ready
        && !report.mx_ipv6_ready
    {
        let apex = crate::domain::primitives::zone_apex_for_delegation(&domain);
        match resilient_dns_lookup(&state.resolver, apex, RecordType::NS).await {
            Ok(None) => {
                return Err(ApiError::BadRequest(
                    "target domain does not exist or has no public NS delegation (NXDOMAIN)"
                        .to_string(),
                ));
            }
            Err(err) => {
                if resilient_dns_lookup(&state.resolver, "vn.", RecordType::NS)
                    .await
                    .is_ok()
                {
                    return Err(ApiError::BadRequest(
                        "target domain has lame or unreachable authoritative nameservers (DNS SERVFAIL)"
                            .to_string(),
                    ));
                }
                return Err(ApiError::Internal(format!(
                    "Upstream DNS unreachable from auditor host while querying '{domain}': {err}"
                )));
            }
            Ok(Some(_)) => {}
        }
    }

    if report.route_locality.is_none() && report.resolved_ipv4.is_some() {
        report.route_locality = Some(
            crate::domain::locality::inspect_target_route_locality(
                Some(&state.resolver),
                &report.domain,
                report.resolved_ipv4,
                report.resolved_ipv6,
                false,
                None,
            )
            .await,
        );
    }

    let mut report_dto = AuditReport {
        domain: report.domain.as_str().to_string(),
        web_ipv6_ready: report.web_ipv6_ready,
        web_ipv6_reachable: report.web_ipv6_reachable,
        mx_ipv6_ready: report.mx_ipv6_ready,
        ns_ipv6_ready: report.ns_ipv6_ready,
        strict_glue_ready: report.strict_glue_ready.unwrap_or(!strict),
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
        ..Default::default()
    };
    report_dto.synthesize_full_diagnosis(
        profile,
        Some(&report.https_rr),
        report.rolling_metrics.as_ref(),
    );

    if let Some(ref mut matrix) = report.pqc_matrix {
        matrix
            .evaluated_policy
            .get_or_insert_with(resolve_web_pqc_policy);
        report_dto.apply_pqc_telemetry(matrix);
    }

    if report_dto.web_ipv6_ready
        && !report_dto.web_ipv6_reachable
        && !has_vantage_ipv6_egress().await
    {
        report_dto.vulnerability_status = format_vantage_ipv4_only_diagnosis(
            report_dto.mx_ipv6_ready,
            report_dto.ns_ipv6_ready,
            report_dto.strict_glue_ready,
            &report.https_rr,
        );
    }

    let dossier = AuditDossier {
        domain: report_dto.domain,
        resolved_ipv4: report.resolved_ipv4,
        resolved_ipv6: report.resolved_ipv6,
        web_ipv6_ready: report_dto.web_ipv6_ready,
        web_ipv6_reachable: report_dto.web_ipv6_reachable,
        mx_ipv6_ready: report_dto.mx_ipv6_ready,
        ns_ipv6_ready: report_dto.ns_ipv6_ready,
        strict_glue_ready: report_dto.strict_glue_ready,
        probe_rtt_ms: report_dto.probe_rtt_ms,
        fallback_penalty_ms: report_dto.fallback_penalty_ms,
        hev3_verdict: report_dto.hev3_verdict,
        vulnerability_status: report_dto.vulnerability_status,
        rolling_metrics: report.rolling_metrics,
        trigger_source: TriggerSource::OnDemand,
        route_locality: report.route_locality,
        pqc_matrix: report.pqc_matrix,
    };

    if let Err(err) = state.repo.save_dossier(&dossier).await {
        tracing::warn!(error = %err, "failed to persist audit dossier; returning live result");
    }

    let is_loopback_peer = client_meta
        .peer_or_forwarded_ip
        .is_some_and(|ip| ip.is_loopback());
    let edge_pop = resolve_edge_pop(is_loopback_peer);
    let observed_at_ict = crate::timezone::now_ict_rfc3339_secs();
    let audited_domain = dossier.domain.clone();
    let web_v6_ok = dossier.web_ipv6_reachable;
    let resolver_bg = state.resolver.clone();
    let sink_bg = state.visitor_sink.clone();
    let peer_ip_opt = client_meta.peer_or_forwarded_ip;

    tokio::spawn(async move {
        let candidate_ip = match peer_ip_opt {
            Some(ip) if ip.is_loopback() => {
                if let Some(cached) = wan_egress_cache()
                    .read()
                    .await
                    .and_then(|c| c.ipv6.or(c.ipv4))
                {
                    Some(cached)
                } else {
                    let v6_ok = has_vantage_ipv6_egress().await;
                    let (v4, v6) = discover_local_wan_egress(&resolver_bg, v6_ok).await;
                    v6.or(v4)
                }
            }
            other => other,
        };

        if let Some(ip) = candidate_ip {
            if let Some(masked_subnet) =
                crate::domain::visitor::AnonymizedSubnet::from_client_ip(ip)
            {
                let meta = lookup_live_ip_metadata(&resolver_bg, ip).await;
                sink_bg.try_record(crate::domain::visitor::VisitorTelemetryEvent {
                    event_kind: crate::domain::visitor::VisitorEventKind::DomainAudit,
                    ip_family: masked_subnet.ip_family(),
                    masked_subnet,
                    asn: meta.asn,
                    bgp_prefix: meta.bgp_prefix,
                    country_rir: meta.country,
                    isp: meta.isp,
                    browser_profile: profile,
                    vantage_ipv6_ready: web_v6_ok
                        || masked_subnet.ip_family()
                            == crate::domain::visitor::VisitorIpFamily::Ipv6,
                    audited_domain: Some(audited_domain),
                    edge_pop,
                    observed_at_ict,
                });
            }
        }
    });

    Ok(Json(dossier))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfQuery {
    #[serde(default = "default_lang")]
    pub lang: String,
}

fn default_lang() -> String {
    "vi".to_string()
}

/// `GET /api/audit/{domain}/pdf?lang=vi|en` — Streams the localized Typst PDF dossier.
#[tracing::instrument(
    name = "http_audit_pdf",
    skip_all,
    fields(
        domain = tracing::field::Empty,
        lang = tracing::field::Empty,
    )
)]
pub async fn audit_pdf_handler(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    Query(query): Query<PdfQuery>,
) -> Result<Response, ApiError> {
    let normalized = normalize_domain_input(&domain)?;
    let report_lang = ReportLang::from_query(&query.lang);
    let lang = report_lang.as_code();

    let span = tracing::Span::current();
    span.record("domain", normalized.as_str());
    span.record("lang", lang);

    let dossier = state
        .repo
        .find_latest_by_domain(&normalized)
        .await?
        .ok_or(ApiError::NotFound(normalized))?;

    let report_dto = AuditReport::from(&dossier);

    let pdf_bytes =
        tokio::task::spawn_blocking(move || render_pdf_bytes_with_lang(&[report_dto], report_lang))
            .await
            .map_err(|e| ApiError::Internal(format!("pdf task panicked: {e}")))?
            .map_err(|e| ApiError::Internal(format!("typst pdf compilation failed: {e}")))?;

    let safe_domain: String = dossier
        .domain
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let filename = format!("ipv6-audit-{safe_domain}-{lang}.pdf");
    let disposition = format!("inline; filename=\"{filename}\"");

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/pdf")
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "no-store, max-age=0")
        .body(axum::body::Body::from(pdf_bytes))
        .map_err(|e| ApiError::Internal(e.to_string()))
}

#[derive(Deserialize, Default)]
pub struct AdminLimitQuery {
    pub limit: Option<usize>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AdminLoginPayload {
    pub username: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
}

#[derive(Serialize)]
pub struct AdminDossiersResponse {
    pub timezone: &'static str,
    pub generated_at_ict: String,
    pub edge_pop: String,
    pub total_returned: usize,
    pub pass_count: usize,
    pub warn_count: usize,
    pub crit_count: usize,
    pub dossiers: Vec<AuditDossier>,
}

fn is_https_request(headers: &HeaderMap, connect_ip: Option<IpAddr>) -> bool {
    connect_ip.is_none_or(|ip| ip.is_loopback())
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|p| p.eq_ignore_ascii_case("https"))
}

fn is_unproxied_loopback(headers: &HeaderMap, connect_ip: Option<IpAddr>) -> bool {
    if headers.contains_key("x-forwarded-for") || headers.contains_key("x-real-ip") {
        let Some(fwd_ip) = extract_forwarded_or_peer_ip(headers, None) else {
            return false;
        };
        if !fwd_ip.is_loopback() {
            return false;
        }
    }
    match connect_ip {
        Some(ip) => ip.is_loopback(),
        None => true,
    }
}

/// `GET /admin` — Serves the static NOC & PDPL Admin Console shell (`HttpOnly` cookie auth).
pub async fn admin_dashboard_page() -> Response {
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store, max-age=0"),
            (
                header::HeaderName::from_static("content-security-policy"),
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        ],
        Html(ADMIN_HTML),
    )
        .into_response()
}

/// `GET /api/admin/session` — Reports active session principal & configured auth capabilities.
pub async fn admin_session_status_handler(
    State(state): State<AppState>,
    Extension(guard): Extension<Arc<AdminAuthGuard>>,
    req: Request,
) -> Response {
    let headers = req.headers();
    let connect_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = extract_forwarded_or_peer_ip(headers, connect_ip);
    let loopback = is_unproxied_loopback(headers, connect_ip);
    let pw_configured = guard.has_password_account();
    let tok_configured = state.visitor_sink.configured_admin_token().is_some();

    match guard.authorize_request(
        state.visitor_sink.configured_admin_token(),
        headers,
        client_ip,
        loopback,
    ) {
        Ok(info) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store, max-age=0")],
            Json(serde_json::json!({
                "authenticated": true,
                "mode": format!("{:?}", info.mode),
                "principal": info.principal,
                "password_auth_configured": pw_configured,
                "token_auth_configured": tok_configured,
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store, max-age=0")],
            Json(serde_json::json!({
                "authenticated": false,
                "password_auth_configured": pw_configured,
                "token_auth_configured": tok_configured,
            })),
        )
            .into_response(),
    }
}

/// `POST /api/admin/session` — Authenticates Account ID + Passphrase (Argon2id) and mints an `HttpOnly` cookie.
pub async fn admin_login_handler(
    State(state): State<AppState>,
    Extension(guard): Extension<Arc<AdminAuthGuard>>,
    client_meta: AuditClientMeta,
    headers: HeaderMap,
    Json(payload): Json<AdminLoginPayload>,
) -> Response {
    if !has_csrf_admin_header(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "missing X-Requested-With CSRF header" })),
        )
            .into_response();
    }

    let is_https = is_https_request(&headers, None);

    match guard
        .authenticate_and_mint_cookie(
            state.visitor_sink.configured_admin_token(),
            payload.username.as_deref(),
            payload.password.as_deref(),
            payload.token.as_deref(),
            client_meta.peer_or_forwarded_ip,
            is_https,
        )
        .await
    {
        Ok((cookie_val, principal)) => (
            StatusCode::OK,
            [
                (header::SET_COOKIE, cookie_val.as_str()),
                (header::CACHE_CONTROL, "no-store, max-age=0"),
            ],
            Json(serde_json::json!({ "ok": true, "principal": principal })),
        )
            .into_response(),
        Err(err) => err.into_response(),
    }
}

/// `POST /api/admin/logout` — Revokes the active session in RAM and clears the cookie.
pub async fn admin_logout_handler(
    Extension(guard): Extension<Arc<AdminAuthGuard>>,
    headers: HeaderMap,
) -> Response {
    if !has_csrf_admin_header(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "missing X-Requested-With CSRF header" })),
        )
            .into_response();
    }
    let cleared = guard.revoke_cookie(&headers, is_https_request(&headers, None));
    (
        StatusCode::OK,
        [
            (header::SET_COOKIE, cleared.as_str()),
            (header::CACHE_CONTROL, "no-store, max-age=0"),
        ],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

/// `GET /api/admin/visitors?limit=50` — Returns PDPL-anonymized IPv6 adoption & ASN telemetry.
#[tracing::instrument(name = "http_admin_visitors", skip_all)]
pub async fn admin_visitors_handler(
    State(state): State<AppState>,
    Extension(guard): Extension<Arc<AdminAuthGuard>>,
    Query(query): Query<AdminLimitQuery>,
    req: Request,
) -> Result<Response, ApiError> {
    let headers = req.headers();
    let connect_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = extract_forwarded_or_peer_ip(headers, connect_ip);
    let loopback = is_unproxied_loopback(headers, connect_ip);

    if let Err(resp) = guard.authorize_request(
        state.visitor_sink.configured_admin_token(),
        headers,
        client_ip,
        loopback,
    ) {
        return Ok(resp.into_response());
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let summary = state.visitor_sink.summarize(limit).await?;

    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store, max-age=0")],
        Json(summary),
    )
        .into_response())
}

/// `GET /api/admin/dossiers?limit=50` — Returns recent 6-Gate `AuditDossier` records.
#[tracing::instrument(name = "http_admin_dossiers", skip_all)]
pub async fn admin_dossiers_handler(
    State(state): State<AppState>,
    Extension(guard): Extension<Arc<AdminAuthGuard>>,
    Query(query): Query<AdminLimitQuery>,
    req: Request,
) -> Result<Response, ApiError> {
    let headers = req.headers();
    let connect_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = extract_forwarded_or_peer_ip(headers, connect_ip);
    let loopback = is_unproxied_loopback(headers, connect_ip);

    if let Err(resp) = guard.authorize_request(
        state.visitor_sink.configured_admin_token(),
        headers,
        client_ip,
        loopback,
    ) {
        return Ok(resp.into_response());
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let dossiers = state.repo.list_recent(limit).await?;

    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut crit_count = 0usize;
    for d in &dossiers {
        if d.vulnerability_status.starts_with("CRITICAL")
            || !d.web_ipv6_ready
            || !d.web_ipv6_reachable
        {
            crit_count += 1;
        } else if d.vulnerability_status.starts_with("PASS")
            || d.vulnerability_status.starts_with("OPTIMIZED")
        {
            pass_count += 1;
        } else {
            warn_count += 1;
        }
    }

    let is_local = client_ip.is_some_and(|ip| ip.is_loopback());
    let payload = AdminDossiersResponse {
        timezone: crate::timezone::ICT_IANA_ZONE,
        generated_at_ict: crate::timezone::now_ict_rfc3339_secs(),
        edge_pop: resolve_edge_pop(is_local),
        total_returned: dossiers.len(),
        pass_count,
        warn_count,
        crit_count,
        dossiers,
    };

    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store, max-age=0")],
        Json(payload),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn clean_isp_from_org_handles_apnic_and_arin_cymru_formats() {
        // 1. Explicit hyphen / en-dash delimiter (Viettel AS7552 & Cloudflare)
        assert_eq!(
            clean_isp_from_org("VIETEL-AS-AP - Viettel Group, VN"),
            "Viettel Group, VN"
        );
        assert_eq!(
            clean_isp_from_org("VIETEL-AS-AP – Viettel Group, VN"),
            "Viettel Group, VN"
        );
        assert_eq!(
            clean_isp_from_org("CLOUDFLARENET - Cloudflare, Inc., US"),
            "Cloudflare, Inc., US"
        );

        // 2. Space-delimited APNIC RPSL handles without hyphen separator (VNPT, FPT, CMC)
        assert_eq!(
            clean_isp_from_org("VNPT-AS-VN VNPT Corp, VN"),
            "VNPT Corp, VN"
        );
        assert_eq!(
            clean_isp_from_org(
                "FPT-AS-AP The Corporation for Financing & Promoting Technology, VN"
            ),
            "The Corporation for Financing & Promoting Technology, VN"
        );
        assert_eq!(
            clean_isp_from_org("CMCTELECOM-AS-VN CMC Telecom Infrastructure Company, VN"),
            "CMC Telecom Infrastructure Company, VN"
        );

        // 3. Single-token comma-suffixed ARIN handles MUST NOT collapse to "US" / "VN"
        assert_eq!(clean_isp_from_org("CLOUDFLARENET, US"), "CLOUDFLARENET, US");
        assert_eq!(
            clean_isp_from_org("GOOGLE-CLOUD-PLATFORM, US"),
            "GOOGLE-CLOUD-PLATFORM, US"
        );

        // 4. Already-clean organization names and degenerate trailing separators
        assert_eq!(clean_isp_from_org("Viettel Group, VN"), "Viettel Group, VN");
        assert_eq!(clean_isp_from_org("VIETEL-AS-AP -   "), "VIETEL-AS-AP");
        assert_eq!(clean_isp_from_org("   "), "");
    }

    #[test]
    fn whoami_cache_accepts_fpt_ipv6_unassigned_ptr_once_bgp_is_complete() {
        let ptr = finalize_ptr_label(None, true);
        assert_eq!(ptr.as_deref(), Some("No PTR record (unassigned)"));

        let fpt_meta = IpNetMeta {
            asn: Some("AS18403".to_string()),
            bgp_prefix: Some("2405:4803:fcc0::/43".to_string()),
            country: Some("VN · APNIC".to_string()),
            org: Some("FPT-VN - FPT Telecom Company, VN".to_string()),
            isp: Some("FPT Telecom Company, VN".to_string()),
            ptr,
        };
        assert!(fpt_meta.is_complete());

        let transient_drop = IpNetMeta {
            asn: None,
            bgp_prefix: None,
            country: None,
            org: None,
            isp: None,
            ptr: finalize_ptr_label(None, false),
        };
        assert!(!transient_drop.is_complete());
        assert_eq!(transient_drop.ptr, None);
    }

    #[test]
    fn normalize_domain_input_blocks_anti_oracle_targets_and_normalizes_urls() {
        assert_eq!(
            normalize_domain_input("HTTPS://Viettel.VN./cloud?utm=1").unwrap(),
            "viettel.vn"
        );
        assert_eq!(
            normalize_domain_input("https://portal.gov.vn:8443/login").unwrap(),
            "portal.gov.vn"
        );
        for bad in [
            "",
            "localhost",
            "vnptvn",
            "127.0.0.1",
            "169.254.169.254",
            "[::1]",
            "intranet.local",
            "db.internal",
            "router.arpa",
            "https://viettel.vn@evil-oracle.com",
            "viettel.vn:0",
            "viettel.vn:99999",
        ] {
            assert!(
                normalize_domain_input(bad).is_err(),
                "expected anti-oracle rejection for {bad}"
            );
        }
    }

    proptest! {
        #[test]
        fn clean_isp_from_org_never_panics_or_leaves_leading_hyphens(raw in "\\PC*") {
            let out = clean_isp_from_org(&raw);
            if raw.split_once(' ').is_some_and(|(_, r)| r.trim_start().starts_with('-')) {
                prop_assert!(!out.starts_with('-'));
            }
        }

        #[test]
        fn normalize_domain_input_never_panics_on_arbitrary_unicode(raw in "\\PC*") {
            let _ = normalize_domain_input(&raw);
        }
    }
}
