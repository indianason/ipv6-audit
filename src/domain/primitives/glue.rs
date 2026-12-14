// src/domain/primitives/glue.rs

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use hickory_resolver::proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::RwLock;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::hev3::has_vantage_ipv6_egress;
use super::resolver::{
    is_publicly_auditable_ip, resilient_a_lookup, resilient_aaaa_lookup, resilient_dns_lookup,
    shared_public_anycast_resolver,
};
use super::types::zone_apex_for_delegation;

type TldServerCache = RwLock<HashMap<String, (Vec<SocketAddr>, Instant)>>;
type GlueZoneCache = RwLock<HashMap<String, (bool, Instant)>>;

const TLD_QUERY_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_TCP_DNS_RESPONSE_BYTES: usize = 4096;
const MAX_GLUE_BAILIWICK_DEPTH: u8 = 3;
const TLD_CACHE_TTL: Duration = Duration::from_secs(600);
const GLUE_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_GLUE_CACHE_ENTRIES: usize = 2048;

/// Pure, deterministic classification of a parent TLD referral `Message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferralEvaluation {
    GluedInReferral,
    NeedsOutOfBailiwickCheck(Vec<String>),
    MissingRequiredGlue,
    NoDelegation,
}

fn normalize_dns_name(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Returns `true` if `ns_host` is equal to or a subdomain of `zone` (in-bailiwick).
pub fn is_in_bailiwick(ns_host: &str, zone: &str) -> bool {
    if ns_host == zone {
        return true;
    }
    ns_host
        .strip_suffix(zone)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Evaluates a raw parent-TLD DNS response packet without performing any network I/O.
pub fn evaluate_referral_message(zone: &str, msg: &Message) -> ReferralEvaluation {
    if msg.metadata.response_code != ResponseCode::NoError {
        return ReferralEvaluation::NoDelegation;
    }

    let normalized_zone = normalize_dns_name(zone);

    let mut delegated_ns = BTreeSet::new();
    for record in msg.authorities.iter().chain(msg.answers.iter()) {
        if let RData::NS(ns_rdata) = &record.data {
            if normalize_dns_name(&record.name.to_string()) == normalized_zone {
                let target = normalize_dns_name(&ns_rdata.to_string());
                if !target.is_empty() {
                    delegated_ns.insert(target);
                }
            }
        }
    }

    if delegated_ns.is_empty() {
        return ReferralEvaluation::NoDelegation;
    }

    let mut glued_v6_hosts = BTreeSet::new();
    for record in msg.additionals.iter().chain(msg.answers.iter()) {
        if let RData::AAAA(aaaa) = &record.data {
            if is_publicly_auditable_ip(IpAddr::V6(aaaa.0)) {
                glued_v6_hosts.insert(normalize_dns_name(&record.name.to_string()));
            }
        }
    }

    if delegated_ns.iter().any(|ns| glued_v6_hosts.contains(ns)) {
        return ReferralEvaluation::GluedInReferral;
    }

    let out_of_bailiwick: Vec<String> = delegated_ns
        .into_iter()
        .filter(|ns| !is_in_bailiwick(ns, &normalized_zone))
        .collect();

    if out_of_bailiwick.is_empty() {
        ReferralEvaluation::MissingRequiredGlue
    } else {
        ReferralEvaluation::NeedsOutOfBailiwickCheck(out_of_bailiwick)
    }
}

fn next_dns_tx_id() -> u16 {
    static COUNTER: AtomicU16 = AtomicU16::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(0x5a5a);
    seq ^ nanos.rotate_left(5)
}

fn build_referral_query_bytes(zone: &str, tx_id: u16) -> Result<Vec<u8>, String> {
    let fqdn = format!("{}.", zone.trim_end_matches('.'));
    let qname = Name::from_ascii(&fqdn).map_err(|e| format!("invalid DNS name '{fqdn}': {e}"))?;

    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = false;
    msg.add_query(Query::query(qname, RecordType::NS));

    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    msg.edns = Some(edns);

    msg.to_vec()
        .map_err(|e| format!("failed to encode referral query: {e}"))
}

async fn send_tcp_dns_query(
    server: SocketAddr,
    wire_query: &[u8],
    tx_id: u16,
    timeout: Duration,
) -> Result<Message, String> {
    let tcp_exchange = async {
        let mut stream = TcpStream::connect(server)
            .await
            .map_err(|e| format!("TCP/53 connect failed: {e}"))?;

        let len_prefix = u16::try_from(wire_query.len())
            .map_err(|_| "DNS query exceeds 65535 bytes".to_string())?
            .to_be_bytes();

        stream
            .write_all(&len_prefix)
            .await
            .map_err(|e| format!("TCP/53 write prefix failed: {e}"))?;
        stream
            .write_all(wire_query)
            .await
            .map_err(|e| format!("TCP/53 write body failed: {e}"))?;

        let mut resp_len_buf = [0u8; 2];
        stream
            .read_exact(&mut resp_len_buf)
            .await
            .map_err(|e| format!("TCP/53 read length failed: {e}"))?;
        let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
        if resp_len == 0 {
            return Err("TCP/53 empty DNS response".to_string());
        }
        if resp_len > MAX_TCP_DNS_RESPONSE_BYTES {
            return Err(format!(
                "TCP/53 DNS response length {resp_len} exceeds {MAX_TCP_DNS_RESPONSE_BYTES}B cap"
            ));
        }

        let mut resp_buf = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp_buf)
            .await
            .map_err(|e| format!("TCP/53 read body failed: {e}"))?;

        let msg = Message::from_vec(&resp_buf).map_err(|e| format!("TCP/53 decode failed: {e}"))?;
        if msg.metadata.id != tx_id || msg.metadata.message_type != MessageType::Response {
            return Err("TCP/53 mismatched DNS transaction ID".to_string());
        }
        Ok(msg)
    };

    tokio::time::timeout(timeout, tcp_exchange)
        .await
        .map_err(|_| "TCP/53 DNS query timed out".to_string())?
}

/// Sends a non-recursive DNS query over UDP/53 and upgrades to TCP/53 if `TC = 1`.
async fn send_udp_or_tcp_dns_query(
    server: SocketAddr,
    wire_query: &[u8],
    tx_id: u16,
    timeout: Duration,
) -> Result<Message, String> {
    let bind_addr = match server {
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };

    let udp_exchange = async {
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| format!("UDP bind failed: {e}"))?;
        sock.connect(server)
            .await
            .map_err(|e| format!("UDP connect failed: {e}"))?;
        sock.send(wire_query)
            .await
            .map_err(|e| format!("UDP send failed: {e}"))?;

        let mut buf = [0u8; 2048];
        for _ in 0..2 {
            let len = sock
                .recv(&mut buf)
                .await
                .map_err(|e| format!("UDP recv failed: {e}"))?;
            let msg =
                Message::from_vec(&buf[..len]).map_err(|e| format!("UDP decode failed: {e}"))?;
            if msg.metadata.id == tx_id && msg.metadata.message_type == MessageType::Response {
                return Ok(msg);
            }
        }
        Err("UDP DNS transaction ID mismatch".to_string())
    };

    let udp_msg = tokio::time::timeout(timeout, udp_exchange)
        .await
        .map_err(|_| "UDP/53 DNS query timed out".to_string())??;

    if udp_msg.metadata.truncation {
        debug!(%server, "TLD referral truncated (TC=1); upgrading to TCP/53");
        return send_tcp_dns_query(server, wire_query, tx_id, timeout).await;
    }

    Ok(udp_msg)
}

fn tld_server_cache() -> &'static TldServerCache {
    static CACHE: OnceLock<TldServerCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn glue_zone_cache() -> &'static GlueZoneCache {
    static CACHE: OnceLock<GlueZoneCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

async fn lookup_cached_tld_servers(parent: &str) -> Option<Vec<SocketAddr>> {
    let guard = tld_server_cache().read().await;
    guard.get(parent).and_then(|(servers, cached_at)| {
        (cached_at.elapsed() < TLD_CACHE_TTL).then(|| servers.clone())
    })
}

async fn store_cached_tld_servers(parent: &str, servers: Vec<SocketAddr>) {
    let mut guard = tld_server_cache().write().await;
    if guard.len() >= 256 {
        guard.retain(|_, (_, ts)| ts.elapsed() < TLD_CACHE_TTL);
    }
    guard.insert(parent.to_string(), (servers, Instant::now()));
}

async fn lookup_cached_glue(zone: &str) -> Option<bool> {
    let guard = glue_zone_cache().read().await;
    guard
        .get(zone)
        .and_then(|&(verdict, cached_at)| (cached_at.elapsed() < GLUE_CACHE_TTL).then_some(verdict))
}

async fn store_cached_glue(zone: String, verdict: bool) {
    let mut guard = glue_zone_cache().write().await;
    if guard.len() >= MAX_GLUE_CACHE_ENTRIES {
        guard.retain(|_, (_, ts)| ts.elapsed() < GLUE_CACHE_TTL);
        if guard.len() >= MAX_GLUE_CACHE_ENTRIES {
            guard.clear();
        }
    }
    guard.insert(zone, (verdict, Instant::now()));
}

/// Permanent IANA Root Server Anycast endpoints (`K`, `F`, `L`, `A` — mirrored at VNIX Hanoi/HCMC).
const IANA_ROOT_SERVERS_V6: &[&str] = &[
    "[2001:7fd::1]:53",         // k.root-servers.net (RIPE NCC)
    "[2001:500:2f::f]:53",      // f.root-servers.net (ISC)
    "[2001:500:9f::42]:53",     // l.root-servers.net (ICANN)
    "[2001:503:ba3e::2:30]:53", // a.root-servers.net (Verisign)
];

const IANA_ROOT_SERVERS_V4: &[&str] = &[
    "193.0.14.129:53", // k.root-servers.net
    "192.5.5.241:53",  // f.root-servers.net
    "199.7.83.42:53",  // l.root-servers.net
    "198.41.0.4:53",   // a.root-servers.net
];

/*
/// Sovereign fast-path ONLY for Vietnam `.vn` & VNNIC second-level zones (`.com.vn`, `.gov.vn`,
/// `.io.vn`, `.ai.vn`, `.id.vn`, etc., served directly by VNNIC `b..g.dns-servers.vn`).
fn bootstrap_vnnic_servers(parent: &str) -> Vec<SocketAddr> {
    let raw: &[&str] = match parent {
        "vn" | "com.vn" | "net.vn" | "org.vn" | "gov.vn" | "edu.vn" | "biz.vn" | "ac.vn"
        | "info.vn" | "pro.vn" | "health.vn" | "name.vn" | "io.vn" | "ai.vn" | "id.vn" => &[
            "[2001:dc8:1:2::105]:53",      // b.dns-servers.vn
            "[2001:dc8:8000:2::105]:53",   // d.dns-servers.vn
            "[2001:dc8:1000:2::105]:53",   // e.dns-servers.vn
            "[2001:500:14:6115:ad::1]:53", // g.dns-servers.vn
            "203.119.73.105:53",           // b.dns-servers.vn (IPv4)
            "203.119.60.105:53",           // e.dns-servers.vn (IPv4)
        ],
        _ => &[],
    };
    raw.iter().filter_map(|s| s.parse().ok()).collect()
}
*/

/// Sovereign fast-path ONLY for Vietnam `.vn` & all VNNIC second-level zones (`.ap.vn`, `.ad.vn`,
/// `.on.vn`, `.com.vn`, `.gov.vn`, `.io.vn`, `.ai.vn`, `.id.vn`, provincial `.vn`, etc.) served
/// directly by VNNIC `b..g.dns-servers.vn`.
fn bootstrap_vnnic_servers(parent: &str) -> Vec<SocketAddr> {
    let is_vnnic_zone = parent == "vn"
        || parent
            .strip_suffix(".vn")
            .is_some_and(super::types::is_vnnic_second_level_suffix);

    let raw: &[&str] = if is_vnnic_zone {
        &[
            "[2001:dc8:1:2::105]:53",      // b.dns-servers.vn
            "[2001:dc8:8000:2::105]:53",   // d.dns-servers.vn
            "[2001:dc8:1000:2::105]:53",   // e.dns-servers.vn
            "[2001:500:14:6115:ad::1]:53", // g.dns-servers.vn
            "203.119.73.105:53",           // b.dns-servers.vn (IPv4)
            "203.119.60.105:53",           // e.dns-servers.vn (IPv4)
        ]
    } else {
        &[]
    };
    raw.iter().filter_map(|s| s.parse().ok()).collect()
}

/// Pure sans-I/O extractor that pulls authoritative TLD `AAAA` + `A` glue from an IANA Root referral.
pub(super) fn extract_tld_servers_from_root_referral(tld: &str, msg: &Message) -> Vec<SocketAddr> {
    if msg.metadata.response_code != ResponseCode::NoError {
        return Vec::new();
    }

    let normalized_tld = normalize_dns_name(tld);
    let mut delegated_ns = BTreeSet::new();

    for record in msg.authorities.iter().chain(msg.answers.iter()) {
        if let RData::NS(ns_rdata) = &record.data {
            if normalize_dns_name(&record.name.to_string()) == normalized_tld {
                let target = normalize_dns_name(&ns_rdata.to_string());
                if !target.is_empty() {
                    delegated_ns.insert(target);
                }
            }
        }
    }

    if delegated_ns.is_empty() {
        return Vec::new();
    }

    let mut v6_addrs = Vec::new();
    let mut v4_addrs = Vec::new();

    for record in msg.additionals.iter().chain(msg.answers.iter()) {
        let owner = normalize_dns_name(&record.name.to_string());
        if !delegated_ns.contains(&owner) {
            continue;
        }
        match &record.data {
            RData::AAAA(aaaa) if is_publicly_auditable_ip(IpAddr::V6(aaaa.0)) => {
                let sock = SocketAddr::new(IpAddr::V6(aaaa.0), 53);
                if !v6_addrs.contains(&sock) {
                    v6_addrs.push(sock);
                }
            }
            RData::A(a) if is_publicly_auditable_ip(IpAddr::V4(a.0)) => {
                let sock = SocketAddr::new(IpAddr::V4(a.0), 53);
                if !v4_addrs.contains(&sock) {
                    v4_addrs.push(sock);
                }
            }
            _ => {}
        }
    }

    if v6_addrs.is_empty() {
        return Vec::new();
    }

    let mut ordered = Vec::with_capacity(5);
    ordered.extend(v6_addrs.into_iter().take(3));
    ordered.extend(v4_addrs.into_iter().take(2));
    ordered
}

/// Queries IANA Root Servers (`RD = 0`) to discover live authoritative TLD servers for ANY global TLD.
async fn discover_tld_from_iana_root(tld: &str, can_use_v6_wire: bool) -> Vec<SocketAddr> {
    if tld.contains('.') {
        return Vec::new();
    }

    let tx_id = next_dns_tx_id();
    let Ok(wire_query) = build_referral_query_bytes(tld, tx_id) else {
        return Vec::new();
    };

    let root_iter = IANA_ROOT_SERVERS_V6
        .iter()
        .filter(|_| can_use_v6_wire)
        .chain(IANA_ROOT_SERVERS_V4.iter())
        .filter_map(|s| s.parse::<SocketAddr>().ok());

    for root_addr in root_iter.take(4) {
        if let Ok(msg) =
            send_udp_or_tcp_dns_query(root_addr, &wire_query, tx_id, Duration::from_millis(900))
                .await
        {
            let servers = extract_tld_servers_from_root_referral(tld, &msg);
            if !servers.is_empty() {
                debug!(
                    tld,
                    %root_addr,
                    count = servers.len(),
                    "Discovered authoritative TLD IPv6 servers directly from IANA Root referral"
                );
                return servers;
            }
        }
    }

    Vec::new()
}

/// Walks upward from `zone` (e.g. `vcb.com.vn` -> `com.vn` -> `vn`) with 10-minute TLD caching,
/// Anycast NS fallback, and universal IANA Root referral discovery.
async fn discover_parent_tld_servers(
    resolver: &TokioResolver,
    zone: &str,
) -> Vec<(String, Vec<SocketAddr>)> {
    let mut candidates = Vec::new();
    let mut cursor = zone;
    let can_use_v6_wire = has_vantage_ipv6_egress().await;

    while let Some((_, parent)) = cursor.split_once('.') {
        cursor = parent;
        if parent.is_empty() {
            break;
        }

        if let Some(cached) = lookup_cached_tld_servers(parent).await {
            candidates.push((parent.to_string(), cached));
            continue;
        }

        let parent_fqdn = format!("{parent}.");
        let mut ns_lookup = match resilient_dns_lookup(resolver, &parent_fqdn, RecordType::NS).await
        {
            Ok(Some(r)) => Some(r),
            _ => None,
        };

        if ns_lookup.is_none() {
            if let Ok(anycast) = shared_public_anycast_resolver() {
                ns_lookup = tokio::time::timeout(
                    Duration::from_millis(1200),
                    anycast.lookup(&parent_fqdn, RecordType::NS),
                )
                .await
                .ok()
                .and_then(Result::ok);
            }
        }

        let mut v6_addrs = Vec::new();
        let mut v4_addrs = Vec::new();

        if let Some(ns_records) = ns_lookup {
            for record in ns_records.answers().iter().take(4) {
                if let RData::NS(ns_rdata) = &record.data {
                    let ns_target = ns_rdata.0.to_ascii();
                    let (v6_res, v4_res) = tokio::join!(
                        resilient_aaaa_lookup(resolver, &ns_target),
                        resilient_a_lookup(resolver, &ns_target),
                    );

                    if let Ok(v6_ips) = v6_res {
                        for ip in v6_ips {
                            if is_publicly_auditable_ip(IpAddr::V6(ip)) {
                                let sock = SocketAddr::new(IpAddr::V6(ip), 53);
                                if !v6_addrs.contains(&sock) {
                                    v6_addrs.push(sock);
                                }
                            }
                        }
                    }
                    if let Ok(v4_ips) = v4_res {
                        for ip in v4_ips {
                            if is_publicly_auditable_ip(IpAddr::V4(ip)) {
                                let sock = SocketAddr::new(IpAddr::V4(ip), 53);
                                if !v4_addrs.contains(&sock) {
                                    v4_addrs.push(sock);
                                }
                            }
                        }
                    }
                }
            }
        }

        if !v6_addrs.is_empty() {
            let mut ordered = Vec::with_capacity(4);
            ordered.extend(v6_addrs.into_iter().take(2));
            ordered.extend(v4_addrs.into_iter().take(2));
            store_cached_tld_servers(parent, ordered.clone()).await;
            candidates.push((parent.to_string(), ordered));
            continue;
        }

        let root_discovered = discover_tld_from_iana_root(parent, can_use_v6_wire).await;
        if !root_discovered.is_empty() {
            store_cached_tld_servers(parent, root_discovered.clone()).await;
            candidates.push((parent.to_string(), root_discovered));
            continue;
        }

        let vn_bootstrap = bootstrap_vnnic_servers(parent);
        if !vn_bootstrap.is_empty() {
            debug!(
                zone,
                parent, "Using VNNIC .vn authoritative bootstrap servers after DNS miss"
            );
            store_cached_tld_servers(parent, vn_bootstrap.clone()).await;
            candidates.push((parent.to_string(), vn_bootstrap));
        } else {
            warn!(
                zone,
                parent, "Parent TLD registry lacks IPv6 nameserver endpoints"
            );
        }
    }

    candidates
}

async fn evaluate_zone_glue_uncached(
    resolver: &TokioResolver,
    audited_domain: &str,
    zone: &str,
    via_ns_host: Option<&str>,
    depth: u8,
    visited: &mut BTreeSet<String>,
) -> (bool, bool) {
    let parent_levels = discover_parent_tld_servers(resolver, zone).await;
    if parent_levels.is_empty() {
        warn!(
            audited_domain,
            zone, depth, "Unable to locate IPv6-capable parent TLD nameservers"
        );
        return (false, false);
    }

    let tx_id = next_dns_tx_id();
    let Ok(wire_query) = build_referral_query_bytes(zone, tx_id) else {
        return (false, false);
    };

    let can_use_v6_wire = has_vantage_ipv6_egress().await;
    for (parent_zone, tld_servers) in parent_levels {
        for server in tld_servers {
            if server.is_ipv6() && !can_use_v6_wire {
                continue;
            }

            let msg = match send_udp_or_tcp_dns_query(server, &wire_query, tx_id, TLD_QUERY_TIMEOUT)
                .await
            {
                Ok(m) => m,
                Err(err) => {
                    debug!(%server, audited_domain, zone, error = %err, "Parent TLD query attempt failed");
                    continue;
                }
            };

            match evaluate_referral_message(zone, &msg) {
                ReferralEvaluation::GluedInReferral => {
                    info!(
                        audited_domain,
                        zone,
                        parent_zone,
                        ns_host = via_ns_host.unwrap_or("<in-bailiwick>"),
                        depth,
                        %server,
                        "Verified IPv6 AAAA Glue Record in parent TLD referral"
                    );
                    return (true, false);
                }
                ReferralEvaluation::MissingRequiredGlue => {
                    warn!(
                        audited_domain,
                        zone,
                        parent_zone,
                        ns_host = via_ns_host.unwrap_or("<in-bailiwick>"),
                        depth,
                        %server,
                        "Parent TLD referral lacks required in-bailiwick IPv6 AAAA Glue"
                    );
                    return (false, false);
                }
                ReferralEvaluation::NeedsOutOfBailiwickCheck(external_ns_list) => {
                    if depth >= MAX_GLUE_BAILIWICK_DEPTH {
                        warn!(
                            audited_domain,
                            zone,
                            depth,
                            "Exceeded max out-of-bailiwick delegation depth without IPv6 glue"
                        );
                        return (false, false);
                    }

                    let mut any_child_cycled = false;
                    let checked_ns_summary = external_ns_list.join(",");
                    for ns_host in external_ns_list {
                        let ns_fqdn = format!("{ns_host}.");
                        let has_aaaa =
                            resilient_aaaa_lookup(resolver, &ns_fqdn)
                                .await
                                .is_ok_and(|ips| {
                                    ips.into_iter()
                                        .any(|ip| is_publicly_auditable_ip(IpAddr::V6(ip)))
                                });
                        if !has_aaaa {
                            continue;
                        }

                        let ns_apex = normalize_dns_name(zone_apex_for_delegation(&ns_host));
                        if ns_apex != zone {
                            let (child_ok, child_cycled) = verify_glue_records_inner(
                                resolver,
                                audited_domain,
                                &ns_apex,
                                Some(&ns_host),
                                depth + 1,
                                visited,
                            )
                            .await;

                            if child_ok {
                                info!(
                                    audited_domain,
                                    zone,
                                    ns_host,
                                    ns_apex,
                                    depth,
                                    "Verified out-of-bailiwick NS AAAA and parent TLD IPv6 glue"
                                );
                                return (true, false);
                            }
                            any_child_cycled |= child_cycled;
                        }
                    }

                    warn!(
                        audited_domain,
                        zone,
                        parent_zone,
                        ns_hosts = %checked_ns_summary,
                        depth,
                        "Out-of-bailiwick nameservers lack complete IPv6 glue chain"
                    );
                    return (false, any_child_cycled);
                }
                ReferralEvaluation::NoDelegation => break,
            }
        }
    }

    warn!(
        audited_domain,
        zone, depth, "Domain lacks verifiable IPv6 delegation at parent TLD registry"
    );
    (false, false)
}

fn verify_glue_records_inner<'a>(
    resolver: &'a TokioResolver,
    audited_domain: &'a str,
    domain: &'a str,
    via_ns_host: Option<&'a str>,
    depth: u8,
    visited: &'a mut BTreeSet<String>,
) -> Pin<Box<dyn Future<Output = (bool, bool)> + Send + 'a>> {
    Box::pin(async move {
        let zone = normalize_dns_name(zone_apex_for_delegation(domain));
        if zone.is_empty() || zone.contains(':') || !zone.contains('.') {
            return (false, false);
        }

        if let Some(cached_verdict) = lookup_cached_glue(&zone).await {
            debug!(
                audited_domain,
                zone, depth, cached_verdict, "Glue zone cache hit"
            );
            return (cached_verdict, false);
        }

        if !visited.insert(zone.clone()) {
            debug!(
                audited_domain,
                zone, depth, "Detected cyclic out-of-bailiwick NS delegation; breaking loop"
            );
            return (false, true);
        }

        let (verdict, hit_cycle) = evaluate_zone_glue_uncached(
            resolver,
            audited_domain,
            &zone,
            via_ns_host,
            depth,
            visited,
        )
        .await;

        visited.remove(&zone);

        if verdict || !hit_cycle || depth == 0 {
            store_cached_glue(zone, verdict).await;
        }

        (verdict, hit_cycle)
    })
}

/// Queries the authoritative parent TLD registry directly (`RD = 0`) to verify IPv6 Glue delegation.
pub async fn verify_glue_records(resolver: &TokioResolver, domain: &str) -> bool {
    let clean_target = normalize_dns_name(domain);
    info!(
        domain = %clean_target,
        "Executing Deep Glue Record Trace to parent registry..."
    );
    let mut visited = BTreeSet::new();
    verify_glue_records_inner(
        resolver,
        &clean_target,
        &clean_target,
        None,
        0,
        &mut visited,
    )
    .await
    .0
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::rr::rdata::{A, AAAA, NS};
    use hickory_resolver::proto::rr::Record;
    use proptest::prelude::*;
    use tokio::net::TcpListener;

    use super::*;

    proptest! {
        #[test]
        fn bailiwick_classifier_never_panics(ns in "\\PC*", zone in "\\PC*") {
            let _ = is_in_bailiwick(&ns, &zone);
        }
    }

    #[test]
    fn referral_evaluator_passes_in_bailiwick_aaaa_glue() {
        let mut msg = Message::new(42, MessageType::Response, OpCode::Query);
        let zone = Name::from_ascii("viettel.vn.").unwrap();
        let ns1 = Name::from_ascii("ns1.viettel.vn.").unwrap();

        msg.authorities
            .push(Record::from_rdata(zone, 3600, RData::NS(NS(ns1.clone()))));
        msg.additionals.push(Record::from_rdata(
            ns1,
            3600,
            RData::AAAA(AAAA("2001:ee0:4f9b::53".parse().unwrap())),
        ));

        assert_eq!(
            evaluate_referral_message("viettel.vn", &msg),
            ReferralEvaluation::GluedInReferral
        );
    }

    #[test]
    fn referral_evaluator_catches_ipv4_only_in_bailiwick_glue() {
        let mut msg = Message::new(43, MessageType::Response, OpCode::Query);
        let zone = Name::from_ascii("bank.vn.").unwrap();
        let ns1 = Name::from_ascii("ns1.bank.vn.").unwrap();

        msg.authorities
            .push(Record::from_rdata(zone, 3600, RData::NS(NS(ns1.clone()))));
        msg.additionals.push(Record::from_rdata(
            ns1,
            3600,
            RData::A(A(Ipv4Addr::new(203, 113, 131, 1))),
        ));

        assert_eq!(
            evaluate_referral_message("bank.vn", &msg),
            ReferralEvaluation::MissingRequiredGlue
        );
    }

    #[test]
    fn referral_evaluator_identifies_out_of_bailiwick_cloudflare_ns() {
        let mut msg = Message::new(44, MessageType::Response, OpCode::Query);
        let zone = Name::from_ascii("vinamax.com.vn.").unwrap();
        let cf_ns = Name::from_ascii("ada.ns.cloudflare.com.").unwrap();

        msg.authorities
            .push(Record::from_rdata(zone, 3600, RData::NS(NS(cf_ns))));

        assert_eq!(
            evaluate_referral_message("vinamax.com.vn", &msg),
            ReferralEvaluation::NeedsOutOfBailiwickCheck(vec!["ada.ns.cloudflare.com".to_string()])
        );
    }

    /*
    #[tokio::test]
    async fn tcp_dns_rejects_oversized_response_above_4096_bytes() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut qhdr = [0u8; 2];
            let _ = stream.read_exact(&mut qhdr).await;
            // Advertise a malicious 16,384-byte response frame
            let _ = stream.write_all(&16384u16.to_be_bytes()).await;
        });

        let wire = build_referral_query_bytes("viettel.vn", 0x2222).unwrap();
        let err = send_tcp_dns_query(addr, &wire, 0x2222, Duration::from_secs(1))
            .await
            .expect_err("oversized TCP/53 frame must be rejected before allocation");
        assert!(err.contains("4096B cap"));
    }
    */

    #[tokio::test]
    async fn tcp_dns_rejects_oversized_response_above_4096_bytes() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut qhdr = [0u8; 2];
            stream.read_exact(&mut qhdr).await.unwrap();
            let qlen = usize::from(u16::from_be_bytes(qhdr));
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();

            // Advertise a malicious 16,384-byte response frame, half-close write side,
            // and wait for client rejection so Winsock never sends an abortive TCP RST.
            stream.write_all(&16384u16.to_be_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
            let _ = stream.read(&mut [0u8; 1]).await;
        });

        let wire = build_referral_query_bytes("viettel.vn", 0x2222).unwrap();
        let err = send_tcp_dns_query(addr, &wire, 0x2222, Duration::from_secs(1))
            .await
            .expect_err("oversized TCP/53 frame must be rejected before allocation");
        assert!(
            err.contains("4096B cap"),
            "unexpected TCP/53 error message: {err}"
        );
    }

    #[tokio::test]
    async fn truncated_udp_referral_automatically_upgrades_to_tcp_53() {
        let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp_server.local_addr().unwrap().port();
        let tcp_listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..len]).unwrap();

            let mut tc_resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            tc_resp.metadata.truncation = true;
            udp_server
                .send_to(&tc_resp.to_vec().unwrap(), peer)
                .await
                .unwrap();

            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let qlen = usize::from(u16::from_be_bytes(len_buf));
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();
            let tcp_req = Message::from_vec(&qbuf).unwrap();

            let mut full = Message::new(tcp_req.metadata.id, MessageType::Response, OpCode::Query);
            let zone = Name::from_ascii("viettel.vn.").unwrap();
            let ns1 = Name::from_ascii("ns1.viettel.vn.").unwrap();
            full.authorities
                .push(Record::from_rdata(zone, 3600, RData::NS(NS(ns1.clone()))));
            full.additionals.push(Record::from_rdata(
                ns1,
                3600,
                RData::AAAA(AAAA("2001:ee0:4f9b::53".parse().unwrap())),
            ));

            let payload = full.to_vec().unwrap();
            let prefix = (payload.len() as u16).to_be_bytes();
            stream.write_all(&prefix).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });

        let tx_id = 0x1337;
        let wire = build_referral_query_bytes("viettel.vn", tx_id).unwrap();
        let msg = send_udp_or_tcp_dns_query(server_addr, &wire, tx_id, Duration::from_secs(2))
            .await
            .unwrap();

        assert_eq!(
            evaluate_referral_message("viettel.vn", &msg),
            ReferralEvaluation::GluedInReferral
        );
    }

    #[test]
    fn root_referral_extractor_harvests_cisa_cloudflare_gov_tld_glue() {
        let mut msg = Message::new(99, MessageType::Response, OpCode::Query);
        let gov_zone = Name::from_ascii("gov.").unwrap();
        let a_ns_gov = Name::from_ascii("a.ns.gov.").unwrap();
        let unrelated = Name::from_ascii("evil.other.").unwrap();

        msg.authorities.push(Record::from_rdata(
            gov_zone,
            172800,
            RData::NS(NS(a_ns_gov.clone())),
        ));
        msg.additionals.push(Record::from_rdata(
            a_ns_gov.clone(),
            172800,
            RData::AAAA(AAAA("2001:503:ff40::1".parse().unwrap())),
        ));
        msg.additionals.push(Record::from_rdata(
            a_ns_gov,
            172800,
            RData::A(A(Ipv4Addr::new(199, 33, 230, 1))),
        ));
        msg.additionals.push(Record::from_rdata(
            unrelated,
            172800,
            RData::AAAA(AAAA("2001:db8::99".parse().unwrap())),
        ));

        let extracted = extract_tld_servers_from_root_referral("gov", &msg);
        assert_eq!(
            extracted,
            vec![
                "[2001:503:ff40::1]:53".parse::<SocketAddr>().unwrap(),
                "199.33.230.1:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }
}
