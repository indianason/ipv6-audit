// src/domain/primitives/hev3.rs

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use quinn::Endpoint;
use reqwest::{redirect, Client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::time::Instant;
use tracing::{info, instrument, warn};

use crate::domain::dossier::BrowserProfile;
use crate::domain::errors::AuditError;
use crate::domain::metrics::RollingWindowMetrics;

use super::glue::verify_glue_records;
use super::resolver::{
    check_mx_ipv6, check_ns_ipv6, detect_vantage_dns64_prefix96, is_publicly_auditable_ip,
    resilient_a_lookup, resilient_aaaa_lookup,
};
use super::svcb::{header_advertises_h3_alt_svc, inspect_https_record_recursive};
use super::types::{
    format_vantage_ipv4_only_diagnosis, is_global_unicast_ipv6, is_synthesized_nat64_aaaa,
    zone_apex_for_delegation, DomainReport, GlamLatencyTier, Hev3Outcome, Hev3RaceMetrics,
    Hev3Verdict, HttpsRrTelemetry, ValidatedDomain,
};

const VANTAGE_EGRESS_POS_TTL: Duration = Duration::from_secs(60); // Increased from 15.
const VANTAGE_EGRESS_NEG_TTL: Duration = Duration::from_secs(3);
const ALT_SVC_HEAD_TIMEOUT: Duration = Duration::from_millis(950);
const QUIC_TRAP_CONFIRM_TIMEOUT: Duration = Duration::from_millis(1450); // Covers 2x 255ms/510ms ML-KEM QUIC PTOs

/// Zero-packet kernel routing-table probe toward VNNIC (`2001:dc8:1:2::25`) and Cloudflare (`2606:4700:4700::1111`).
/// Never caches `false`, so `systemd` services starting ahead of Netplan IPv6 DAD self-heal immediately.
#[must_use]
pub fn has_outbound_gua_ipv6_route() -> bool {
    let vnnic_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0dc8, 1, 2, 0, 0, 0, 0x0025)),
        443,
    );
    let cf_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );

    [vnnic_v6, cf_v6].into_iter().any(|dst| {
        std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
            .and_then(|sock| {
                sock.connect(dst)?;
                sock.local_addr()
            })
            .is_ok_and(|local| match local.ip() {
                IpAddr::V6(v6) => is_global_unicast_ipv6(v6),
                IpAddr::V4(_) => false,
            })
    })
}

/*
/// Checks whether THIS auditor machine currently has working outbound Global Unicast IPv6 routing.
pub async fn has_vantage_ipv6_egress() -> bool {
    let cf_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );
    let gg_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        443,
    );

    let has_os_route =
        std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
            .and_then(|sock| {
                sock.connect(cf_v6)?;
                sock.local_addr()
            })
            .is_ok_and(|local| match local.ip() {
                IpAddr::V6(v6) => is_global_unicast_ipv6(v6),
                IpAddr::V4(_) => false,
            });

    if !has_os_route {
        return false;
    }
*/

/// Checks whether THIS auditor machine currently has working outbound Global Unicast IPv6 routing.
pub async fn has_vantage_ipv6_egress() -> bool {
    if !has_outbound_gua_ipv6_route() {
        return false;
    }

    let cf_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );
    let gg_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        443,
    );

    static EGRESS_CACHE: OnceLock<RwLock<Option<(bool, Instant)>>> = OnceLock::new();
    let cache = EGRESS_CACHE.get_or_init(|| RwLock::new(None));
    if let Some((ok, ts)) = *cache.read().await {
        let ttl = if ok {
            VANTAGE_EGRESS_POS_TTL
        } else {
            VANTAGE_EGRESS_NEG_TTL
        };
        if ts.elapsed() < ttl {
            return ok;
        }
    }

    // Change 'Duration::from_millis(600)' to 'Duration::from_millis(1350)'
    // so 1 dropped Wi-Fi TCP SYN can complete its 1,000 ms OS retransmit:
    let reachable = tokio::time::timeout(Duration::from_millis(1350), async {
        tokio::select! {
            Ok(_) = TcpStream::connect(cf_v6) => true,
            Ok(_) = TcpStream::connect(gg_v6) => true,
            else => false,
        }
    })
    .await
    .unwrap_or(false);

    *cache.write().await = Some((reachable, Instant::now()));
    reachable
}

/// Builds a shared HTTP client pinned strictly to IPv6 (`[::]:0`) with pooling disabled.
pub fn build_ipv6_http_client(timeout: Duration) -> Result<Client, AuditError> {
    Client::builder()
        .local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        .pool_max_idle_per_host(0)
        .redirect(redirect::Policy::none())
        .timeout(timeout)
        .user_agent(
            "Mozilla/5.0 (compatible; Transvina-IPv6-Audit/0.3; +https://ipv6.transvina.vn)",
        )
        .use_rustls_tls()
        .build()
        .map_err(|e| AuditError::NetworkConfigurationError(e.to_string()))
}

pub struct Pending;

pub struct DnsFailed {
    pub resolved_ipv4: Option<Ipv4Addr>,
    pub mx_status: crate::domain::pqc::MxIpv6Status,
    pub ns_ipv6_ready: bool,
    pub strict_glue_ready: Option<bool>,
    pub https_rr: HttpsRrTelemetry,
}

pub struct InfrastructureResolved {
    pub resolved_ipv4: Option<Ipv4Addr>,
    pub web_ipv6_ready: Option<Ipv6Addr>,
    /// Distinct secondary `AAAA` candidate for HEv3 multi-VIP CDN failover (stack-only, zero heap).
    pub web_ipv6_backup: Option<Ipv6Addr>,
    pub mx_status: crate::domain::pqc::MxIpv6Status,
    pub mx_ipv6_ready: bool,
    pub ns_ipv6_ready: bool,
    pub strict_glue_ready: Option<bool>,
    pub https_rr: HttpsRrTelemetry,
}

pub struct AuditTarget<State> {
    domain: ValidatedDomain,
    state: State,
}

impl AuditTarget<Pending> {
    pub fn new(domain: ValidatedDomain) -> Self {
        Self {
            domain,
            state: Pending,
        }
    }

    #[instrument(skip(self, resolver), fields(domain = %self.domain.as_str()))]
    pub async fn resolve_dns(
        self,
        resolver: &TokioResolver,
        strict_mode: bool,
    ) -> Result<AuditTarget<InfrastructureResolved>, AuditTarget<DnsFailed>> {
        info!("Executing 360° Infrastructure DNS Introspection");
        let domain_str = self.domain.as_str();

        // if let Ok(v6_lit) = domain_str.parse::<Ipv6Addr>() {
        if let Ok(v6_lit) = domain_str.parse::<Ipv6Addr>() {
            if !is_publicly_auditable_ip(IpAddr::V6(v6_lit)) {
                return Err(AuditTarget {
                    domain: self.domain,
                    state: DnsFailed {
                        resolved_ipv4: None,
                        mx_status: crate::domain::pqc::MxIpv6Status::NotApplicable,
                        ns_ipv6_ready: false,
                        strict_glue_ready: strict_mode.then_some(false),
                        https_rr: HttpsRrTelemetry::default(),
                    },
                });
            }
            return Ok(AuditTarget {
                domain: self.domain,
                state: InfrastructureResolved {
                    resolved_ipv4: None,
                    web_ipv6_ready: Some(v6_lit),
                    web_ipv6_backup: None,
                    mx_status: crate::domain::pqc::MxIpv6Status::NotApplicable,
                    mx_ipv6_ready: true,
                    ns_ipv6_ready: false,
                    strict_glue_ready: strict_mode.then_some(false),
                    https_rr: HttpsRrTelemetry::default(),
                },
            });
        }

        let delegation_zone = zone_apex_for_delegation(domain_str);

        let v4_fut = async {
            let t0 = Instant::now();
            let ip = resilient_a_lookup(resolver, domain_str)
                .await
                .ok()
                .and_then(|ips| ips.into_iter().next())?;
            Some((ip, t0.elapsed().as_millis() as u64))
        };

        let v6_fut = async {
            let t0 = Instant::now();
            let ips = resilient_aaaa_lookup(resolver, domain_str)
                .await
                .ok()
                .filter(|ips| !ips.is_empty())?;
            Some((ips, t0.elapsed().as_millis() as u64))
        };

        let glue_fut = async {
            if strict_mode {
                Some(verify_glue_records(resolver, delegation_zone).await)
            } else {
                None
            }
        };

        let (v4_res, v6_res, https_out, dns64_pref96, mx_status, ns_ready, strict_glue) = tokio::join!(
            v4_fut,
            v6_fut,
            inspect_https_record_recursive(resolver, domain_str),
            detect_vantage_dns64_prefix96(resolver),
            check_mx_ipv6(resolver, delegation_zone),
            check_ns_ipv6(resolver, delegation_zone),
            glue_fut,
        );

        let mut https_rr = https_out.telemetry;

        /*
        let resolved_ipv4 = v4_res.map(|(ip, ms)| {
            https_rr.a_lookup_ms = Some(ms);
            ip
        });
        */

        let resolved_ipv4 = v4_res.and_then(|(ip, ms)| {
            is_publicly_auditable_ip(IpAddr::V4(ip)).then(|| {
                https_rr.a_lookup_ms = Some(ms);
                ip
            })
        });

        let mut native_aaaa_ips: Vec<Ipv6Addr> = Vec::new();
        let mut saw_nat64_aaaa = false;

        if let Some((raw_ips, ms)) = v6_res {
            https_rr.aaaa_lookup_ms = Some(ms);
            for ip in raw_ips {
                if is_synthesized_nat64_aaaa(ip, dns64_pref96) {
                    saw_nat64_aaaa = true;
                /*
                } else {
                    native_aaaa_ips.push(ip);
                }
                */
                } else if is_publicly_auditable_ip(IpAddr::V6(ip)) {
                    native_aaaa_ips.push(ip);
                }
            }
        }

        // Priority-1 ServiceMode `TargetName` AAAA takes precedence over plain origin AAAA
        if let Some(svc_fqdn) = https_out.primary_service_target.as_deref() {
            let t0 = Instant::now();
            if let Ok(svc_ips) = resilient_aaaa_lookup(resolver, svc_fqdn).await {
                let mut svc_native: Vec<Ipv6Addr> = Vec::new();
                for ip in svc_ips {
                    if is_synthesized_nat64_aaaa(ip, dns64_pref96) {
                        saw_nat64_aaaa = true;
                    /*
                    } else {
                        svc_native.push(ip);
                    }
                    */
                    } else if is_publicly_auditable_ip(IpAddr::V6(ip)) {
                        svc_native.push(ip);
                    }
                }
                if !svc_native.is_empty() {
                    https_rr.aaaa_lookup_ms = Some(t0.elapsed().as_millis() as u64);
                    for origin_ip in native_aaaa_ips {
                        if !svc_native.contains(&origin_ip) {
                            svc_native.push(origin_ip);
                        }
                    }
                    native_aaaa_ips = svc_native;
                }
            }
        }

        if native_aaaa_ips.is_empty() {
            for target_fqdn in https_out.fallback_targets.iter().flatten() {
                let t0 = Instant::now();
                if let Ok(v6_ips) = resilient_aaaa_lookup(resolver, target_fqdn.as_str()).await {
                    for ip in v6_ips {
                        if is_synthesized_nat64_aaaa(ip, dns64_pref96) {
                            saw_nat64_aaaa = true;
                        /*
                        } else {
                            native_aaaa_ips.push(ip);
                        }
                        */
                        } else if is_publicly_auditable_ip(IpAddr::V6(ip)) {
                            native_aaaa_ips.push(ip);
                        }
                    }
                    if !native_aaaa_ips.is_empty() {
                        https_rr.aaaa_lookup_ms = Some(t0.elapsed().as_millis() as u64);
                        break;
                    }
                }
            }
        }

        let web_ipv6 = native_aaaa_ips.first().copied();
        let web_ipv6_backup = native_aaaa_ips
            .iter()
            .copied()
            .find(|&ip| Some(ip) != web_ipv6);

        if web_ipv6.is_none() && saw_nat64_aaaa {
            https_rr.nat64_synthesized = true;
        }

        https_rr.reconcile_p0_hints_and_skew(
            &https_out.ipv6_hints,
            &native_aaaa_ips,
            https_out.elapsed_ms,
        );

        let has_any_ipv6_dns = web_ipv6.is_some()
            || matches!(mx_status, crate::domain::pqc::MxIpv6Status::VerifiedIpv6)
            || ns_ready;

        if has_any_ipv6_dns {
            Ok(AuditTarget {
                domain: self.domain,
                state: InfrastructureResolved {
                    resolved_ipv4,
                    web_ipv6_ready: web_ipv6,
                    web_ipv6_backup,
                    mx_status,
                    mx_ipv6_ready: mx_status.counts_as_gate_pass(),
                    ns_ipv6_ready: ns_ready,
                    strict_glue_ready: strict_glue,
                    https_rr,
                },
            })
        } else {
            warn!("Total infrastructure IPv6 failure. Transitioning to DnsFailed.");
            Err(AuditTarget {
                domain: self.domain,
                state: DnsFailed {
                    resolved_ipv4,
                    mx_status,
                    ns_ipv6_ready: ns_ready,
                    strict_glue_ready: strict_glue,
                    https_rr,
                },
            })
        }
    }
}

/// Races a primary IPv6 QUIC future against a delayed IPv6 TCP fallback per RFC 8305 / HEv3-06.
pub async fn race_hev3_legs<Q, T, TFactory, QOk, QErr, TOk, TErr>(
    quic_fut: Q,
    tcp_factory: TFactory,
    fallback_delay: Duration,
    hard_timeout: Duration,
) -> Hev3Outcome
where
    Q: Future<Output = Result<QOk, QErr>>,
    TFactory: FnOnce() -> T,
    T: Future<Output = Result<TOk, TErr>>,
{
    let phase_start = Instant::now();
    let threshold_ms = fallback_delay.as_millis() as u64;

    let race = async {
        // tokio::pin!(quic_fut);
        let mut quic_fut = Box::pin(quic_fut); // Replace Stack-pin (tokio::pin!) with Heap-pin (Box::pin).
        let head_start = tokio::time::sleep(fallback_delay);
        tokio::pin!(head_start);

        let quic_still_inflight = tokio::select! {
            biased;
            quic_res = &mut quic_fut => {
                match quic_res {
                    Ok(_) => {
                        let elapsed_ms = phase_start.elapsed().as_millis() as u64;
                        return Hev3Outcome::QuicConnected {
                            elapsed_ms,
                            beat_timer: elapsed_ms <= threshold_ms,
                        };
                    }
                    Err(_) => false,
                }
            }
            _ = &mut head_start => true,
        };

        let tcp_start = Instant::now();

        // let tcp_fut = tcp_factory();
        // tokio::pin!(tcp_fut);

        let mut tcp_fut = Box::pin(tcp_factory()); // Replace Stack-pin (tokio::pin!) with Heap-pin (Box::pin).

        if !quic_still_inflight {
            return match tcp_fut.await {
                Ok(_) => {
                    let elapsed_ms = phase_start.elapsed().as_millis() as u64;
                    let tcp_rtt_ms = tcp_start.elapsed().as_millis() as u64;
                    if elapsed_ms > threshold_ms {
                        Hev3Outcome::TcpAfterQuicTrap {
                            elapsed_ms,
                            wasted_stall_ms: elapsed_ms.saturating_sub(tcp_rtt_ms).max(1),
                        }
                    } else {
                        Hev3Outcome::TcpFastFallback { elapsed_ms }
                    }
                }
                Err(_) => Hev3Outcome::BothFailed {
                    elapsed_ms: phase_start.elapsed().as_millis() as u64,
                },
            };
        }

        let mut quic_alive = true;
        let mut tcp_alive = true;

        while quic_alive || tcp_alive {
            tokio::select! {
                quic_res = &mut quic_fut, if quic_alive => {
                    match quic_res {
                        Ok(_) => {
                            let elapsed_ms = phase_start.elapsed().as_millis() as u64;
                            return Hev3Outcome::QuicConnected {
                                elapsed_ms,
                                beat_timer: elapsed_ms <= threshold_ms,
                            };
                        }
                        Err(_) => {
                            quic_alive = false;
                        }
                    }
                }
                tcp_res = &mut tcp_fut, if tcp_alive => {
                    match tcp_res {
                        Ok(_) => {
                            let elapsed_ms = phase_start.elapsed().as_millis() as u64;
                            let tcp_rtt_ms = tcp_start.elapsed().as_millis() as u64;
                            let wasted_stall_ms = elapsed_ms
                                .saturating_sub(tcp_rtt_ms)
                                .max(threshold_ms.max(1));
                            return Hev3Outcome::TcpAfterQuicTrap {
                                elapsed_ms,
                                wasted_stall_ms,
                            };
                        }
                        Err(_) => {
                            tcp_alive = false;
                        }
                    }
                }
            }
        }

        Hev3Outcome::BothFailed {
            elapsed_ms: phase_start.elapsed().as_millis() as u64,
        }
    };

    match tokio::time::timeout(hard_timeout, race).await {
        Ok(outcome) => outcome,
        Err(_) => Hev3Outcome::BlackholeTimeout {
            timeout_ms: hard_timeout.as_millis() as u64,
        },
    }
}

/// Deterministic outcome of racing `AAAA[0]` against staggered `AAAA[1]` (`mozilla/happy-eyeballs`
/// `multiple_ips_per_record` & `failed_attempts_do_not_increase_delay`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum TcpAaaaRaceOutcome<E> {
    PrimaryConnected {
        elapsed_ms: u64,
        cancelled_backup: bool,
    },
    BackupConnected {
        backup_ip: Ipv6Addr,
        elapsed_ms: u64,
        cancelled_primary: bool,
    },
    Rejected {
        elapsed_ms: u64,
        error: E,
    },
    BlackholeTimeout {
        timeout_ms: u64,
    },
}

/// Pure future-racing primitive for primary vs. secondary `AAAA` TCP+TLS endpoints.
async fn race_aaaa_tcp_candidates<P, B, BFactory, TOk, TErr>(
    primary_ip: Ipv6Addr,
    backup_ip: Option<Ipv6Addr>,
    primary_fut: P,
    backup_factory: BFactory,
    stagger: Duration,
    hard_timeout: Duration,
) -> TcpAaaaRaceOutcome<TErr>
where
    P: Future<Output = Result<TOk, TErr>>,
    BFactory: FnOnce(Ipv6Addr) -> B,
    B: Future<Output = Result<TOk, TErr>>,
{
    let phase_start = Instant::now();
    let timeout_ms = hard_timeout.as_millis() as u64;

    // Single-AAAA host (`backup_ip == None`, e.g. `whitehouse.gov`):
    // If no active RST arrives and packet loss drops the initial SYN past the RFC 6298 1000ms RTO,
    // spawn 1 fresh ephemeral-port retry at 1200ms within the same 5000ms hard ceiling.
    const SINGLE_AAAA_SYN_RETRY_DELAY: Duration = Duration::from_millis(1200);

    let Some(ip2) = backup_ip.filter(|&ip| ip != primary_ip) else {
        let single_race = async {
            // tokio::pin!(primary_fut);
            let mut primary_fut = Box::pin(primary_fut); // Replace Stack-pin (tokio::pin!) with Heap-pin (Box::pin).
            let rto_guard = tokio::time::sleep(SINGLE_AAAA_SYN_RETRY_DELAY);
            tokio::pin!(rto_guard);

            tokio::select! {
                biased;
                res1 = &mut primary_fut => {
                    return match res1 {
                        Ok(_) => TcpAaaaRaceOutcome::PrimaryConnected {
                            elapsed_ms: phase_start.elapsed().as_millis() as u64,
                            cancelled_backup: false,
                        },
                        Err(error) => TcpAaaaRaceOutcome::Rejected {
                            elapsed_ms: (phase_start.elapsed().as_millis() as u64).max(1),
                            error,
                        },
                    };
                }
                _ = &mut rto_guard => {}
            }

            // let retry_fut = backup_factory(primary_ip);
            // tokio::pin!(retry_fut);
            let mut retry_fut = Box::pin(backup_factory(primary_ip)); // Replace Stack-pin (tokio::pin!) with Heap-pin (Box::pin).

            let mut first_alive = true;
            let mut retry_alive = true;
            let mut retained_err: Option<TErr> = None;

            while first_alive || retry_alive {
                tokio::select! {
                    r1 = &mut primary_fut, if first_alive => {
                        match r1 {
                            Ok(_) => {
                                return TcpAaaaRaceOutcome::PrimaryConnected {
                                    elapsed_ms: phase_start.elapsed().as_millis() as u64,
                                    cancelled_backup: retry_alive,
                                };
                            }
                            Err(e) => {
                                first_alive = false;
                                if retained_err.is_none() {
                                    retained_err = Some(e);
                                }
                            }
                        }
                    }
                    r2 = &mut retry_fut, if retry_alive => {
                        match r2 {
                            Ok(_) => {
                                return TcpAaaaRaceOutcome::PrimaryConnected {
                                    elapsed_ms: phase_start.elapsed().as_millis() as u64,
                                    cancelled_backup: first_alive,
                                };
                            }
                            Err(e) => {
                                retry_alive = false;
                                if retained_err.is_none() {
                                    retained_err = Some(e);
                                }
                            }
                        }
                    }
                }
            }

            match retained_err {
                Some(error) => TcpAaaaRaceOutcome::Rejected {
                    elapsed_ms: (phase_start.elapsed().as_millis() as u64).max(1),
                    error,
                },
                None => TcpAaaaRaceOutcome::BlackholeTimeout { timeout_ms },
            }
        };

        return match tokio::time::timeout(hard_timeout, single_race).await {
            Ok(outcome) => outcome,
            Err(_) => TcpAaaaRaceOutcome::BlackholeTimeout { timeout_ms },
        };
    };

    let race = async {
        // tokio::pin!(primary_fut);
        let mut primary_fut = Box::pin(primary_fut); // Replace Stack-pin (tokio::pin!) with Heap-pin (Box::pin).
        let head_start = tokio::time::sleep(stagger);
        tokio::pin!(head_start);

        // Phase 1: Exclusive head-start window for AAAA[0]
        let first_err_opt = tokio::select! {
            biased;
            res1 = &mut primary_fut => {
                match res1 {
                    Ok(_) => {
                        return TcpAaaaRaceOutcome::PrimaryConnected {
                            elapsed_ms: phase_start.elapsed().as_millis() as u64,
                            cancelled_backup: false,
                        };
                    }
                    Err(e) => Some(e),
                }
            }
            _ = &mut head_start => None,
        };

        // Fast active rejection on AAAA[0]: dial AAAA[1] immediately without waiting for timer
        if let Some(err1) = first_err_opt {
            return match backup_factory(ip2).await {
                Ok(_) => TcpAaaaRaceOutcome::BackupConnected {
                    backup_ip: ip2,
                    elapsed_ms: phase_start.elapsed().as_millis() as u64,
                    cancelled_primary: false,
                },
                Err(_) => TcpAaaaRaceOutcome::Rejected {
                    elapsed_ms: (phase_start.elapsed().as_millis() as u64).max(1),
                    error: err1,
                },
            };
        }

        // Phase 2: AAAA[0] still in flight past stagger; race AAAA[0] and AAAA[1] concurrently

        // let backup_fut = backup_factory(ip2);
        // tokio::pin!(backup_fut);

        let mut backup_fut = Box::pin(backup_factory(ip2)); // Replace Stack-pin (tokio::pin!) with Heap-pin (Box::pin).

        let mut primary_alive = true;
        let mut backup_alive = true;
        let mut retained_err: Option<TErr> = None;

        while primary_alive || backup_alive {
            tokio::select! {
                res1 = &mut primary_fut, if primary_alive => {
                    match res1 {
                        Ok(_) => {
                            return TcpAaaaRaceOutcome::PrimaryConnected {
                                elapsed_ms: phase_start.elapsed().as_millis() as u64,
                                cancelled_backup: backup_alive,
                            };
                        }
                        Err(e) => {
                            primary_alive = false;
                            if retained_err.is_none() {
                                retained_err = Some(e);
                            }
                        }
                    }
                }
                res2 = &mut backup_fut, if backup_alive => {
                    match res2 {
                        Ok(_) => {
                            return TcpAaaaRaceOutcome::BackupConnected {
                                backup_ip: ip2,
                                elapsed_ms: phase_start.elapsed().as_millis() as u64,
                                cancelled_primary: primary_alive,
                            };
                        }
                        Err(e) => {
                            backup_alive = false;
                            if retained_err.is_none() {
                                retained_err = Some(e);
                            }
                        }
                    }
                }
            }
        }

        match retained_err {
            Some(error) => TcpAaaaRaceOutcome::Rejected {
                elapsed_ms: (phase_start.elapsed().as_millis() as u64).max(1),
                error,
            },
            None => TcpAaaaRaceOutcome::BlackholeTimeout { timeout_ms },
        }
    };

    match tokio::time::timeout(hard_timeout, race).await {
        Ok(outcome) => outcome,
        Err(_) => TcpAaaaRaceOutcome::BlackholeTimeout { timeout_ms },
    }
}

/// Probes IPv6 TCP + TLS 1.3 with automatic staggered failover to `backup_ip` (`AAAA[1]`)
/// so a single congested/blackholed CDN edge VIP (e.g. CloudFront) never causes a false 5s blackhole.
async fn probe_tls_tcp_with_backup_aaaa(
    primary_ip: Ipv6Addr,
    backup_ip: Option<Ipv6Addr>,
    port: u16,
    stagger: Duration,
    domain: &ValidatedDomain,
) -> TcpAaaaRaceOutcome<AuditError> {
    let primary_addr = SocketAddr::new(IpAddr::V6(primary_ip), port);
    race_aaaa_tcp_candidates(
        primary_ip,
        backup_ip,
        execute_tls_tcp_handshake(primary_addr, domain),
        |ip2| execute_tls_tcp_handshake(SocketAddr::new(IpAddr::V6(ip2), port), domain),
        stagger,
        Duration::from_millis(5000),
    )
    .await
}

struct TlsTcpConfigs {
    h2_or_h1: Arc<rustls::ClientConfig>,
    h1_only: Arc<rustls::ClientConfig>,
}

fn shared_tls_configs() -> Result<&'static TlsTcpConfigs, AuditError> {
    static CONFIGS: OnceLock<Result<TlsTcpConfigs, String>> = OnceLock::new();
    CONFIGS
        .get_or_init(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

            let mut root_store = rustls::RootCertStore::empty();
            let cert_result = rustls_native_certs::load_native_certs();
            for cert in cert_result.certs {
                let _ = root_store.add(cert);
            }
            if root_store.is_empty() {
                return Err(format!(
                    "OS root certificate store is empty (errors: {:?})",
                    cert_result.errors
                ));
            }
            let shared_roots = Arc::new(root_store);

            let provider = crate::quic_audit::browser_accurate_aws_lc_provider();
            let mut h2_or_h1 = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|e| e.to_string())?
                .with_root_certificates(shared_roots.clone())
                .with_no_client_auth();
            h2_or_h1.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

            let mut h1_only = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|e| e.to_string())?
                .with_root_certificates(shared_roots)
                .with_no_client_auth();
            h1_only.alpn_protocols = vec![b"http/1.1".to_vec()];

            Ok(TlsTcpConfigs {
                h2_or_h1: Arc::new(h2_or_h1),
                h1_only: Arc::new(h1_only),
            })
        })
        .as_ref()
        .map_err(|e| AuditError::NetworkConfigurationError(e.clone()))
}

async fn flush_rustls_writes(
    conn: &mut rustls::ClientConnection,
    stream: &mut TcpStream,
    out_buf: &mut Vec<u8>,
) -> Result<(), AuditError> {
    while conn.wants_write() {
        out_buf.clear();
        conn.write_tls(out_buf)
            .map_err(|e| AuditError::QuicConnectionFailed(format!("TLS encode error: {e}")))?;
        if !out_buf.is_empty() {
            stream.write_all(out_buf).await.map_err(|e| {
                AuditError::QuicConnectionFailed(format!("TCP TLS write failed: {e}"))
            })?;
        }
    }
    Ok(())
}

/// Pure HEv3 IPv6 TCP + TLS 1.3 (`SNI` + X.509 + `ALPN h2/http1.1`) handshake directly to `target_addr`.
pub async fn execute_tls_tcp_handshake(
    target_addr: SocketAddr,
    domain: &ValidatedDomain,
) -> Result<(), AuditError> {
    let tls_cfg = shared_tls_configs()?.h2_or_h1.clone();
    let server_name =
        rustls::pki_types::ServerName::try_from(domain.as_str().to_owned()).map_err(|e| {
            AuditError::InvalidDomain(format!("invalid TLS SNI '{}': {e}", domain.as_str()))
        })?;

    let mut stream = TcpStream::connect(target_addr)
        .await
        .map_err(|e| AuditError::QuicConnectionFailed(format!("IPv6 TCP connect failed: {e}")))?;
    let _ = stream.set_nodelay(true);

    let mut conn = rustls::ClientConnection::new(tls_cfg, server_name)
        .map_err(|e| AuditError::QuicConnectionFailed(format!("TLS init failed: {e}")))?;

    let mut out_buf = Vec::with_capacity(2048);

    //let mut in_buf = [0u8; 8192];
    let mut in_buf = vec![0u8; 8192]; // Replace stack [0u8; 8192] with a heap 'Vec'.

    while conn.is_handshaking() {
        flush_rustls_writes(&mut conn, &mut stream, &mut out_buf).await?;
        if !conn.is_handshaking() {
            break;
        }

        if conn.wants_read() {
            let n = stream.read(&mut in_buf).await.map_err(|e| {
                AuditError::QuicConnectionFailed(format!("TCP TLS read failed: {e}"))
            })?;
            if n == 0 {
                return Err(AuditError::QuicConnectionFailed(
                    "Peer closed IPv6 TCP socket before TLS handshake completed".to_string(),
                ));
            }

            let mut rd = &in_buf[..n];
            while !rd.is_empty() {
                let consumed = conn.read_tls(&mut rd).map_err(|e| {
                    AuditError::QuicConnectionFailed(format!("TLS deframe error: {e}"))
                })?;
                conn.process_new_packets().map_err(|e| {
                    AuditError::QuicConnectionFailed(format!(
                        "TLS certificate/handshake rejected: {e}"
                    ))
                })?;
                if consumed == 0 {
                    break;
                }
            }
        }
    }

    conn.send_close_notify();
    let _ = flush_rustls_writes(&mut conn, &mut stream, &mut out_buf).await;
    Ok(())
}

/*
async fn check_http_alt_svc_h3(client: &Client, tcp_url: &str) -> bool {
    let Ok(Ok(res)) = tokio::time::timeout(ALT_SVC_HEAD_TIMEOUT, client.head(tcp_url).send()).await
    else {
        return false;
    };

    res.headers()
        .get_all(reqwest::header::ALT_SVC)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(header_advertises_h3_alt_svc)
}
*/

/// Direct-IP TLS 1.3 HTTP/1.1 `HEAD /` `Alt-Svc` inspector used when `backup_ip` rescued a dead
/// `primary_ip`, avoiding OS `getaddrinfo` re-dialing the blackholed primary `AAAA`.
async fn check_http11_alt_svc_on_addr(target_addr: SocketAddr, domain: &ValidatedDomain) -> bool {
    let exchange = async {
        let tls_cfg = shared_tls_configs().ok()?.h1_only.clone();
        let server_name =
            rustls::pki_types::ServerName::try_from(domain.as_str().to_owned()).ok()?;

        let mut stream = TcpStream::connect(target_addr).await.ok()?;
        let _ = stream.set_nodelay(true);

        let mut conn = rustls::ClientConnection::new(tls_cfg, server_name).ok()?;
        let host_hdr = if domain.is_ip_literal() {
            format!("[{}]", domain.as_str())
        } else {
            domain.as_str().to_string()
        };
        let req_bytes = format!(
            "HEAD / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Transvina-IPv6-Audit/0.3\r\nConnection: close\r\n\r\n"
        );
        std::io::Write::write_all(&mut conn.writer(), req_bytes.as_bytes()).ok()?;

        let mut out_buf = Vec::with_capacity(2048);

        // let mut in_buf = [0u8; 4096];
        let mut in_buf = vec![0u8; 4096]; // Replace stack [0u8; 4096] with a heap 'Vec'.

        let mut plain_resp = Vec::with_capacity(2048);

        loop {
            flush_rustls_writes(&mut conn, &mut stream, &mut out_buf)
                .await
                .ok()?;

            let n = stream.read(&mut in_buf).await.ok()?;
            if n == 0 {
                break;
            }

            let mut rd = &in_buf[..n];
            while !rd.is_empty() {
                let consumed = conn.read_tls(&mut rd).ok()?;
                conn.process_new_packets().ok()?;
                loop {
                    let mut chunk = [0u8; 1024];
                    match std::io::Read::read(&mut conn.reader(), &mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => {
                            let remaining = 8192usize.saturating_sub(plain_resp.len());
                            let take = k.min(remaining);
                            plain_resp.extend_from_slice(&chunk[..take]);
                        }
                    }
                }
                if consumed == 0 {
                    break;
                }
            }

            if plain_resp.windows(4).any(|w| w == b"\r\n\r\n") || plain_resp.len() >= 8192 {
                break;
            }
        }

        let text = String::from_utf8_lossy(&plain_resp);
        let header_block = text.split("\r\n\r\n").next().unwrap_or(&text);
        Some(
            header_block
                .lines()
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.trim().eq_ignore_ascii_case("alt-svc"))
                .any(|(_, val)| header_advertises_h3_alt_svc(val.trim())),
        )
    };

    tokio::time::timeout(ALT_SVC_HEAD_TIMEOUT, exchange)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/*
#[derive(Debug, Clone, Copy)]
enum AltSvcProbeResult {
    NotCheckedOrAbsent,
    AdvertisedAndQuicOk { quic_rtt_ms: u64 },
    AdvertisedButQuicDropped,
    AdvertisedUnprobed,
}

async fn sample_ipv6_micro_burst(
    seed_quic_rtt_ms: Option<u64>,
    target_ip: Ipv6Addr,
    service_port: u16,
    domain: &ValidatedDomain,
    quic_endpoint: Option<&Endpoint>,
) -> RollingWindowMetrics {
    let mut samples: [Option<u64>; 5] = [None; 5];
    let quic_addr = SocketAddr::new(IpAddr::V6(target_ip), service_port);
    let tcp_addr = SocketAddr::new(IpAddr::V6(target_ip), 443);

    if let (Some(first_quic_ms), Some(ep), false) =
        (seed_quic_rtt_ms, quic_endpoint, domain.is_ip_literal())
    {
        let probe_timeout = Duration::from_millis(
            first_quic_ms
                .saturating_mul(5)
                .saturating_div(2)
                .clamp(800, 2500),
        );
        samples[0] = Some(first_quic_ms);
        for slot in &mut samples[1..] {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let t0 = Instant::now();
            if tokio::time::timeout(
                probe_timeout,
                crate::quic_audit::execute_quic_audit(ep, quic_addr, domain),
            )
            .await
            .is_ok_and(|r| r.is_ok())
            {
                *slot = Some(t0.elapsed().as_millis() as u64);
            }
        }
    } else {
        let tcp_timeout = Duration::from_millis(1000);
        for (idx, slot) in samples.iter_mut().enumerate() {
            if idx > 0 {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let t0 = Instant::now();
            if tokio::time::timeout(tcp_timeout, TcpStream::connect(tcp_addr))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                *slot = Some(t0.elapsed().as_millis() as u64);
            }
        }
    }

    RollingWindowMetrics::from_samples(&samples)
}
*/

#[derive(Debug, Clone, Copy)]
enum AltSvcProbeResult {
    NotCheckedOrAbsent,
    AdvertisedAndQuicOk { quic_rtt_ms: u64 },
    AdvertisedButQuicDropped,
    AdvertisedUnprobed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrapConfirmationOutcome {
    /// Confirmative QUIC probe also failed — UDP/443 is genuinely blocked or blackholed.
    ConfirmedQuicTrap {
        elapsed_ms: u64,
        wasted_stall_ms: u64,
    },
    /// UDP/443 QUIC succeeded within `stagger_ms`; Attempt #1 suffered a transient UDP drop.
    RecoveredOptimalQuic {
        quic_rtt_ms: u64,
        had_transient_drop: bool,
    },
    /// UDP/443 QUIC is open, but its RTT exceeds `stagger_ms` (e.g. regional/long-haul PoP).
    RecoveredSlowQuic {
        quic_rtt_ms: u64,
        had_transient_drop: bool,
    },
}

fn reconcile_trap_with_confirmative_quic(
    elapsed_ms: u64,
    wasted_stall_ms: u64,
    confirmed_quic_ms: Option<u64>,
    stagger_ms: u64,
    quic_tcp_gate_ms: u64,
) -> TrapConfirmationOutcome {
    let Some(quic_rtt_ms) = confirmed_quic_ms else {
        return TrapConfirmationOutcome::ConfirmedQuicTrap {
            elapsed_ms,
            wasted_stall_ms,
        };
    };

    let had_transient_drop = quic_rtt_ms <= quic_tcp_gate_ms;
    if quic_rtt_ms <= stagger_ms {
        TrapConfirmationOutcome::RecoveredOptimalQuic {
            quic_rtt_ms,
            had_transient_drop,
        }
    } else {
        TrapConfirmationOutcome::RecoveredSlowQuic {
            quic_rtt_ms,
            had_transient_drop,
        }
    }
}

fn is_local_interface_ipv6(target_ip: Ipv6Addr) -> bool {
    target_ip.is_loopback()
        || std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(target_ip), 0)).is_ok()
}

async fn sample_ipv6_micro_burst(
    seed_quic_rtt_ms: Option<u64>,
    initial_quic_dropped: bool,
    target_ip: Ipv6Addr,
    service_port: u16,
    domain: &ValidatedDomain,
    quic_endpoint: Option<&Endpoint>,
) -> RollingWindowMetrics {
    let mut samples_us: [Option<u64>; 5] = [None; 5];
    let quic_addr = SocketAddr::new(IpAddr::V6(target_ip), service_port);
    let tcp_addr = SocketAddr::new(IpAddr::V6(target_ip), 443);
    let self_vantage = is_local_interface_ipv6(target_ip);

    if let (Some(first_quic_ms), Some(ep), false) =
        (seed_quic_rtt_ms, quic_endpoint, domain.is_ip_literal())
    {
        // Minimum 1,150ms allows 1 dropped Wi-Fi/GPON UDP packet to complete its 255ms/510ms PTO
        // without fabricating spurious 20% packet loss on regional HKG/SIN Anycast PoPs.
        let probe_timeout = Duration::from_millis(
            first_quic_ms
                .saturating_mul(5)
                .saturating_div(2)
                .clamp(1150, 2500),
        );
        let seed_us = if first_quic_ms == 0 {
            500
        } else {
            first_quic_ms.saturating_mul(1_000)
        };
        let fresh_ep = if initial_quic_dropped {
            crate::quic_audit::build_shared_ipv6_quic_endpoint().ok()
        } else {
            None
        };
        let active_ep = fresh_ep.as_ref().unwrap_or(ep);
        let start_idx = if initial_quic_dropped {
            // Attempt #1 dropped (`samples_us[0] = None`), confirmative QUIC succeeded (`samples_us[1]`)
            samples_us[1] = Some(seed_us);
            2
        } else {
            samples_us[0] = Some(seed_us);
            1
        };
        for slot in &mut samples_us[start_idx..] {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _permit = crate::quic_audit::acquire_quic_handshake_permit().await;
            let t0 = Instant::now();
            if tokio::time::timeout(
                probe_timeout,
                crate::quic_audit::execute_quic_audit(active_ep, quic_addr, domain),
            )
            .await
            .is_ok_and(|r| r.is_ok())
            {
                *slot = Some(t0.elapsed().as_micros() as u64);
            }
        }
        if let Some(ep_owned) = fresh_ep {
            ep_owned.close(quinn::VarInt::from_u32(0), b"burst_done");
        }
    } else {
        let tcp_timeout = Duration::from_millis(1000);
        for (idx, slot) in samples_us.iter_mut().enumerate() {
            if idx > 0 {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let t0 = Instant::now();
            if tokio::time::timeout(tcp_timeout, TcpStream::connect(tcp_addr))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                *slot = Some(t0.elapsed().as_micros() as u64);
            }
        }
    }

    RollingWindowMetrics::from_microsecond_samples(&samples_us, self_vantage)
}

impl AuditTarget<InfrastructureResolved> {
    pub async fn verify_layer7(
        self,
        client: &Client,
        quic_endpoint: Option<&Endpoint>,
        fallback_delay: Duration,
    ) -> DomainReport {
        let inferred_profile = match fallback_delay.as_millis() {
            0..=100 => BrowserProfile::Firefox,
            275.. => BrowserProfile::Chrome,
            _ => BrowserProfile::Safari,
        };
        self.verify_layer7_with_profile(client, quic_endpoint, inferred_profile, fallback_delay)
            .await
    }

    #[instrument(skip(self, _client, quic_endpoint), fields(domain = %self.domain.as_str(), profile = ?profile))]
    pub async fn verify_layer7_with_profile(
        self,
        _client: &Client,
        quic_endpoint: Option<&Endpoint>,
        profile: BrowserProfile,
        fallback_delay: Duration,
    ) -> DomainReport {
        let mut web_ipv6_reachable = false;
        let mut verified_quic_rtt_ms: Option<u64> = None;
        // Wire 'quic_tcp_delay' and Confirmative QUIC Probe
        let mut initial_quic_dropped = false;
        let stagger_ms = (fallback_delay.as_millis() as u64).max(1);
        let quic_tcp_delay = if fallback_delay == profile.fallback_delay() {
            profile.quic_to_tcp_delay(self.state.resolved_ipv4.is_some())
        } else {
            fallback_delay
        };
        let quic_tcp_gate_ms = (quic_tcp_delay.as_millis() as u64).max(1);
        let mut tcp_advertised_alt_svc_h3 = false;
        let mut status: String;
        let mut probe_rtt_ms: Option<u64> = None;
        let mut fallback_penalty_ms: Option<u64> = None;
        let mut hev3_verdict: Hev3Verdict;
        let mut https_rr = self.state.https_rr;
        let mut hev3_race = None;
        let mut rolling_metrics = None;
        let route_locality;
        let mut resolved_ipv6_out = self.state.web_ipv6_ready;

        if let Some(target_ip) = self.state.web_ipv6_ready {
            let backup_ip = self.state.web_ipv6_backup;
            let mut effective_target_ip = target_ip;
            // let mut primary_aaaa_stalled = false;
            let mut need_parallel_alt_svc_probe = false;

            let has_egress = has_vantage_ipv6_egress().await;

            if !has_egress {
                warn!(
                    %target_ip,
                    domain = %self.domain.as_str(),
                    "Auditor host lacks outbound IPv6 routing; skipping active Layer-7 IPv6 probe"
                );
                hev3_verdict = Hev3Verdict::VantageIpv4Only;
                status = format_vantage_ipv4_only_diagnosis(
                    self.state.mx_ipv6_ready,
                    self.state.ns_ipv6_ready,
                    self.state.strict_glue_ready.unwrap_or(true),
                    &https_rr,
                );
            } else if let (Some(endpoint), false, true) = (
                quic_endpoint,
                self.domain.is_ip_literal(),
                https_rr.advertises_h3,
            ) {
                let service_port = https_rr.custom_port.unwrap_or(443);
                let quic_service_addr = SocketAddr::new(IpAddr::V6(target_ip), service_port);
                let rescued_by_backup = AtomicBool::new(false);

                info!(
                    %target_ip,
                    service_port,
                    "DNS HTTPS advertises h3; running staggered HEv3 race"
                );
                let outcome = {
                    let _quic_permit = crate::quic_audit::acquire_quic_handshake_permit().await;
                    race_hev3_legs(
                        crate::quic_audit::execute_quic_audit(
                            endpoint,
                            quic_service_addr,
                            &self.domain,
                        ),
                        || async {
                            match probe_tls_tcp_with_backup_aaaa(
                                target_ip,
                                backup_ip,
                                443,
                                fallback_delay,
                                &self.domain,
                            )
                            .await
                            {
                                TcpAaaaRaceOutcome::PrimaryConnected { .. } => Ok(()),
                                TcpAaaaRaceOutcome::BackupConnected { .. } => {
                                    rescued_by_backup.store(true, Ordering::Relaxed);
                                    Ok(())
                                }
                                TcpAaaaRaceOutcome::Rejected { error, .. } => Err(error),
                                TcpAaaaRaceOutcome::BlackholeTimeout { timeout_ms } => {
                                    Err(AuditError::QuicConnectionFailed(format!(
                                        "IPv6 TCP rescue timed out after {timeout_ms}ms"
                                    )))
                                }
                            }
                        },
                        // fallback_delay,

                        // Pass quic_tcp_delay (instead of fallback_delay) as the 3rd argument to race_hev3_legs(...)
                        // so Firefox Dual-Stack launches TCP at 150 ms while keeping 50 ms as its stagger_ms
                        quic_tcp_delay,
                        Duration::from_millis(5000),
                    )
                    .await
                };

                if rescued_by_backup.load(Ordering::Relaxed) {
                    if let Some(ip2) = backup_ip {
                        effective_target_ip = ip2;
                    }
                }

                hev3_race = Some(outcome.to_race_metrics());

                match outcome {
                    Hev3Outcome::QuicConnected { elapsed_ms, .. } if elapsed_ms <= stagger_ms => {
                        info!(elapsed_ms, "✅ QUIC won the race on Connection #1!");
                        web_ipv6_reachable = true;
                        verified_quic_rtt_ms = Some(elapsed_ms);
                        probe_rtt_ms = Some(elapsed_ms);
                        fallback_penalty_ms = Some(0);
                        hev3_verdict = Hev3Verdict::OptimalQuic;
                        hev3_race = Some(Hev3RaceMetrics {
                            attempts_fired: 1,
                            winning_attempt: Some(1),
                            cancelled_attempts: 0,
                            glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
                        });
                        status =
                            "OPTIMIZED: First-visit HTTP/3 QUIC successful. Zero UX Latency Penalty."
                            .to_string();
                    }
                    Hev3Outcome::QuicConnected { elapsed_ms, .. } => {
                        warn!(
                            elapsed_ms,
                            stagger_ms,
                            "QUIC won Attempt #1, but exceeded Happy Eyeballs stagger timer."
                        );
                        web_ipv6_reachable = true;
                        verified_quic_rtt_ms = Some(elapsed_ms);
                        probe_rtt_ms = Some(elapsed_ms);
                        fallback_penalty_ms = Some(0);
                        hev3_verdict = Hev3Verdict::SlowQuicAfterStagger;
                        hev3_race = Some(Hev3RaceMetrics {
                            attempts_fired: 2,
                            winning_attempt: Some(1),
                            cancelled_attempts: 1,
                            glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
                        });
                        status = format!(
                            "WARN: Slow IPv6 QUIC ({elapsed_ms}ms exceeded {stagger_ms}ms {} stagger; 1 backup socket cancelled).",
                            profile.as_label()
                        );
                    }
                    Hev3Outcome::TcpFastFallback { elapsed_ms } => {
                        info!(
                            elapsed_ms,
                            "QUIC actively rejected; IPv6 TCP succeeded within timer."
                        );
                        web_ipv6_reachable = true;
                        probe_rtt_ms = Some(elapsed_ms);
                        fallback_penalty_ms = Some(0);
                        hev3_verdict = Hev3Verdict::QuicRejectedFastTcp;
                        status = format!(
                            "WARN: DNS HTTPS advertises h3, but UDP/443 actively rejected QUIC (TCP rescued in {elapsed_ms}ms)."
                        );
                    }
                    /*
                    Hev3Outcome::TcpAfterQuicTrap {
                        elapsed_ms,
                        wasted_stall_ms,
                    } => {
                        let confirm_addr =
                            SocketAddr::new(IpAddr::V6(effective_target_ip), service_port);
                        let q_start = Instant::now();
                        let confirmed_quic_ms = tokio::time::timeout(
                            QUIC_TRAP_CONFIRM_TIMEOUT,
                            crate::quic_audit::execute_quic_audit(
                                endpoint,
                                confirm_addr,
                                &self.domain,
                            ),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .map(|_| (q_start.elapsed().as_millis() as u64).max(1));
                    */
                    Hev3Outcome::TcpAfterQuicTrap {
                        elapsed_ms,
                        wasted_stall_ms,
                    } => {
                        tokio::time::sleep(Duration::from_millis(65)).await;
                        let _confirm_permit =
                            crate::quic_audit::acquire_quic_handshake_permit().await;
                        let confirm_addr =
                            SocketAddr::new(IpAddr::V6(effective_target_ip), service_port);
                        let q_start = Instant::now();
                        let confirmed_quic_ms = tokio::time::timeout(
                            QUIC_TRAP_CONFIRM_TIMEOUT,
                            crate::quic_audit::execute_fresh_socket_quic_audit(
                                confirm_addr,
                                &self.domain,
                            ),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .map(|_| (q_start.elapsed().as_millis() as u64).max(1));
                        drop(_confirm_permit);

                        match reconcile_trap_with_confirmative_quic(
                            elapsed_ms,
                            wasted_stall_ms,
                            confirmed_quic_ms,
                            stagger_ms,
                            quic_tcp_gate_ms,
                        ) {
                            TrapConfirmationOutcome::RecoveredOptimalQuic {
                                quic_rtt_ms,
                                had_transient_drop,
                            } => {
                                info!(
                                    quic_rtt_ms,
                                    race_elapsed_ms = elapsed_ms,
                                    "Confirmative UDP/443 QUIC probe succeeded; transient packet drop recovered (not a firewall QUIC Trap)"
                                );
                                web_ipv6_reachable = true;
                                initial_quic_dropped = had_transient_drop;
                                verified_quic_rtt_ms = Some(quic_rtt_ms);
                                probe_rtt_ms = Some(quic_rtt_ms);
                                fallback_penalty_ms = Some(0);
                                hev3_verdict = Hev3Verdict::OptimalQuic;
                                status =
                                    "OPTIMIZED: HTTP/3 QUIC verified on confirmative probe after transient race drop."
                                        .to_string();
                            }
                            TrapConfirmationOutcome::RecoveredSlowQuic {
                                quic_rtt_ms,
                                had_transient_drop,
                            } => {
                                info!(
                                    quic_rtt_ms,
                                    stagger_ms,
                                    "Confirmative UDP/443 QUIC probe succeeded above stagger; reclassifying from QUIC Trap to SlowQuicAfterStagger"
                                );
                                web_ipv6_reachable = true;
                                initial_quic_dropped = had_transient_drop;
                                verified_quic_rtt_ms = Some(quic_rtt_ms);
                                probe_rtt_ms = Some(quic_rtt_ms);
                                fallback_penalty_ms = Some(0);
                                hev3_verdict = Hev3Verdict::SlowQuicAfterStagger;
                                hev3_race = Some(Hev3RaceMetrics {
                                    attempts_fired: 2,
                                    winning_attempt: Some(1),
                                    cancelled_attempts: 1,
                                    glam_tier: Some(GlamLatencyTier::from_ms(quic_rtt_ms)),
                                });
                                status = format!(
                                    "WARN: Slow IPv6 QUIC ({quic_rtt_ms}ms exceeded {stagger_ms}ms {} stagger; UDP/443 open).",
                                    profile.as_label()
                                );
                            }
                            TrapConfirmationOutcome::ConfirmedQuicTrap {
                                elapsed_ms,
                                wasted_stall_ms,
                            } => {
                                let dual_stack_note = if self.state.resolved_ipv4.is_some() {
                                    format!(
                                        " (up to {}ms if UDP/443 is also blocked on IPv4)",
                                        profile.double_stall_tcp_delay_ms()
                                    )
                                } else {
                                    String::new()
                                };
                                warn!(
                                    elapsed_ms,
                                    wasted_stall_ms,
                                    "⚠️ Confirmed QUIC Trap: HTTPS advertises h3 while UDP/443 failed both primary and confirmative probes."
                                );
                                web_ipv6_reachable = true;
                                probe_rtt_ms = Some(elapsed_ms);
                                fallback_penalty_ms = Some(wasted_stall_ms);
                                hev3_verdict = Hev3Verdict::QuicTrap;
                                status = format!(
                                    "WARNING: QUIC Trap detected. +{wasted_stall_ms}ms {} HEv3 stall ({elapsed_ms}ms total) before TCP fallback{dual_stack_note}.",
                                    profile.as_label()
                                );
                            }
                        }
                    }
                    Hev3Outcome::BothFailed { elapsed_ms } => {
                        warn!(elapsed_ms, "Both IPv6 QUIC and IPv6 TCP probes failed.");
                        fallback_penalty_ms = Some(elapsed_ms.max(1));
                        hev3_verdict = Hev3Verdict::Layer7Rejected;
                        status =
                            "CRITICAL: Firewall Misconfiguration. Both UDP and TCP failed on IPv6."
                                .to_string();
                    }
                    Hev3Outcome::BlackholeTimeout { timeout_ms } => {
                        warn!(timeout_ms, "Complete 5-second IPv6 Layer-7 blackhole.");
                        fallback_penalty_ms = Some(timeout_ms);
                        hev3_verdict = Hev3Verdict::BlackholeTimeout;
                        status =
                            "CRITICAL: 5-Second Blackhole. Target routes AAAA but drops all Layer 7 traffic."
                                .to_string();
                    }
                }

                if self.state.https_rr.h3_only_no_default_alpn
                    && web_ipv6_reachable
                    && !matches!(
                        hev3_verdict,
                        Hev3Verdict::OptimalQuic | Hev3Verdict::SlowQuicAfterStagger
                    )
                {
                    warn!(
                        domain = %self.domain.as_str(),
                        "RFC 9460 §7.1.2 no-default-alpn lockout: UDP/443 QUIC failed and TCP fallback is forbidden by DNS HTTPS"
                    );
                    web_ipv6_reachable = false;
                    hev3_verdict = Hev3Verdict::Layer7Rejected;
                    status =
                        "CRITICAL: H3 no-default-alpn Lockout — UDP/443 QUIC failed while DNS HTTPS forbids TCP fallback."
                            .to_string();
                }
            } else {
                // No DNS HTTPS `alpn="h3"` (or IP literal / no QUIC pool):
                // Probe Visit-#1 IPv6 TCP+TLS 1.3 with automatic staggered backup AAAA failover.
                info!(
                    %target_ip,
                    backup_aaaa = ?backup_ip,
                    "No HTTPS alpn=h3; probing Visit-#1 IPv6 TCP+TLS 1.3 handshake"
                );
                match probe_tls_tcp_with_backup_aaaa(
                    target_ip,
                    backup_ip,
                    443,
                    fallback_delay,
                    &self.domain,
                )
                .await
                {
                    TcpAaaaRaceOutcome::PrimaryConnected {
                        elapsed_ms,
                        cancelled_backup,
                    } => {
                        info!(
                            tls_ms = elapsed_ms,
                            "✅ IPv6 TCP + TLS 1.3 handshake verified."
                        );
                        web_ipv6_reachable = true;
                        need_parallel_alt_svc_probe = !https_rr.advertises_h3;
                        probe_rtt_ms = Some(elapsed_ms);
                        fallback_penalty_ms = Some(0);
                        hev3_verdict = Hev3Verdict::CleanTcp;
                        hev3_race = Some(Hev3RaceMetrics {
                            attempts_fired: if cancelled_backup { 2 } else { 1 },
                            winning_attempt: Some(1),
                            cancelled_attempts: u8::from(cancelled_backup),
                            glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
                        });
                        status = "OPTIMIZED: IPv6 HTTPS/TCP verified.".to_string();
                    }
                    TcpAaaaRaceOutcome::BackupConnected {
                        backup_ip: ip2,
                        elapsed_ms,
                        cancelled_primary,
                    } => {
                        info!(
                            primary_ip = %target_ip,
                            backup_ip = %ip2,
                            tls_ms = elapsed_ms,
                            "✅ Backup IPv6 AAAA rescued TCP+TLS 1.3 handshake after primary VIP stalled/failed"
                        );
                        effective_target_ip = ip2;
                        // primary_aaaa_stalled = true;
                        web_ipv6_reachable = true;
                        need_parallel_alt_svc_probe = !https_rr.advertises_h3;
                        probe_rtt_ms = Some(elapsed_ms);
                        fallback_penalty_ms = Some(0);
                        hev3_verdict = Hev3Verdict::CleanTcp;
                        hev3_race = Some(Hev3RaceMetrics {
                            attempts_fired: 2,
                            winning_attempt: Some(2),
                            cancelled_attempts: u8::from(cancelled_primary),
                            glam_tier: Some(GlamLatencyTier::from_ms(elapsed_ms)),
                        });
                        status = "OPTIMIZED: IPv6 HTTPS/TCP verified (via secondary AAAA VIP)."
                            .to_string();
                    }
                    TcpAaaaRaceOutcome::Rejected { elapsed_ms, error } => {
                        warn!(
                            tls_ms = elapsed_ms,
                            error = %error,
                            "IPv6 TCP+TLS 1.3 handshake rejected"
                        );
                        fallback_penalty_ms = Some(elapsed_ms.max(1));
                        hev3_verdict = Hev3Verdict::Layer7Rejected;
                        status =
                            "CRITICAL: Firewall Misconfiguration. AAAA exists but rejects IPv6 TLS/TCP."
                                .to_string();
                    }
                    TcpAaaaRaceOutcome::BlackholeTimeout { timeout_ms } => {
                        warn!("IPv6 TCP+TLS 1.3 handshake hit 5000ms blackhole timeout");
                        fallback_penalty_ms = Some(timeout_ms);
                        hev3_verdict = Hev3Verdict::BlackholeTimeout;
                        status =
                            "CRITICAL: 5-Second Blackhole. Target routes AAAA but drops all Layer 7 traffic."
                                .to_string();
                    }
                }
            }

            resolved_ipv6_out = Some(effective_target_ip);

            /*
            let tcp_url = if self.domain.is_ip_literal() {
                format!("https://[{effective_target_ip}]/")
            } else {
                format!("https://{}/", self.domain.as_str())
            };
            */

            // Run Alt-Svc header inspection, BGP/Geo route locality, and Gate-4 5-probe micro-burst
            // concurrently so slow overseas `HEAD /` TTFBs add zero sequential wall-clock wait.
            let alt_svc_fut = async {
                if !need_parallel_alt_svc_probe {
                    return AltSvcProbeResult::NotCheckedOrAbsent;
                }
                let effective_addr = SocketAddr::new(IpAddr::V6(effective_target_ip), 443);
                if !check_http11_alt_svc_on_addr(effective_addr, &self.domain).await {
                    return AltSvcProbeResult::NotCheckedOrAbsent;
                }

                /*
                let advertised = if primary_aaaa_stalled {
                    check_http11_alt_svc_on_addr(effective_addr, &self.domain).await
                } else {
                    check_http_alt_svc_h3(client, &tcp_url).await
                };
                if !advertised {
                    return AltSvcProbeResult::NotCheckedOrAbsent;
                }
                */

                if let (Some(endpoint), false) = (quic_endpoint, self.domain.is_ip_literal()) {
                    let q_start = Instant::now();
                    let quic_ok = tokio::time::timeout(
                        // Duration::from_millis(600),
                        QUIC_TRAP_CONFIRM_TIMEOUT, // Bump Duration::from_millis(600) to QUIC_TRAP_CONFIRM_TIMEOUT (900 ms).
                        crate::quic_audit::execute_quic_audit(
                            endpoint,
                            effective_addr,
                            &self.domain,
                        ),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok());

                    if quic_ok {
                        AltSvcProbeResult::AdvertisedAndQuicOk {
                            quic_rtt_ms: q_start.elapsed().as_millis() as u64,
                        }
                    } else {
                        AltSvcProbeResult::AdvertisedButQuicDropped
                    }
                } else {
                    AltSvcProbeResult::AdvertisedUnprobed
                }
            };

            /*
            let locality_fut = crate::domain::locality::inspect_target_route_locality(
                None,
                &self.domain,
                self.state.resolved_ipv4,
                Some(effective_target_ip),
                has_egress,
                probe_rtt_ms,
            );
            */

            let locality_fut = crate::domain::locality::inspect_target_route_locality(
                None,
                &self.domain,
                self.state.resolved_ipv4,
                Some(effective_target_ip),
                has_egress && web_ipv6_reachable,
                probe_rtt_ms,
            );

            let burst_port = https_rr.custom_port.unwrap_or(443);
            let burst_fut = async {
                if !has_egress {
                    return None;
                }
                Some(if web_ipv6_reachable {
                    sample_ipv6_micro_burst(
                        verified_quic_rtt_ms,
                        initial_quic_dropped, // New
                        effective_target_ip,
                        burst_port,
                        &self.domain,
                        quic_endpoint,
                    )
                    .await
                } else {
                    RollingWindowMetrics::from_samples(&[None])
                })
            };

            let (alt_svc_res, loc_report, burst_report) =
                tokio::join!(alt_svc_fut, locality_fut, burst_fut);

            match alt_svc_res {
                AltSvcProbeResult::NotCheckedOrAbsent => {}
                AltSvcProbeResult::AdvertisedAndQuicOk { quic_rtt_ms } => {
                    tcp_advertised_alt_svc_h3 = true;
                    verified_quic_rtt_ms = Some(quic_rtt_ms);
                    fallback_penalty_ms = Some(0);
                    hev3_verdict = Hev3Verdict::WastedFirstVisitH3;
                    status = "WARN: Wasted First-Visit H3 RTT — publish DNS HTTPS alpn=\"h3\"."
                        .to_string();
                }
                AltSvcProbeResult::AdvertisedButQuicDropped => {
                    tcp_advertised_alt_svc_h3 = true;
                    // let stall_ms = (fallback_delay.as_millis() as u64).max(1);
                    let stall_ms = quic_tcp_gate_ms;
                    let repeat_total_ms = stall_ms + probe_rtt_ms.unwrap_or(0);
                    warn!(
                        stall_ms,
                        repeat_total_ms, "⚠️ Alt-Svc: h3 advertised while UDP/443 drops QUIC!"
                    );
                    fallback_penalty_ms = Some(stall_ms);
                    hev3_verdict = Hev3Verdict::AltSvcQuicTrap;
                    hev3_race = Some(Hev3RaceMetrics {
                        attempts_fired: 2,
                        winning_attempt: Some(2),
                        cancelled_attempts: 1,
                        glam_tier: Some(GlamLatencyTier::from_ms(repeat_total_ms)),
                    });
                    status = format!(
                        "WARNING: Alt-Svc QUIC Trap detected (+{stall_ms}ms stall on repeat {} visits; UDP/443 blocked).",
                        profile.as_label()
                    );
                }
                AltSvcProbeResult::AdvertisedUnprobed => {
                    tcp_advertised_alt_svc_h3 = true;
                    hev3_verdict = Hev3Verdict::WastedFirstVisitH3;
                    status = "WARN: Wasted First-Visit H3 RTT — publish DNS HTTPS alpn=\"h3\"."
                        .to_string();
                }
            }

            https_rr.wasted_first_visit_h3_rtt = https_rr.wastes_first_visit_h3_rtt(
                verified_quic_rtt_ms.is_some() || tcp_advertised_alt_svc_h3,
            );
            route_locality = Some(loc_report);
            rolling_metrics = burst_report;
        } else {
            warn!("No Web IPv6 route exists. Skipping Layer 7 probe.");
            hev3_verdict = Hev3Verdict::Ipv4OnlyNoAaaa;
            route_locality = Some(
                crate::domain::locality::inspect_target_route_locality(
                    None,
                    &self.domain,
                    self.state.resolved_ipv4,
                    None,
                    false,
                    None,
                )
                .await,
            );
            status = "CRITICAL: Web lacks AAAA record (though Mail/DNS showed IPv6 activity)."
                .to_string();
        }

        DomainReport {
            domain: self.domain,
            resolved_ipv4: self.state.resolved_ipv4,
            resolved_ipv6: resolved_ipv6_out,
            web_ipv6_ready: self.state.web_ipv6_ready.is_some(),
            web_ipv6_reachable,
            mx_ipv6_ready: self.state.mx_ipv6_ready,
            mx_status: self.state.mx_status,
            ns_ipv6_ready: self.state.ns_ipv6_ready,
            strict_glue_ready: self.state.strict_glue_ready,
            probe_rtt_ms,
            fallback_penalty_ms,
            hev3_verdict,
            vulnerability_status: status,
            https_rr,
            hev3_race,
            rolling_metrics,
            route_locality,
            pqc_matrix: None,
        }
    }
}

impl AuditTarget<DnsFailed> {
    pub fn generate_report(self) -> DomainReport {
        // Keep `mx_ipv6_ready = false` when every DNS record is absent (`resolved_ipv4.is_none()`)
        // so `src/web/handlers.rs` continues returning `400 Bad Request` on NXDOMAIN / lame zones.
        let domain_exists = self.state.resolved_ipv4.is_some();
        let mx_status = if domain_exists {
            self.state.mx_status
        } else {
            crate::domain::pqc::MxIpv6Status::MissingIpv6
        };

        DomainReport {
            domain: self.domain,
            resolved_ipv4: self.state.resolved_ipv4,
            resolved_ipv6: None,
            web_ipv6_ready: false,
            web_ipv6_reachable: false,
            mx_ipv6_ready: domain_exists && mx_status.counts_as_gate_pass(),
            mx_status,
            ns_ipv6_ready: self.state.ns_ipv6_ready,
            strict_glue_ready: self.state.strict_glue_ready.or(Some(false)),
            probe_rtt_ms: None,
            fallback_penalty_ms: None,
            hev3_verdict: Hev3Verdict::Ipv4OnlyNoAaaa,
            vulnerability_status:
                "CRITICAL: Viettel 2027 Drop. Domain lacks AAAA routing entirely.".to_string(),
            https_rr: self.state.https_rr,
            hev3_race: None,
            rolling_metrics: None,
            route_locality: None,
            pqc_matrix: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn hev3_quic_wins_before_fallback_timer_without_spawning_tcp() {
        let tcp_started = AtomicBool::new(false);

        let outcome = race_hev3_legs(
            async {
                time::sleep(Duration::from_millis(35)).await;
                Ok::<_, &str>(())
            },
            || async {
                tcp_started.store(true, Ordering::SeqCst);
                Ok::<_, &str>(())
            },
            Duration::from_millis(50),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(
            outcome,
            Hev3Outcome::QuicConnected {
                elapsed_ms: 35,
                beat_timer: true
            }
        );
        assert_eq!(outcome.to_race_metrics().attempts_fired, 1);
        assert_eq!(outcome.to_race_metrics().cancelled_attempts, 0);
        assert!(!tcp_started.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn hev3_quic_trap_starts_tcp_at_250ms_and_tracks_cancelled_attempt() {
        let outcome = race_hev3_legs(
            std::future::pending::<Result<(), &str>>(),
            || async {
                time::sleep(Duration::from_millis(65)).await;
                Ok::<_, &str>(())
            },
            Duration::from_millis(250),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(
            outcome,
            Hev3Outcome::TcpAfterQuicTrap {
                elapsed_ms: 315,
                wasted_stall_ms: 250,
            }
        );
        let metrics = outcome.to_race_metrics();
        assert_eq!(metrics.attempts_fired, 2);
        assert_eq!(metrics.winning_attempt, Some(2));
        assert_eq!(metrics.cancelled_attempts, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn hev3_fast_quic_rejection_falls_back_to_tcp_immediately() {
        let outcome = race_hev3_legs(
            async {
                time::sleep(Duration::from_millis(15)).await;
                Err::<(), _>("ICMPv6 Port Unreachable")
            },
            || async {
                time::sleep(Duration::from_millis(45)).await;
                Ok::<_, &str>(())
            },
            Duration::from_millis(250),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(outcome, Hev3Outcome::TcpFastFallback { elapsed_ms: 60 });
    }

    #[tokio::test(start_paused = true)]
    async fn hev3_tcp_failure_does_not_abort_inflight_quic() {
        let outcome = race_hev3_legs(
            async {
                time::sleep(Duration::from_millis(340)).await;
                Ok::<_, &str>(())
            },
            || async {
                time::sleep(Duration::from_millis(40)).await;
                Err::<(), _>("TCP reset")
            },
            Duration::from_millis(250),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(
            outcome,
            Hev3Outcome::QuicConnected {
                elapsed_ms: 340,
                beat_timer: false
            }
        );
    }

    #[tokio::test(start_paused = true)]
    #[allow(clippy::redundant_closure)]
    async fn hev3_total_blackhole_enforces_5000ms_ceiling() {
        let outcome = race_hev3_legs(
            std::future::pending::<Result<(), &str>>(),
            || std::future::pending::<Result<(), &str>>(),
            Duration::from_millis(300),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(outcome, Hev3Outcome::BlackholeTimeout { timeout_ms: 5000 });
    }

    #[tokio::test(start_paused = true)]
    async fn multi_aaaa_primary_healthy_never_dials_backup() {
        let primary_ip = Ipv6Addr::new(0x2600, 0x9000, 0x21c8, 0x5200, 8, 0x90ea, 0xa780, 0x93a1);
        let backup_ip = Ipv6Addr::new(0x2600, 0x9000, 0x2014, 0xd000, 8, 0x90ea, 0xa780, 0x93a1);
        let backup_dialed = AtomicBool::new(false);

        let outcome = race_aaaa_tcp_candidates(
            primary_ip,
            Some(backup_ip),
            async {
                time::sleep(Duration::from_millis(12)).await;
                Ok::<_, &str>(())
            },
            |_| async {
                backup_dialed.store(true, Ordering::SeqCst);
                Ok::<_, &str>(())
            },
            Duration::from_millis(250),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(
            outcome,
            TcpAaaaRaceOutcome::PrimaryConnected {
                elapsed_ms: 12,
                cancelled_backup: false,
            }
        );
        assert!(!backup_dialed.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn multi_aaaa_stalled_primary_rescued_by_backup_at_stagger() {
        let stalled_primary =
            Ipv6Addr::new(0x2600, 0x9000, 0x2014, 0xd000, 8, 0x90ea, 0xa780, 0x93a1);
        let healthy_backup =
            Ipv6Addr::new(0x2600, 0x9000, 0x21c8, 0x5200, 8, 0x90ea, 0xa780, 0x93a1);

        let outcome = race_aaaa_tcp_candidates(
            stalled_primary,
            Some(healthy_backup),
            std::future::pending::<Result<(), &str>>(),
            |_| async {
                time::sleep(Duration::from_millis(15)).await;
                Ok::<_, &str>(())
            },
            Duration::from_millis(250),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(
            outcome,
            TcpAaaaRaceOutcome::BackupConnected {
                backup_ip: healthy_backup,
                elapsed_ms: 265,
                cancelled_primary: true,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn multi_aaaa_fast_rejected_primary_tries_backup_immediately() {
        let rejected_primary =
            Ipv6Addr::new(0x2600, 0x9000, 0x2014, 0xd000, 8, 0x90ea, 0xa780, 0x93a1);
        let healthy_backup =
            Ipv6Addr::new(0x2600, 0x9000, 0x21c8, 0x5200, 8, 0x90ea, 0xa780, 0x93a1);

        let outcome = race_aaaa_tcp_candidates(
            rejected_primary,
            Some(healthy_backup),
            async {
                time::sleep(Duration::from_millis(10)).await;
                Err::<(), _>("TCP RST")
            },
            |_| async {
                time::sleep(Duration::from_millis(14)).await;
                Ok::<_, &str>(())
            },
            Duration::from_millis(250),
            Duration::from_millis(5000),
        )
        .await;

        assert_eq!(
            outcome,
            TcpAaaaRaceOutcome::BackupConnected {
                backup_ip: healthy_backup,
                elapsed_ms: 24,
                cancelled_primary: false,
            }
        );
    }

    #[test]
    fn trap_reconciliation_distinguishes_firewall_block_transient_drop_and_slow_quic() {
        // 1. Confirmative QUIC failed -> true firewall UDP/443 QUIC Trap
        assert_eq!(
            reconcile_trap_with_confirmative_quic(464, 303, None, 300, 300),
            TrapConfirmationOutcome::ConfirmedQuicTrap {
                elapsed_ms: 464,
                wasted_stall_ms: 303,
            }
        );

        // 2. Safari 250ms: transient Wi-Fi UDP drop on Attempt #1, confirmative QUIC succeeds in 82ms
        assert_eq!(
            reconcile_trap_with_confirmative_quic(853, 257, Some(82), 250, 250),
            TrapConfirmationOutcome::RecoveredOptimalQuic {
                quic_rtt_ms: 82,
                had_transient_drop: true,
            }
        );

        // 3. Firefox 50ms stagger / 150ms TCP gate: confirmative QUIC succeeds in 82ms (> 50ms stagger)
        assert_eq!(
            reconcile_trap_with_confirmative_quic(231, 152, Some(82), 50, 150),
            TrapConfirmationOutcome::RecoveredSlowQuic {
                quic_rtt_ms: 82,
                had_transient_drop: true,
            }
        );

        // 4. Long-haul US origin on Safari 250ms: steady 290ms QUIC RTT, zero transient drop
        assert_eq!(
            reconcile_trap_with_confirmative_quic(280, 250, Some(290), 250, 250),
            TrapConfirmationOutcome::RecoveredSlowQuic {
                quic_rtt_ms: 290,
                had_transient_drop: false,
            }
        );
    }
}
