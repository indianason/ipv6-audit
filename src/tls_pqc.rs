// src/tls_pqc.rs

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::domain::pqc::{
    inspect_cert_chain_der_at, parse_hrr_selected_group, CertQuantumHorizon, DualStackPqcMatrix,
    HrrParseOutcome, NegotiatedKemLeg, TcvnKemStanding, TriState, X509ChainAssessment,
};
use crate::domain::primitives::ValidatedDomain;
use crate::quic_audit::{
    browser_accurate_aws_lc_provider, probe_quic_pqc_leg, QuicPqcProbeOutcome,
};

#[derive(Debug, Clone)]
struct TcpTls13Outcome {
    leg: TriState<NegotiatedKemLeg>,
    cert_horizon: TriState<CertQuantumHorizon>,
    x509_assessment: Option<X509ChainAssessment>,
    cert_chain_bytes: usize,
    pmtud_blackhole: bool,
}

#[derive(Debug, Clone)]
struct Tls12ProbeOutcome {
    accepted: TriState<bool>,
    cert_horizon: TriState<CertQuantumHorizon>,
    x509_assessment: Option<X509ChainAssessment>,
    cert_chain_bytes: usize,
}

enum PqHandshakeStep {
    Established(TcpTls13Outcome),
    RejectedAlert,
    TimedOut,
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_798_500_000, |d| d.as_secs() as i64)
}

fn load_roots() -> Result<rustls::RootCertStore, String> {
    let mut store = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = store.add(cert);
    }
    if store.is_empty() {
        return Err("empty OS root cert store".to_string());
    }
    Ok(store)
}

fn tls13_pq_connector() -> Option<TlsConnector> {
    static CONN: OnceLock<Option<TlsConnector>> = OnceLock::new();
    CONN.get_or_init(|| {
        let roots = load_roots().ok()?;
        let mut cfg =
            rustls::ClientConfig::builder_with_provider(browser_accurate_aws_lc_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .ok()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        // Force fresh ephemeral ML-KEM encapsulation & full X.509 certificate flight per leg
        cfg.resumption = Resumption::disabled();
        Some(TlsConnector::from(Arc::new(cfg)))
    })
    .clone()
}

fn tls13_classical_connector() -> Option<TlsConnector> {
    static CONN: OnceLock<Option<TlsConnector>> = OnceLock::new();
    CONN.get_or_init(|| {
        let roots = load_roots().ok()?;
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups.retain(|g| {
            TcvnKemStanding::from_iana_codepoint(u16::from(g.name()))
                == TcvnKemStanding::ClassicalOnly
        });
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.resumption = Resumption::disabled();
        Some(TlsConnector::from(Arc::new(cfg)))
    })
    .clone()
}

fn tls12_only_connector() -> Option<TlsConnector> {
    static CONN: OnceLock<Option<TlsConnector>> = OnceLock::new();
    CONN.get_or_init(|| {
        let roots = load_roots().ok()?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.resumption = Resumption::disabled();
        Some(TlsConnector::from(Arc::new(cfg)))
    })
    .clone()
}

async fn attempt_pq_tcp_tls13(
    connector: &TlsConnector,
    sni: ServerName<'static>,
    tcp: TcpStream,
    handshake_budget: Duration,
) -> PqHandshakeStep {
    let _ = tcp.set_nodelay(true);
    match tokio::time::timeout(handshake_budget, connector.connect(sni, tcp)).await {
        Ok(Ok(mut tls_stream)) => {
            let (_, conn) = tls_stream.get_ref();
            let leg = conn
                .negotiated_key_exchange_group()
                .map(|kx| {
                    TriState::Verified(NegotiatedKemLeg::from_codepoint(u16::from(kx.name())))
                })
                .unwrap_or(TriState::NotApplicable);

            let now_ts = current_unix_secs();
            let (cert_horizon, x509_assessment, cert_chain_bytes) = conn
                .peer_certificates()
                .map_or((TriState::NotApplicable, None, 0), |certs| {
                    let bytes = certs.iter().map(|c| c.as_ref().len()).sum();
                    match inspect_cert_chain_der_at(certs, Some(now_ts)) {
                        Some((horizon, assessment)) => {
                            (TriState::Verified(horizon), Some(assessment), bytes)
                        }
                        None => (TriState::NotApplicable, None, bytes),
                    }
                });
            let _ = tls_stream.shutdown().await;
            PqHandshakeStep::Established(TcpTls13Outcome {
                leg,
                cert_horizon,
                x509_assessment,
                cert_chain_bytes,
                pmtud_blackhole: false,
            })
        }
        Ok(Err(_tls_alert)) => PqHandshakeStep::RejectedAlert,
        Err(_tls_timeout) => PqHandshakeStep::TimedOut,
    }
}

async fn probe_tcp_tls13_leg(target_addr: SocketAddr, domain: &ValidatedDomain) -> TcpTls13Outcome {
    let (Some(connector), Ok(sni)) = (
        tls13_pq_connector(),
        ServerName::try_from(domain.as_str().to_owned()),
    ) else {
        return TcpTls13Outcome {
            leg: TriState::NotApplicable,
            cert_horizon: TriState::NotApplicable,
            x509_assessment: None,
            cert_chain_bytes: 0,
            pmtud_blackhole: false,
        };
    };

    let Ok(Ok(tcp)) =
        tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(target_addr)).await
    else {
        return TcpTls13Outcome {
            leg: TriState::UndecidedTimeout,
            cert_horizon: TriState::NotApplicable,
            x509_assessment: None,
            cert_chain_bytes: 0,
            pmtud_blackhole: false,
        };
    };

    match attempt_pq_tcp_tls13(&connector, sni.clone(), tcp, Duration::from_millis(1800)).await {
        PqHandshakeStep::Established(outcome) => outcome,
        PqHandshakeStep::RejectedAlert => TcpTls13Outcome {
            leg: TriState::NotApplicable,
            cert_horizon: TriState::NotApplicable,
            x509_assessment: None,
            cert_chain_bytes: 0,
            pmtud_blackhole: false,
        },
        PqHandshakeStep::TimedOut => {
            // TCP 3-way SYN-ACK succeeded, yet 2-segment X25519MLKEM768 ClientHello stalled:
            // run 1 differential 1-segment classical X25519 check, followed by 1 confirmative
            // PQ retry on a clean socket so transient 1,000ms TCP InitialRto retransmissions
            // under 16-target bulk concurrency never false-flag ML-KEM origins as PMTUD blackholes.
            if let Some(classical) = tls13_classical_connector() {
                if let Ok(Ok(tcp2)) = tokio::time::timeout(
                    Duration::from_millis(1200),
                    TcpStream::connect(target_addr),
                )
                .await
                {
                    let _ = tcp2.set_nodelay(true);
                    if let Ok(Ok(mut s2)) = tokio::time::timeout(
                        Duration::from_millis(1400),
                        classical.connect(sni.clone(), tcp2),
                    )
                    .await
                    {
                        let _ = s2.shutdown().await;

                        if let Ok(Ok(tcp3)) = tokio::time::timeout(
                            Duration::from_millis(1200),
                            TcpStream::connect(target_addr),
                        )
                        .await
                        {
                            if let PqHandshakeStep::Established(recovered) = attempt_pq_tcp_tls13(
                                &connector,
                                sni,
                                tcp3,
                                Duration::from_millis(2200),
                            )
                            .await
                            {
                                return recovered;
                            }
                        }

                        return TcpTls13Outcome {
                            leg: TriState::UndecidedTimeout,
                            cert_horizon: TriState::NotApplicable,
                            x509_assessment: None,
                            cert_chain_bytes: 0,
                            pmtud_blackhole: true,
                        };
                    }
                }
            }
            TcpTls13Outcome {
                leg: TriState::UndecidedTimeout,
                cert_horizon: TriState::NotApplicable,
                x509_assessment: None,
                cert_chain_bytes: 0,
                pmtud_blackhole: false,
            }
        }
    }
}

fn build_empty_keyshare_hrr_client_hello(host: &str) -> Option<Vec<u8>> {
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 253 {
        return None;
    }
    let rng = rustls::crypto::aws_lc_rs::default_provider().secure_random;
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    rng.fill(&mut random).ok()?;
    rng.fill(&mut session_id).ok()?;

    let mut exts = Vec::with_capacity(144);

    // 1. server_name (0x0000)
    let sni_list_len = (host_bytes.len() + 3) as u16;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_list_len + 2).to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    // 2. supported_versions (0x002B) -> TLS 1.3 (0x0304) only
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 3. supported_groups (0x000A): classical x25519 FIRST, followed by TCVN ML-KEM-768/1024
    let groups: [u16; 7] = [0x001D, 0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0017];
    let groups_byte_len = (groups.len() * 2) as u16;
    exts.extend_from_slice(&0x000Au16.to_be_bytes());
    exts.extend_from_slice(&(groups_byte_len + 2).to_be_bytes());
    exts.extend_from_slice(&groups_byte_len.to_be_bytes());
    for g in groups {
        exts.extend_from_slice(&g.to_be_bytes());
    }

    // 4. key_share (0x0033): empty client_shares (0x0000) -> elicits stateless 1-packet HRR
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x00, 0x00]);

    // 5. signature_algorithms (0x000D)
    let sigs: [u16; 7] = [0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0905, 0x0906];
    let sigs_len = (sigs.len() * 2) as u16;
    exts.extend_from_slice(&0x000Du16.to_be_bytes());
    exts.extend_from_slice(&(sigs_len + 2).to_be_bytes());
    exts.extend_from_slice(&sigs_len.to_be_bytes());
    for s in sigs {
        exts.extend_from_slice(&s.to_be_bytes());
    }

    // 6. psk_key_exchange_modes (0x002D)
    exts.extend_from_slice(&[0x00, 0x2D, 0x00, 0x02, 0x01, 0x01]);

    // 7. RFC 8879 compress_certificate (0x001B): brotli (0x0002), zstd (0x0003), zlib (0x0001)
    exts.extend_from_slice(&[
        0x00, 0x1B, 0x00, 0x07, 0x06, 0x00, 0x02, 0x00, 0x03, 0x00, 0x01,
    ]);

    let mut ch_body = Vec::with_capacity(96 + exts.len());
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    ch_body.extend_from_slice(&random);
    ch_body.push(32);
    ch_body.extend_from_slice(&session_id);
    ch_body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    ch_body.extend_from_slice(&[0x01, 0x00]); // null compression
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let hs_len = ch_body.len();
    let rec_len = (hs_len + 4) as u16;
    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.push(0x01); // ClientHello
    record.extend_from_slice(&[
        ((hs_len >> 16) & 0xFF) as u8,
        ((hs_len >> 8) & 0xFF) as u8,
        (hs_len & 0xFF) as u8,
    ]);
    record.extend_from_slice(&ch_body);
    Some(record)
}

/// Reads at least one complete TLS record header + payload (up to `buf.len()`) so TCP segment
/// splits never truncate a `HelloRetryRequest` and early EOF/RST returns `None` for fallback retry.
async fn read_first_tls_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8; 512],
) -> Option<usize> {
    let mut filled = 0usize;
    let mut target_len = 5usize;

    while filled < target_len && filled < buf.len() {
        let n = reader.read(&mut buf[filled..]).await.ok()?;
        if n == 0 {
            return (filled >= 5).then_some(filled);
        }
        filled += n;
        if filled >= 5 && target_len == 5 {
            let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            target_len = (5 + rec_len).min(buf.len());
        }
    }
    Some(filled)
}

/// Sends 1 empty-key_share ClientHello listing classical x25519 ahead of TCVN ML-KEM groups
/// and reads the server's stateless HelloRetryRequest without completing a full handshake.
pub async fn probe_stateless_hrr_insists_on_pq(
    target_addr: SocketAddr,
    domain: &ValidatedDomain,
) -> TriState<bool> {
    let Some(hello) = build_empty_keyshare_hrr_client_hello(domain.as_str()) else {
        return TriState::NotApplicable;
    };
    let Ok(Ok(mut tcp)) =
        tokio::time::timeout(Duration::from_millis(1400), TcpStream::connect(target_addr)).await
    else {
        return TriState::UndecidedTimeout;
    };
    let _ = tcp.set_nodelay(true);
    if tokio::time::timeout(Duration::from_millis(800), tcp.write_all(&hello))
        .await
        .is_err()
    {
        return TriState::UndecidedTimeout;
    }

    let mut buf = [0u8; 512];
    let Ok(Some(n)) = tokio::time::timeout(
        Duration::from_millis(1400),
        read_first_tls_record(&mut tcp, &mut buf),
    )
    .await
    else {
        return TriState::UndecidedTimeout;
    };
    let _ = tcp.shutdown().await;

    match parse_hrr_selected_group(&buf[..n]) {
        HrrParseOutcome::SelectedGroup(group) => {
            TriState::Verified(TcvnKemStanding::from_iana_codepoint(group).is_tcvn_approved())
        }
        HrrParseOutcome::TlsAlert { .. } | HrrParseOutcome::MalformedOrIncomplete => {
            TriState::NotApplicable
        }
    }
}

/// Probes TLS 1.2 acceptance while also extracting full X.509 chain telemetry so TLS 1.2-only
/// origins (e.g. `dichvucong.gov.vn`) still receive exact RSA/ECC key, CA, and lifespan diagnostics.
async fn probe_tls12_with_cert_fallback(
    target_addr: SocketAddr,
    domain: &ValidatedDomain,
) -> Tls12ProbeOutcome {
    let (Some(connector), Ok(sni)) = (
        tls12_only_connector(),
        ServerName::try_from(domain.as_str().to_owned()),
    ) else {
        return Tls12ProbeOutcome {
            accepted: TriState::NotApplicable,
            cert_horizon: TriState::NotApplicable,
            x509_assessment: None,
            cert_chain_bytes: 0,
        };
    };
    let Ok(Ok(tcp)) =
        tokio::time::timeout(Duration::from_millis(1400), TcpStream::connect(target_addr)).await
    else {
        return Tls12ProbeOutcome {
            accepted: TriState::UndecidedTimeout,
            cert_horizon: TriState::NotApplicable,
            x509_assessment: None,
            cert_chain_bytes: 0,
        };
    };
    let _ = tcp.set_nodelay(true);
    match tokio::time::timeout(Duration::from_millis(1500), connector.connect(sni, tcp)).await {
        Ok(Ok(mut stream)) => {
            let (_, conn) = stream.get_ref();
            let now_ts = current_unix_secs();
            let (cert_horizon, x509_assessment, cert_chain_bytes) = conn
                .peer_certificates()
                .map_or((TriState::NotApplicable, None, 0), |certs| {
                    let bytes = certs.iter().map(|c| c.as_ref().len()).sum();
                    match inspect_cert_chain_der_at(certs, Some(now_ts)) {
                        Some((horizon, assessment)) => {
                            (TriState::Verified(horizon), Some(assessment), bytes)
                        }
                        None => (TriState::NotApplicable, None, bytes),
                    }
                });
            let _ = stream.shutdown().await;
            Tls12ProbeOutcome {
                accepted: TriState::Verified(true),
                cert_horizon,
                x509_assessment,
                cert_chain_bytes,
            }
        }
        Ok(Err(_rejected)) => Tls12ProbeOutcome {
            accepted: TriState::Verified(false),
            cert_horizon: TriState::NotApplicable,
            x509_assessment: None,
            cert_chain_bytes: 0,
        },
        Err(_timeout) => Tls12ProbeOutcome {
            accepted: TriState::UndecidedTimeout,
            cert_horizon: TriState::NotApplicable,
            x509_assessment: None,
            cert_chain_bytes: 0,
        },
    }
}

/// Verifies whether the origin still accepts classical TLS 1.2 protocol downgrades.
pub async fn probe_tls12_downgrade_accepted(
    target_addr: SocketAddr,
    domain: &ValidatedDomain,
) -> TriState<bool> {
    probe_tls12_with_cert_fallback(target_addr, domain)
        .await
        .accepted
}

/// Suppresses spurious TCP PMTUD blackhole flags when the same IP family's unfragmented `DF=1`
/// `1,200 B` 2-datagram UDP QUIC leg already negotiated a TCVN-approved `ML-KEM` group.
#[inline]
const fn reconcile_tcp_pmtud_with_same_family_quic(
    tcp_pmtud_bh: bool,
    same_family_quic: TriState<NegotiatedKemLeg>,
) -> bool {
    if !tcp_pmtud_bh {
        return false;
    }
    /*
    match same_family_quic {
        TriState::Verified(leg) if leg.standing.is_tcvn_approved() => false,
        _ => true,
    }
    */
    // Use `matches!` macro directly
    !matches!(same_family_quic, TriState::Verified(leg) if leg.standing.is_tcvn_approved())
}

/// Executes the full Dual-Stack (IPv6 + IPv4) x (TCP + QUIC) TCVN ML-KEM & X.509 hygiene check
/// concurrently against Gate-1 SSRF-vetted SocketAddrs.
pub async fn audit_dual_stack_pqc(
    pinned_v6: Option<SocketAddr>,
    pinned_v4: Option<SocketAddr>,
    https_rr_advertises_h3: bool,
    domain: &ValidatedDomain,
) -> DualStackPqcMatrix {
    let hrr_primary = pinned_v6.or(pinned_v4);
    let hrr_fallback = if pinned_v6.is_some() { pinned_v4 } else { None };
    // Stripe TLS 1.2 probe onto IPv4 first on Dual-Stack hosts so `pinned_v6` never receives
    // 3 simultaneous TCP SYNs in the same millisecond; stagger 15ms on IPv6-only origins.
    let tls12_primary = pinned_v4.or(pinned_v6);
    let tls12_fallback = if pinned_v4.is_some() { pinned_v6 } else { None };
    let stagger_single_v6 = pinned_v4.is_none() && pinned_v6.is_some();

    let (v6_tcp, v6_quic, v4_tcp, v4_quic, insists_on_pq_raw, tls12_out) = tokio::join!(
        async {
            match pinned_v6 {
                Some(addr) => Some(probe_tcp_tls13_leg(addr, domain).await),
                None => None,
            }
        },
        async {
            match pinned_v6 {
                Some(addr) => Some(probe_quic_pqc_leg(addr, domain).await),
                None => None,
            }
        },
        async {
            match pinned_v4 {
                Some(addr) => Some(probe_tcp_tls13_leg(addr, domain).await),
                None => None,
            }
        },
        async {
            match pinned_v4 {
                Some(addr) => Some(probe_quic_pqc_leg(addr, domain).await),
                None => None,
            }
        },
        async {
            match hrr_primary {
                Some(addr) => {
                    let first = probe_stateless_hrr_insists_on_pq(addr, domain).await;
                    match (first, hrr_fallback) {
                        (TriState::UndecidedTimeout, Some(alt)) => {
                            probe_stateless_hrr_insists_on_pq(alt, domain).await
                        }
                        _ => first,
                    }
                }
                None => TriState::NotApplicable,
            }
        },
        async {
            if stagger_single_v6 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            match tls12_primary {
                Some(addr) => {
                    let first = probe_tls12_with_cert_fallback(addr, domain).await;
                    match (first.accepted, tls12_fallback) {
                        (TriState::UndecidedTimeout, Some(alt)) => {
                            Some(probe_tls12_with_cert_fallback(alt, domain).await)
                        }
                        _ => Some(first),
                    }
                }
                None => None,
            }
        }
    );

    let map_quic = |q: Option<QuicPqcProbeOutcome>| -> (TriState<NegotiatedKemLeg>, usize, bool) {
        match q {
            Some(QuicPqcProbeOutcome::Negotiated {
                leg,
                cert_chain_bytes,
            }) => (TriState::Verified(leg), cert_chain_bytes, false),
            Some(QuicPqcProbeOutcome::PqcPmtudBlackhole) => (TriState::UndecidedTimeout, 0, true),
            Some(QuicPqcProbeOutcome::Unreachable) | None => (TriState::NotApplicable, 0, false),
        }
    };

    let (ipv6_quic, v6_q_bytes, v6_q_bh) = map_quic(v6_quic);
    let (ipv4_quic, v4_q_bytes, v4_q_bh) = map_quic(v4_quic);

    let cert_horizon = v6_tcp
        .as_ref()
        .and_then(|t| t.cert_horizon.verified_opt())
        .or_else(|| v4_tcp.as_ref().and_then(|t| t.cert_horizon.verified_opt()))
        .or_else(|| {
            tls12_out
                .as_ref()
                .and_then(|t| t.cert_horizon.verified_opt())
        })
        .map_or(TriState::NotApplicable, TriState::Verified);

    let x509_assessment = v6_tcp
        .as_ref()
        .and_then(|t| t.x509_assessment.clone())
        .or_else(|| v4_tcp.as_ref().and_then(|t| t.x509_assessment.clone()))
        .or_else(|| tls12_out.as_ref().and_then(|t| t.x509_assessment.clone()));

    let cert_chain_bytes = [
        v6_tcp.as_ref().map_or(0, |t| t.cert_chain_bytes),
        v4_tcp.as_ref().map_or(0, |t| t.cert_chain_bytes),
        tls12_out.as_ref().map_or(0, |t| t.cert_chain_bytes),
        v6_q_bytes,
        v4_q_bytes,
    ]
    .into_iter()
    .max()
    .unwrap_or(0);

    let v6_tcp_bh = reconcile_tcp_pmtud_with_same_family_quic(
        v6_tcp.as_ref().is_some_and(|t| t.pmtud_blackhole),
        ipv6_quic,
    );
    let v4_tcp_bh = reconcile_tcp_pmtud_with_same_family_quic(
        v4_tcp.as_ref().is_some_and(|t| t.pmtud_blackhole),
        ipv4_quic,
    );
    let pmtud_bh = v6_tcp_bh || v4_tcp_bh || v6_q_bh || v4_q_bh;

    let ipv6_tcp_leg = v6_tcp.map_or(TriState::NotApplicable, |t| t.leg);
    let ipv4_tcp_leg = v4_tcp.map_or(TriState::NotApplicable, |t| t.leg);
    let tls12_accepted = tls12_out.map_or(TriState::NotApplicable, |t| t.accepted);

    let any_tls13_verified = ipv6_tcp_leg.verified_opt().is_some()
        || ipv6_quic.verified_opt().is_some()
        || ipv4_tcp_leg.verified_opt().is_some()
        || ipv4_quic.verified_opt().is_some();

    // Legacy TLS 1.2-only stacks that silently drop TLS-1.3-only ClientHellos (`adcvietnam.net`)
    // lack TLS 1.3 HRR altogether; normalize `UndecidedTimeout` to `NotApplicable` for parity.
    let insists_on_pq = if !any_tls13_verified
        && !pmtud_bh
        && tls12_accepted == TriState::Verified(true)
        && insists_on_pq_raw == TriState::UndecidedTimeout
    {
        TriState::NotApplicable
    } else {
        insists_on_pq_raw
    };

    DualStackPqcMatrix {
        ipv6_tcp: ipv6_tcp_leg,
        ipv6_quic,
        ipv4_tcp: ipv4_tcp_leg,
        ipv4_quic,
        insists_on_pq,
        tls12_downgrade_accepted: tls12_accepted,
        cert_horizon,
        cert_chain_bytes,
        https_rr_advertises_h3,
        pqc_pmtud_blackhole_detected: pmtud_bh,
        rfc8879_cert_compression: TriState::NotApplicable,
        x509_assessment,
        mx_status: None,
        audited_profile: None,
        evaluated_policy: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_tls_connectors_build_cleanly() {
        assert!(tls13_pq_connector().is_some());
        assert!(tls13_classical_connector().is_some());
        assert!(tls12_only_connector().is_some());
    }

    #[test]
    fn stateless_hrr_client_hello_frames_rfc8879_and_tcvn_mlkem_groups() {
        let hello = build_empty_keyshare_hrr_client_hello("new.ap.vn")
            .expect("valid host must build ClientHello");
        assert_eq!(&hello[0..3], &[0x16, 0x03, 0x01]);
        assert_eq!(hello[5], 0x01); // HandshakeType::ClientHello
        let rec_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(hello.len(), 5 + rec_len);
        // Rejects oversized or empty hostnames cleanly
        assert!(build_empty_keyshare_hrr_client_hello("").is_none());
        assert!(build_empty_keyshare_hrr_client_hello(&"a".repeat(254)).is_none());
    }

    #[tokio::test]
    async fn hrr_record_reader_reassembles_split_tcp_chunks_and_flags_empty_eof() {
        struct ChunkedReader<'a> {
            chunks: &'a [&'a [u8]],
            idx: usize,
        }
        impl AsyncRead for ChunkedReader<'_> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.idx < self.chunks.len() {
                    let c = self.chunks[self.idx];
                    self.idx += 1;
                    buf.put_slice(c);
                }
                std::task::Poll::Ready(Ok(()))
            }
        }

        let mut buf = [0u8; 512];
        let mut empty = ChunkedReader {
            chunks: &[],
            idx: 0,
        };
        assert_eq!(read_first_tls_record(&mut empty, &mut buf).await, None);

        // 5-byte TLS record header split across 2 TCP reads + 7-byte payload
        let chunks: &[&[u8]] = &[&[0x16, 0x03], &[0x03, 0x00, 0x07], &[1, 2, 3, 4, 5, 6, 7]];
        let mut split = ChunkedReader { chunks, idx: 0 };
        assert_eq!(read_first_tls_record(&mut split, &mut buf).await, Some(12));
    }

    #[test]
    fn same_family_verified_tcvn_quic_suppresses_spurious_tcp_pmtud_blackhole() {
        let tcvn_quic = TriState::Verified(NegotiatedKemLeg::from_codepoint(0x11EC));
        let classical_quic = TriState::Verified(NegotiatedKemLeg::from_codepoint(0x001D));

        assert!(!reconcile_tcp_pmtud_with_same_family_quic(true, tcvn_quic));
        assert!(reconcile_tcp_pmtud_with_same_family_quic(
            true,
            classical_quic
        ));
        assert!(reconcile_tcp_pmtud_with_same_family_quic(
            true,
            TriState::NotApplicable
        ));
    }
}
