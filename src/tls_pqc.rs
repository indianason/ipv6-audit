// src/tls_pqc.rs

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::domain::pqc::{
    classify_leaf_cert_der, parse_hrr_selected_group, CertQuantumHorizon, DualStackPqcMatrix,
    HrrParseOutcome, NegotiatedKemLeg, TcvnKemStanding, TriState,
};
use crate::domain::primitives::ValidatedDomain;
use crate::quic_audit::{
    browser_accurate_aws_lc_provider, probe_quic_pqc_leg, QuicPqcProbeOutcome,
};

#[derive(Debug, Clone, Copy)]
struct TcpTls13Outcome {
    leg: TriState<NegotiatedKemLeg>,
    cert_horizon: TriState<CertQuantumHorizon>,
    cert_chain_bytes: usize,
    pmtud_blackhole: bool,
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
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(TlsConnector::from(Arc::new(cfg)))
    })
    .clone()
}

fn tls12_only_connector() -> Option<TlsConnector> {
    static CONN: OnceLock<Option<TlsConnector>> = OnceLock::new();
    CONN.get_or_init(|| {
        let roots = load_roots().ok()?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(TlsConnector::from(Arc::new(cfg)))
    })
    .clone()
}

async fn probe_tcp_tls13_leg(target_addr: SocketAddr, domain: &ValidatedDomain) -> TcpTls13Outcome {
    let (Some(connector), Ok(sni)) = (
        tls13_pq_connector(),
        ServerName::try_from(domain.as_str().to_owned()),
    ) else {
        return TcpTls13Outcome {
            leg: TriState::NotApplicable,
            cert_horizon: TriState::NotApplicable,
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
            cert_chain_bytes: 0,
            pmtud_blackhole: false,
        };
    };
    let _ = tcp.set_nodelay(true);

    match tokio::time::timeout(
        Duration::from_millis(1800),
        connector.connect(sni.clone(), tcp),
    )
    .await
    {
        Ok(Ok(mut tls_stream)) => {
            let (_, conn) = tls_stream.get_ref();
            let leg = conn
                .negotiated_key_exchange_group()
                .map(|kx| {
                    TriState::Verified(NegotiatedKemLeg::from_codepoint(u16::from(kx.name())))
                })
                .unwrap_or(TriState::NotApplicable);

            let (cert_horizon, cert_chain_bytes) =
                conn.peer_certificates()
                    .map_or((TriState::NotApplicable, 0), |certs| {
                        let bytes = certs.iter().map(|c| c.as_ref().len()).sum();
                        let horizon = certs
                            .first()
                            .and_then(|leaf| classify_leaf_cert_der(leaf.as_ref()))
                            .map_or(TriState::NotApplicable, TriState::Verified);
                        (horizon, bytes)
                    });
            let _ = tls_stream.shutdown().await;
            TcpTls13Outcome {
                leg,
                cert_horizon,
                cert_chain_bytes,
                pmtud_blackhole: false,
            }
        }
        Err(_tls_timeout) => {
            // TCP 3-way SYN-ACK succeeded, yet 2-segment X25519MLKEM768 ClientHello stalled:
            // run 1 confirmative 1-segment classical X25519 probe to isolate PQC PMTUD blackholes.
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
                        classical.connect(sni, tcp2),
                    )
                    .await
                    {
                        let _ = s2.shutdown().await;
                        return TcpTls13Outcome {
                            leg: TriState::UndecidedTimeout,
                            cert_horizon: TriState::NotApplicable,
                            cert_chain_bytes: 0,
                            pmtud_blackhole: true,
                        };
                    }
                }
            }
            TcpTls13Outcome {
                leg: TriState::UndecidedTimeout,
                cert_horizon: TriState::NotApplicable,
                cert_chain_bytes: 0,
                pmtud_blackhole: false,
            }
        }
        Ok(Err(_tls_alert)) => TcpTls13Outcome {
            leg: TriState::NotApplicable,
            cert_horizon: TriState::NotApplicable,
            cert_chain_bytes: 0,
            pmtud_blackhole: false,
        },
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

    let mut exts = Vec::with_capacity(128);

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
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1400), tcp.read(&mut buf)).await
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

/// Verifies whether the origin still accepts classical TLS 1.2 protocol downgrades.
pub async fn probe_tls12_downgrade_accepted(
    target_addr: SocketAddr,
    domain: &ValidatedDomain,
) -> TriState<bool> {
    let (Some(connector), Ok(sni)) = (
        tls12_only_connector(),
        ServerName::try_from(domain.as_str().to_owned()),
    ) else {
        return TriState::NotApplicable;
    };
    let Ok(Ok(tcp)) =
        tokio::time::timeout(Duration::from_millis(1400), TcpStream::connect(target_addr)).await
    else {
        return TriState::UndecidedTimeout;
    };
    let _ = tcp.set_nodelay(true);
    match tokio::time::timeout(Duration::from_millis(1500), connector.connect(sni, tcp)).await {
        Ok(Ok(mut stream)) => {
            let _ = stream.shutdown().await;
            TriState::Verified(true)
        }
        Ok(Err(_rejected)) => TriState::Verified(false),
        Err(_timeout) => TriState::UndecidedTimeout,
    }
}

/// Executes the full Dual-Stack (IPv6 + IPv4) x (TCP + QUIC) TCVN ML-KEM & hygiene check
/// concurrently against Gate-1 SSRF-vetted SocketAddrs.
pub async fn audit_dual_stack_pqc(
    pinned_v6: Option<SocketAddr>,
    pinned_v4: Option<SocketAddr>,
    https_rr_advertises_h3: bool,
    domain: &ValidatedDomain,
) -> DualStackPqcMatrix {
    let policy_addr = pinned_v6.or(pinned_v4);

    let (v6_tcp, v6_quic, v4_tcp, v4_quic, insists_on_pq, tls12_downgrade) = tokio::join!(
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
            match policy_addr {
                Some(addr) => probe_stateless_hrr_insists_on_pq(addr, domain).await,
                None => TriState::NotApplicable,
            }
        },
        async {
            match policy_addr {
                Some(addr) => probe_tls12_downgrade_accepted(addr, domain).await,
                None => TriState::NotApplicable,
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
        .and_then(|t| t.cert_horizon.verified_opt())
        .or_else(|| v4_tcp.and_then(|t| t.cert_horizon.verified_opt()))
        .map_or(TriState::NotApplicable, TriState::Verified);

    let cert_chain_bytes = [
        v6_tcp.map_or(0, |t| t.cert_chain_bytes),
        v4_tcp.map_or(0, |t| t.cert_chain_bytes),
        v6_q_bytes,
        v4_q_bytes,
    ]
    .into_iter()
    .max()
    .unwrap_or(0);

    let pmtud_bh = v6_tcp.is_some_and(|t| t.pmtud_blackhole)
        || v4_tcp.is_some_and(|t| t.pmtud_blackhole)
        || v6_q_bh
        || v4_q_bh;

    DualStackPqcMatrix {
        ipv6_tcp: v6_tcp.map_or(TriState::NotApplicable, |t| t.leg),
        ipv6_quic,
        ipv4_tcp: v4_tcp.map_or(TriState::NotApplicable, |t| t.leg),
        ipv4_quic,
        insists_on_pq,
        tls12_downgrade_accepted: tls12_downgrade,
        cert_horizon,
        cert_chain_bytes,
        https_rr_advertises_h3,
        pqc_pmtud_blackhole_detected: pmtud_bh,
    }
}
