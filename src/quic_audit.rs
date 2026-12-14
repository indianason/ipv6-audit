// src/quic_audit.rs

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use quinn::{ClientConfig, Connection, Endpoint, IdleTimeout, TransportConfig, VarInt};
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::{info, instrument};

use crate::domain::errors::AuditError;
use crate::domain::primitives::ValidatedDomain;

/*
/// [JON]: Built EXACTLY ONCE per process at application startup and shared across all QUIC socket stripes.
/// Attaches a 65ms `initial_rtt` (`195ms` Initial PTO per RFC 9002 §6.2.4) so a single dropped local
/// Wi-Fi/ONT UDP packet retransmits before Safari (250ms) and Chrome (300ms) HEv3 timers expire.
fn shared_h3_quic_client_config() -> Result<ClientConfig, AuditError> {
*/

/// [JON]: Built EXACTLY ONCE per process at application startup and shared across all QUIC socket stripes.
/// Attaches an 85ms `initial_rtt` (`255ms` Initial PTO per RFC 9002 §6.2.4) to prevent spurious PTO
/// bursts on 180–250ms regional 2-RTT post-quantum handshakes while beating Chrome's 300ms HEv3 gate.
fn shared_h3_quic_client_config() -> Result<ClientConfig, AuditError> {
    static CONFIG: OnceLock<Result<ClientConfig, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

            let mut root_store = rustls::RootCertStore::empty();
            let cert_result = rustls_native_certs::load_native_certs();
            let cert_errors = cert_result.errors;
            if !cert_errors.is_empty() {
                tracing::warn!(
                    error_count = cert_errors.len(),
                    "Ignored unreadable entries in OS certificate store"
                );
            }
            for cert in cert_result.certs {
                let _ = root_store.add(cert);
            }
            if root_store.is_empty() {
                return Err(format!(
                    "OS root certificate store is empty (errors: {cert_errors:?})"
                ));
            }

            let mut tls_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            tls_config.alpn_protocols = vec![b"h3".to_vec()];

            let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
                .map_err(|e| e.to_string())?;

            let mut transport = TransportConfig::default();
            // transport.initial_rtt(Duration::from_millis(65));
            transport.initial_rtt(Duration::from_millis(85)); // Increased from 65.

            let idle_timeout = IdleTimeout::try_from(Duration::from_secs(5))
                .map_err(|e| format!("invalid QUIC 5s idle timeout: {e}"))?;
            transport.max_idle_timeout(Some(idle_timeout));
            transport.keep_alive_interval(None);

            let mut client_config = ClientConfig::new(Arc::new(quic_crypto));
            client_config.transport_config(Arc::new(transport));

            Ok(client_config)
        })
        .clone()
        .map_err(AuditError::NetworkConfigurationError)
}

/// Single shared IPv6 QUIC endpoint (kept backward-compatible for single-target & web state).
pub fn build_shared_ipv6_quic_endpoint() -> Result<Endpoint, AuditError> {
    let client_config = shared_h3_quic_client_config()?;
    // Strict IPv6 Binding
    let bind_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    // Map the IO error strictly to our domain error
    let mut endpoint = Endpoint::client(bind_addr)
        .map_err(|e| AuditError::NetworkConfigurationError(e.to_string()))?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

/// Striped pool of IPv6 UDP sockets sharing one `ClientConfig` so concurrent handshakes
/// never overflow a single OS `SO_RCVBUF` queue.
#[derive(Debug)]
pub struct QuicEndpointPool {
    endpoints: Vec<Arc<Endpoint>>,
    cursor: AtomicUsize,
}

impl QuicEndpointPool {
    pub fn new(stripes: usize) -> Result<Self, AuditError> {
        let count = stripes.max(1);
        let client_config = shared_h3_quic_client_config()?;
        let bind_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        let mut endpoints = Vec::with_capacity(count);

        for _ in 0..count {
            let mut ep = Endpoint::client(bind_addr)
                .map_err(|e| AuditError::NetworkConfigurationError(e.to_string()))?;
            ep.set_default_client_config(client_config.clone());
            endpoints.push(Arc::new(ep));
        }

        Ok(Self {
            endpoints,
            cursor: AtomicUsize::new(0),
        })
    }

    pub fn stripe_count(&self) -> usize {
        self.endpoints.len()
    }

    pub fn next_endpoint(&self) -> Arc<Endpoint> {
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % self.endpoints.len();
        self.endpoints[idx].clone()
    }
}

/// Executes an IPv6 UDP/443 HTTP/3 handshake with verified TLS SNI and closes cleanly.
/// [LUCA]: Strictly requires a `ValidatedDomain` - impossible to pass dirty data.
#[instrument(skip(endpoint), fields(target_ip = %target_addr.ip(), domain = %domain.as_str()))]
pub async fn execute_quic_audit(
    endpoint: &Endpoint,
    target_addr: SocketAddr,
    domain: &ValidatedDomain,
) -> Result<Connection, AuditError> {
    info!("Firing UDP/QUIC HTTP/3 probe...");

    // Initiate the connection. Map Quinn errors to our domain errors.
    let connecting = endpoint
        .connect(target_addr, domain.as_str())
        .map_err(|e| AuditError::QuicConnectionFailed(e.to_string()))?;

    let connection = connecting
        .await
        .map_err(|e| AuditError::QuicConnectionFailed(e.to_string()))?;

    info!("QUIC Handshake successful! UDP Port 443 is routing HTTP/3 correctly.");

    // Immediately release remote & local endpoint slab state during high-concurrency scans
    connection.close(VarInt::from_u32(0), b"ipv6_audit_ok");
    Ok(connection)
}

/// Caps concurrent in-flight UDP/443 post-quantum (`X25519MLKEM768` 2-datagram) handshakes at 6
/// so `--concurrency 16` bulk CLI scans never overflow residential GPON/Wi-Fi UDP uplink queues.
/// Acquired BEFORE HEv3 timers start so wire-RTT measurements remain 100% undistorted.
pub async fn acquire_quic_handshake_permit() -> SemaphorePermit<'static> {
    static QUIC_BULKHEAD: OnceLock<Semaphore> = OnceLock::new();
    QUIC_BULKHEAD
        .get_or_init(|| Semaphore::new(6))
        .acquire()
        .await
        .expect("static QUIC_BULKHEAD semaphore is never closed")
}

/// Runs a confirmative UDP/443 HTTP/3 probe on a fresh ephemeral `[::]:0` UDP socket, avoiding
/// any wedged NAT/conntrack 5-tuple from a cancelled HEv3 race attempt while reusing the cached
/// `OnceLock` TLS/transport `ClientConfig`.
#[instrument(fields(target_ip = %target_addr.ip(), domain = %domain.as_str()))]
pub async fn execute_fresh_socket_quic_audit(
    target_addr: SocketAddr,
    domain: &ValidatedDomain,
) -> Result<Connection, AuditError> {
    let endpoint = build_shared_ipv6_quic_endpoint()?;
    let result = execute_quic_audit(&endpoint, target_addr, domain).await;
    endpoint.close(VarInt::from_u32(0), b"confirm_done");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_quic_client_config_builds_with_tuned_transport() {
        assert!(shared_h3_quic_client_config().is_ok());
    }

    #[tokio::test]
    async fn quic_endpoint_pool_stripes_round_robin_deterministically() {
        let Ok(pool) = QuicEndpointPool::new(4) else {
            // Skip gracefully on IPv4-only CI containers lacking `[::]:0` bind support
            return;
        };
        assert_eq!(pool.stripe_count(), 4);

        let e0 = pool.next_endpoint();
        let e1 = pool.next_endpoint();
        let e2 = pool.next_endpoint();
        let e3 = pool.next_endpoint();
        let e4 = pool.next_endpoint();

        assert!(!Arc::ptr_eq(&e0, &e1));
        assert!(!Arc::ptr_eq(&e1, &e2));
        assert!(!Arc::ptr_eq(&e2, &e3));
        assert!(Arc::ptr_eq(&e0, &e4));
    }

    #[test]
    fn pq_aws_lc_rs_provider_prioritizes_x25519_mlkem768() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let first_group = provider
            .kx_groups
            .first()
            .expect("aws-lc-rs provider must expose key exchange groups")
            .name();
        assert_eq!(first_group, rustls::NamedGroup::X25519MLKEM768);
    }
}
