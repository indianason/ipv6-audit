// src/web/state.rs

use std::sync::Arc;

use hickory_resolver::TokioResolver;
use quinn::Endpoint;

use crate::domain::AuditDossierRepository;
use crate::quic_audit::QuicEndpointPool;

#[derive(Clone)]
pub struct AppState {
    pub repo: Arc<dyn AuditDossierRepository>,
    pub http_client: reqwest::Client,
    pub resolver: TokioResolver,
    pub quic_pool: Option<Arc<QuicEndpointPool>>,
    pub visitor_sink: crate::infra::VisitorTelemetrySink,
}

impl AppState {
    pub fn new(
        repo: Arc<dyn AuditDossierRepository>,
        http_client: reqwest::Client,
        resolver: TokioResolver,
        quic_pool: Option<Arc<QuicEndpointPool>>,
    ) -> Self {
        Self {
            repo,
            http_client,
            resolver,
            quic_pool,
            visitor_sink: crate::infra::VisitorTelemetrySink::new_in_memory(),
        }
    }

    // A 'visitor_sink' builder helper
    pub fn with_visitor_sink(mut self, visitor_sink: crate::infra::VisitorTelemetrySink) -> Self {
        self.visitor_sink = visitor_sink;
        self
    }

    /// Claims the next `[::]:0` UDP socket stripe via lock-free round-robin.
    pub fn next_quic_endpoint(&self) -> Option<Arc<Endpoint>> {
        self.quic_pool.as_ref().map(|pool| pool.next_endpoint())
    }

    /// Lightweight offline constructor for Tier-1 in-memory router tests (`quic_pool: None`).
    #[cfg(test)]
    pub fn new_for_test(repo: Arc<dyn AuditDossierRepository>) -> Self {
        let http_client =
            crate::domain::primitives::build_ipv6_http_client(std::time::Duration::from_secs(5))
                .expect("test ipv6 http client");
        let resolver = crate::domain::primitives::shared_public_anycast_resolver()
            .expect("test anycast resolver")
            .clone();
        Self {
            repo,
            http_client,
            resolver,
            quic_pool: None,
            visitor_sink: crate::infra::VisitorTelemetrySink::new_in_memory(),
        }
    }

    /// Live-network test constructor with a 2-stripe IPv6 QUIC pool for `#[ignore]` E2E tests.
    #[cfg(test)]
    pub fn new_for_live_test(repo: Arc<dyn AuditDossierRepository>) -> Self {
        let mut state = Self::new_for_test(repo);
        state.quic_pool = QuicEndpointPool::new(2).ok().map(Arc::new);
        state
    }
}
