// src/domain/repository.rs

use std::future::Future;
use std::pin::Pin;

use crate::domain::dossier::AuditDossier;

/// Domain-level persistence errors (completely decoupled from `sqlx`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepositoryError {
    #[error("storage backend unavailable: {0}")]
    BackendUnavailable(String),
    #[error("audit dossier not found for domain: {0}")]
    NotFound(String),
}

/// Object-safe boxed future tied to the caller's borrow lifetime `'a`.
pub type RepoFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, RepositoryError>> + Send + 'a>>;

/// Pure-Rust Repository Trait enforcing Hexagonal Architecture.
/// Explicit `'a` lifetimes allow callers to borrow `&AuditDossier` and `&str`
/// across `.await` boundaries without forcing clones at the call site.
pub trait AuditDossierRepository: Send + Sync {
    fn save_dossier<'a>(&'a self, dossier: &'a AuditDossier) -> RepoFuture<'a, ()>;

    fn find_latest_by_domain<'a>(&'a self, domain: &'a str)
        -> RepoFuture<'a, Option<AuditDossier>>;

    fn list_recent<'a>(&'a self, limit: usize) -> RepoFuture<'a, Vec<AuditDossier>>;
}

#[cfg(test)]
pub mod mock {
    use std::sync::{Arc, RwLock};

    use super::*;

    /// Thread-safe in-memory repository compiled only in test builds.
    #[derive(Debug, Default, Clone)]
    pub struct MockAuditRepository {
        records: Arc<RwLock<Vec<AuditDossier>>>,
        fail_writes: Arc<RwLock<bool>>,
    }

    impl MockAuditRepository {
        pub fn new() -> Self {
            Self::default()
        }

        /// Injects a simulated database outage to test graceful degradation.
        pub fn set_fail_writes(&self, should_fail: bool) {
            if let Ok(mut flag) = self.fail_writes.write() {
                *flag = should_fail;
            }
        }

        pub fn len(&self) -> usize {
            self.records.read().map(|r| r.len()).unwrap_or(0)
        }

        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }
    }

    impl AuditDossierRepository for MockAuditRepository {
        fn save_dossier<'a>(&'a self, dossier: &'a AuditDossier) -> RepoFuture<'a, ()> {
            Box::pin(async move {
                let should_fail = self.fail_writes.read().map(|f| *f).unwrap_or(false);
                if should_fail {
                    return Err(RepositoryError::BackendUnavailable(
                        "simulated mock write failure".to_string(),
                    ));
                }
                let mut guard = self
                    .records
                    .write()
                    .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;
                guard.push(dossier.clone());
                Ok(())
            })
        }

        fn find_latest_by_domain<'a>(
            &'a self,
            domain: &'a str,
        ) -> RepoFuture<'a, Option<AuditDossier>> {
            Box::pin(async move {
                let guard = self
                    .records
                    .read()
                    .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;
                let found = guard.iter().rev().find(|d| d.domain == domain).cloned();
                Ok(found)
            })
        }

        fn list_recent<'a>(&'a self, limit: usize) -> RepoFuture<'a, Vec<AuditDossier>> {
            Box::pin(async move {
                let guard = self
                    .records
                    .read()
                    .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;
                let items = guard.iter().rev().take(limit).cloned().collect();
                Ok(items)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::MockAuditRepository;
    use super::*;
    use crate::domain::dossier::TriggerSource;

    fn sample_dossier(domain: &str, penalty: Option<u64>) -> AuditDossier {
        AuditDossier {
            domain: domain.to_string(),
            resolved_ipv4: None,
            resolved_ipv6: None,
            web_ipv6_ready: true,
            web_ipv6_reachable: penalty.is_none(),
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            fallback_penalty_ms: penalty,
            hev3_verdict: None,
            vulnerability_status: "Test Status".to_string(),
            rolling_metrics: None,
            trigger_source: TriggerSource::OnDemand,
            probe_rtt_ms: None,
            route_locality: None,
            pqc_matrix: None,
        }
    }

    #[tokio::test]
    async fn mock_repo_roundtrip_and_latest_lookup() {
        let repo = MockAuditRepository::new();
        let d1 = sample_dossier("viettel.vn", Some(250));
        let d2 = sample_dossier("viettel.vn", None);

        repo.save_dossier(&d1).await.unwrap();
        repo.save_dossier(&d2).await.unwrap();

        assert_eq!(repo.len(), 2);
        let latest = repo
            .find_latest_by_domain("viettel.vn")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.fallback_penalty_ms, None);
    }

    #[tokio::test]
    async fn mock_repo_simulates_backend_failure() {
        let repo = MockAuditRepository::new();
        repo.set_fail_writes(true);

        let err = repo
            .save_dossier(&sample_dossier("vcb.com.vn", Some(300)))
            .await
            .unwrap_err();
        assert!(matches!(err, RepositoryError::BackendUnavailable(_)));
        assert!(repo.is_empty());
    }
}
