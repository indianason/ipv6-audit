// src/infra/memory_repository.rs

use std::collections::VecDeque;
use std::sync::{Arc, RwLock};

use crate::domain::{
    repository::RepoFuture, AuditDossier, AuditDossierRepository, RepositoryError,
};

const DEFAULT_MAX_RECORDS: usize = 1_000;

/// Bounded in-memory fallback repository used when `DATABASE_URL` is not configured.
#[derive(Debug, Clone)]
pub struct MemoryAuditRepository {
    records: Arc<RwLock<VecDeque<AuditDossier>>>,
    max_records: usize,
}

impl Default for MemoryAuditRepository {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_RECORDS)
    }
}

impl MemoryAuditRepository {
    pub fn with_capacity(max_records: usize) -> Self {
        Self {
            records: Arc::new(RwLock::new(VecDeque::with_capacity(max_records.min(256)))),
            max_records: max_records.max(1),
        }
    }
}

impl AuditDossierRepository for MemoryAuditRepository {
    fn save_dossier<'a>(&'a self, dossier: &'a AuditDossier) -> RepoFuture<'a, ()> {
        Box::pin(async move {
            let mut guard = self
                .records
                .write()
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;
            if guard.len() >= self.max_records {
                guard.pop_front();
            }
            guard.push_back(dossier.clone());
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
            Ok(guard.iter().rev().find(|d| d.domain == domain).cloned())
        })
    }

    fn list_recent<'a>(&'a self, limit: usize) -> RepoFuture<'a, Vec<AuditDossier>> {
        Box::pin(async move {
            let guard = self
                .records
                .read()
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;
            Ok(guard.iter().rev().take(limit).cloned().collect())
        })
    }
}
