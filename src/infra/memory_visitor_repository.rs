// src/infra/memory_visitor_repository.rs

use std::collections::VecDeque;
use std::sync::{Arc, RwLock};

use crate::domain::{
    repository::RepoFuture,
    visitor::{
        validate_batch_limit, VisitorStatsSummary, VisitorTelemetryEvent,
        VisitorTelemetryRepository,
    },
    RepositoryError,
};

const DEFAULT_MAX_VISITOR_EVENTS: usize = 5_000;

/// Bounded in-memory ring buffer (`< 1.5 MB` RAM) used when `DATABASE_URL` is not set.
#[derive(Debug, Clone)]
pub struct MemoryVisitorRepository {
    events: Arc<RwLock<VecDeque<VisitorTelemetryEvent>>>,
    max_events: usize,
}

impl Default for MemoryVisitorRepository {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_VISITOR_EVENTS)
    }
}

impl MemoryVisitorRepository {
    pub fn with_capacity(max_events: usize) -> Self {
        let cap = max_events.max(1);
        Self {
            events: Arc::new(RwLock::new(VecDeque::with_capacity(cap.min(512)))),
            max_events: cap,
        }
    }
}

impl VisitorTelemetryRepository for MemoryVisitorRepository {
    fn record_batch<'a>(&'a self, batch: &'a [VisitorTelemetryEvent]) -> RepoFuture<'a, ()> {
        Box::pin(async move {
            validate_batch_limit(batch.len())?;
            if batch.is_empty() {
                return Ok(());
            }
            let mut guard = self
                .events
                .write()
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;

            for ev in batch {
                if guard.len() >= self.max_events {
                    guard.pop_front();
                }
                guard.push_back(ev.clone());
            }
            Ok(())
        })
    }

    fn summarize_recent<'a>(&'a self, recent_limit: usize) -> RepoFuture<'a, VisitorStatsSummary> {
        Box::pin(async move {
            let guard = self
                .events
                .read()
                .map_err(|e| RepositoryError::BackendUnavailable(e.to_string()))?;
            let snapshot: Vec<VisitorTelemetryEvent> = guard.iter().cloned().collect();
            drop(guard);
            Ok(VisitorStatsSummary::from_events(&snapshot, recent_limit))
        })
    }
}
