// src/domain/mod.rs

pub mod dossier;
pub mod errors;
pub mod locality;
pub mod metrics;
pub mod pqc;
pub mod primitives;
pub mod repository;
pub mod target_sanitizer;
pub mod visitor;

pub use dossier::{AuditDossier, BrowserProfile, TriggerSource};
pub use errors::AuditError;
pub use locality::{LegRouteSummary, RouteLocalityKind, RouteLocalityReport};
pub use metrics::RollingWindowMetrics;
pub use pqc::*;
pub use primitives::*;
pub use repository::{AuditDossierRepository, RepositoryError};
pub use target_sanitizer::extract_targets_from_line;
pub use visitor::{
    AnonymizedSubnet, AsnVisitBucket, BrowserProfileBreakdown, DomainAuditBucket, VisitorEventKind,
    VisitorIpFamily, VisitorStatsSummary, VisitorTelemetryEvent, VisitorTelemetryRepository,
};
