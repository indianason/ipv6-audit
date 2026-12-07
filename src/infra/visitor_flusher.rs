// src/infra/visitor_flusher.rs

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::domain::{
    visitor::{VisitorStatsSummary, VisitorTelemetryEvent, VisitorTelemetryRepository},
    RepositoryError,
};
use crate::infra::MemoryVisitorRepository;

const DEFAULT_CHANNEL_CAPACITY: usize = 1_024;
const FLUSH_BATCH_SIZE: usize = 64;
const FLUSH_INTERVAL: Duration = Duration::from_millis(500);

enum FlusherCommand {
    Record(Box<VisitorTelemetryEvent>),
    Flush(oneshot::Sender<()>),
}

/// Lock-free, cloneable handle placed inside `AppState`.
/// Enqueues visitor telemetry via `try_send` (`< 1 µs`, never blocks HTTP handlers).
#[derive(Debug, Clone)]
pub struct VisitorTelemetrySink {
    repo: Arc<dyn VisitorTelemetryRepository>,
    tx: Option<mpsc::Sender<FlusherCommand>>,
    dropped_events: Arc<AtomicU64>,
    admin_token: Option<Arc<str>>,
}

impl Default for VisitorTelemetrySink {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl VisitorTelemetrySink {
    pub fn new_in_memory() -> Self {
        Self::from_env_with_repo(Arc::new(MemoryVisitorRepository::default()))
    }

    /// Reads optional `ADMIN_API_TOKEN` and `VISITOR_QUEUE_CAPACITY` once at startup.
    pub fn from_env_with_repo(repo: Arc<dyn VisitorTelemetryRepository>) -> Self {
        let token = std::env::var("ADMIN_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let capacity = std::env::var("VISITOR_QUEUE_CAPACITY")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_CHANNEL_CAPACITY);
        Self::with_config(repo, capacity, token)
    }

    pub fn with_config(
        repo: Arc<dyn VisitorTelemetryRepository>,
        queue_capacity: usize,
        admin_token: Option<String>,
    ) -> Self {
        let cap = queue_capacity.max(16);
        let dropped_events = Arc::new(AtomicU64::new(0));
        let token_arc = admin_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(Arc::<str>::from);

        let tx = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let (tx, rx) = mpsc::channel(cap);
            let repo_bg = Arc::clone(&repo);
            handle.spawn(run_background_flusher(repo_bg, rx));
            Some(tx)
        } else {
            None
        };

        Self {
            repo,
            tx,
            dropped_events,
            admin_token: token_arc,
        }
    }

    /// Non-blocking hot-path enqueue (`O(1)`). Drops excess telemetry rather than stalling HTTP workers.
    pub fn try_record(&self, event: VisitorTelemetryEvent) -> bool {
        let Some(tx) = &self.tx else {
            return false;
        };

        match tx.try_send(FlusherCommand::Record(Box::new(event))) {
            Ok(()) => true,
            Err(_) => {
                self.dropped_events.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Drains all currently queued `mpsc` events into the repository before returning.
    pub async fn flush(&self) {
        let Some(tx) = &self.tx else {
            return;
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        if tx.send(FlusherCommand::Flush(ack_tx)).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_millis(750), ack_rx).await;
        }
    }

    /// Flushes any pending micro-batch and returns the live `VisitorStatsSummary`.
    pub async fn summarize(
        &self,
        recent_limit: usize,
    ) -> Result<VisitorStatsSummary, RepositoryError> {
        self.flush().await;
        let mut summary = self.repo.summarize_recent(recent_limit).await?;
        summary.dropped_queue_events = self.dropped_events.load(Ordering::Relaxed);
        Ok(summary)
    }

    pub fn configured_admin_token(&self) -> Option<&str> {
        self.admin_token.as_deref()
    }
}

/*
/// Constant-time token comparison immune to byte-by-byte timing side-channels.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = ab.len() ^ bb.len();
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= usize::from(x ^ y);
    }
    diff == 0
}
*/

/// Constant-time token comparison (`expected` = server token, `provided` = client header).
pub fn constant_time_str_eq(expected: &str, provided: &str) -> bool {
    let eb = expected.as_bytes();
    let pb = provided.as_bytes();
    let mut diff = eb.len() ^ pb.len();
    for (idx, &x) in eb.iter().enumerate() {
        let y = pb.get(idx).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

async fn flush_buffer(
    repo: &Arc<dyn VisitorTelemetryRepository>,
    buf: &mut Vec<VisitorTelemetryEvent>,
) {
    if buf.is_empty() {
        return;
    }
    if let Err(err) = repo.record_batch(buf).await {
        tracing::warn!(
            error = %err,
            dropped_batch = buf.len(),
            "failed to flush anonymized visitor telemetry batch"
        );
    }
    buf.clear();
}

async fn run_background_flusher(
    repo: Arc<dyn VisitorTelemetryRepository>,
    mut rx: mpsc::Receiver<FlusherCommand>,
) {
    let mut buf: Vec<VisitorTelemetryEvent> = Vec::with_capacity(FLUSH_BATCH_SIZE);
    let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe_cmd = rx.recv() => {
                match maybe_cmd {
                    Some(FlusherCommand::Record(ev)) => {
                        buf.push(*ev);
                        if buf.len() >= FLUSH_BATCH_SIZE {
                            flush_buffer(&repo, &mut buf).await;
                        }
                    }
                    Some(FlusherCommand::Flush(ack)) => {
                        while let Ok(queued) = rx.try_recv() {
                            match queued {
                                FlusherCommand::Record(ev) => buf.push(*ev),
                                FlusherCommand::Flush(other_ack) => {
                                    flush_buffer(&repo, &mut buf).await;
                                    let _ = other_ack.send(());
                                }
                            }
                        }
                        flush_buffer(&repo, &mut buf).await;
                        let _ = ack.send(());
                    }
                    None => {
                        flush_buffer(&repo, &mut buf).await;
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !buf.is_empty() {
                    flush_buffer(&repo, &mut buf).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        visitor::{AnonymizedSubnet, VisitorEventKind, VisitorIpFamily},
        BrowserProfile,
    };

    #[tokio::test]
    async fn mpsc_flusher_batches_events_and_summarizes_deterministically() {
        let repo = Arc::new(MemoryVisitorRepository::with_capacity(100));
        let sink = VisitorTelemetrySink::with_config(repo, 64, Some("secret-token".to_string()));

        let v6_sub =
            AnonymizedSubnet::from_client_ip("2405:4803:fe2b::1".parse().unwrap()).unwrap();
        let v4_sub = AnonymizedSubnet::from_client_ip("42.119.93.202".parse().unwrap()).unwrap();

        assert!(sink.try_record(VisitorTelemetryEvent {
            event_kind: VisitorEventKind::WhoamiProbe,
            ip_family: VisitorIpFamily::Ipv6,
            masked_subnet: v6_sub,
            asn: Some("AS18403".to_string()),
            bgp_prefix: Some("2405:4803:fe20::/43".to_string()),
            country_rir: Some("VN · APNIC".to_string()),
            isp: Some("FPT Telecom Company, VN".to_string()),
            browser_profile: BrowserProfile::Chrome,
            vantage_ipv6_ready: true,
            audited_domain: None,
            edge_pop: "Viettel IDC · HAN".to_string(),
            observed_at_ict: crate::timezone::now_ict_rfc3339_secs(),
        }));

        assert!(sink.try_record(VisitorTelemetryEvent {
            event_kind: VisitorEventKind::DomainAudit,
            ip_family: VisitorIpFamily::Ipv4,
            masked_subnet: v4_sub,
            asn: Some("AS7552".to_string()),
            bgp_prefix: Some("42.112.0.0/13".to_string()),
            country_rir: Some("VN · APNIC".to_string()),
            isp: Some("Viettel Group, VN".to_string()),
            browser_profile: BrowserProfile::Safari,
            vantage_ipv6_ready: false,
            audited_domain: Some("viettel.vn".to_string()),
            edge_pop: "Viettel IDC · HAN".to_string(),
            observed_at_ict: crate::timezone::now_ict_rfc3339_secs(),
        }));

        let stats = sink.summarize(20).await.unwrap();
        assert_eq!(stats.total_events, 2);
        assert_eq!(stats.whoami_events, 1);
        assert_eq!(stats.audit_events, 1);
        assert_eq!(stats.ipv6_events, 1);
        assert_eq!(stats.ipv4_events, 1);
        assert!((stats.ipv6_adoption_pct - 50.0).abs() < f64::EPSILON);
        assert_eq!(stats.unique_masked_subnets, 2);
        assert_eq!(stats.top_audited_domains[0].domain, "viettel.vn");
    }

    #[test]
    fn constant_time_comparison_rejects_mismatched_lengths_and_bytes() {
        assert!(constant_time_str_eq("tvn-secret-2026", "tvn-secret-2026"));
        assert!(!constant_time_str_eq("tvn-secret-2026", "tvn-secret-2027"));
        assert!(!constant_time_str_eq("tvn-secret-2026", "short"));
    }
}
