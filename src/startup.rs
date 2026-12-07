// src/startup.rs

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use crate::{
    domain::AuditDossierRepository,
    infra::{MemoryAuditRepository, PgAuditRepository, PgVisitorRepository, VisitorTelemetrySink},
    web::{build_router_with_limits, state::AppState, ConcurrencyLimits},
};

fn load_single_dotenv_file(path: &Path) {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return;
    };

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() || std::env::var_os(key).is_some() {
            continue;
        }

        let mut val = raw_val.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        } else if let Some((uncommented, _)) = val.split_once(" #") {
            val = uncommented.trim();
        }

        if !val.is_empty() {
            std::env::set_var(key, val);
        }
    }
}

/// Loads stage `.env.{APP_ENV}` and fallback `.env` on the main thread BEFORE Tokio spawns workers.
/// Real OS / `systemd` `EnvironmentFile=` variables always take precedence and are never overwritten.
pub fn bootstrap_dotenv() {
    if let Ok(stage) = std::env::var("APP_ENV") {
        let stage_clean = stage.trim().to_ascii_lowercase();
        if matches!(
            stage_clean.as_str(),
            "development" | "production" | "staging"
        ) {
            let stage_path = format!(".env.{stage_clean}");
            load_single_dotenv_file(Path::new(&stage_path));
        }
    }
    load_single_dotenv_file(Path::new(".env"));
}

fn env_flag_default_true(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/*
fn validate_production_admin_guard() -> anyhow::Result<()> {
    let is_prod = std::env::var("APP_ENV")
        .map(|s| s.trim().eq_ignore_ascii_case("production"))
        .unwrap_or(false);
    if !is_prod {
        return Ok(());
    }

    let token = std::env::var("ADMIN_API_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    match token {
        None => {
            anyhow::bail!(
                "APP_ENV=production requires a strong ADMIN_API_TOKEN (>= 24 chars, e.g. `openssl rand -hex 32`)"
            );
        }
        Some(tok) if tok.len() < 24 || tok.starts_with("CHANGE_ME") || tok.starts_with("dev-") => {
            anyhow::bail!(
                "APP_ENV=production rejected weak or placeholder ADMIN_API_TOKEN (must be >= 24 random chars)"
            );
        }
        Some(_) => Ok(()),
    }
}
*/

fn validate_production_admin_guard() -> anyhow::Result<()> {
    let account_cfg =
        crate::web::admin_auth::AdminAccountConfig::from_env().map_err(|e| anyhow::anyhow!(e))?;

    let is_prod = std::env::var("APP_ENV")
        .map(|s| s.trim().eq_ignore_ascii_case("production"))
        .unwrap_or(false);
    if !is_prod {
        return Ok(());
    }

    if account_cfg.is_some() {
        return Ok(());
    }

    let token = std::env::var("ADMIN_API_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    match token {
        Some(tok)
            if tok.len() >= 24 && !tok.starts_with("CHANGE_ME") && !tok.starts_with("dev-") =>
        {
            Ok(())
        }
        _ => anyhow::bail!(
            "APP_ENV=production requires ADMIN_USERNAME + ADMIN_PASSWORD_HASH (run `ipv6-audit init-admin --write-env /etc/ipv6-audit/ipv6-audit.env`)"
        ),
    }
}

/// Initializes unified JSON telemetry on `stderr` with `RUST_LOG` filtering.
pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("ipv6_audit=info,tower_http=info"));

    let fmt_layer = fmt::layer()
        .json()
        .with_timer(crate::timezone::ict_tracing_timer())
        .flatten_event(true)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_span_list(true)
        .with_current_span(true);

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .try_init();
}

pub struct Application {
    port: u16,
    listener: TcpListener,
    router: Router,
    visitor_sink: VisitorTelemetrySink,
}

impl Application {
    /// Wires storage (PostgreSQL tuned for Viettel IDC T1.Base 01 or bounded in-memory fallback),
    /// binds the TCP listener, and constructs the hardened Axum router.
    pub async fn build(bind: SocketAddr, database_url: Option<String>) -> anyhow::Result<Self> {
        validate_production_admin_guard()?;

        let clean_db_url = database_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (repo, visitor_sink): (Arc<dyn AuditDossierRepository>, VisitorTelemetrySink) =
            match clean_db_url {
                Some(url) => {
                    tracing::info!("connecting to postgresql database");
                    let pool = PgPoolOptions::new()
                        .max_connections(5)
                        .min_connections(0)
                        .acquire_timeout(Duration::from_secs(5))
                        .idle_timeout(Duration::from_secs(300))
                        .max_lifetime(Duration::from_secs(1800))
                        .after_connect(|conn, _meta| {
                            Box::pin(async move {
                                sqlx::query("SET TIME ZONE 'Asia/Ho_Chi_Minh';")
                                    .execute(conn)
                                    .await
                                    .map(|_| ())
                            })
                        })
                        .connect(url)
                        .await?;

                    let pg_repo = PgAuditRepository::new(pool.clone());
                    if env_flag_default_true("AUTO_MIGRATE") {
                        pg_repo.migrate().await?;
                        tracing::info!("postgresql migrations applied");
                    } else {
                        tracing::info!("AUTO_MIGRATE=false; skipping automatic startup migrations");
                    }

                    let visitor_repo = Arc::new(PgVisitorRepository::new(pool));
                    let sink = VisitorTelemetrySink::from_env_with_repo(visitor_repo);
                    (Arc::new(pg_repo), sink)
                }
                None => {
                    tracing::warn!(
                        "DATABASE_URL not set; running with bounded in-memory repository"
                    );
                    (
                        Arc::new(MemoryAuditRepository::default()),
                        VisitorTelemetrySink::new_in_memory(),
                    )
                }
            };

        Self::build_with_repos(bind, repo, visitor_sink, ConcurrencyLimits::default()).await
    }

    /// Constructs the application with an injected repository and bulkhead limits (used by Tier-3 tests).
    pub async fn build_with_repo(
        bind: SocketAddr,
        repo: Arc<dyn AuditDossierRepository>,
        limits: ConcurrencyLimits,
    ) -> anyhow::Result<Self> {
        Self::build_with_repos(bind, repo, VisitorTelemetrySink::new_in_memory(), limits).await
    }

    async fn build_with_repos(
        bind: SocketAddr,
        repo: Arc<dyn AuditDossierRepository>,
        visitor_sink: VisitorTelemetrySink,
        limits: ConcurrencyLimits,
    ) -> anyhow::Result<Self> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let http_client =
            crate::domain::primitives::build_ipv6_http_client(Duration::from_secs(5))?;
        let resolver = crate::domain::primitives::build_resilient_resolver().await?;

        if !crate::domain::primitives::has_vantage_ipv6_egress().await {
            tracing::warn!(
                "Web server host currently lacks outbound Global Unicast IPv6 routing; audits will emit WARN [VANTAGE-IPV4-ONLY] until IPv6 route is restored"
            );
        }

        let desired_stripes = (limits.max_concurrent_audits / 4).clamp(2, 16);
        let quic_pool = match crate::quic_audit::QuicEndpointPool::new(desired_stripes) {
            Ok(pool) => {
                tracing::info!(
                    stripes = pool.stripe_count(),
                    "Initialized striped IPv6 QUIC socket pool for web server"
                );
                Some(Arc::new(pool))
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "IPv6 QUIC pool unavailable; web audits will fall back to TCP+TLS"
                );
                None
            }
        };

        let listener = TcpListener::bind(bind).await?;
        let port = listener.local_addr()?.port();
        let state = AppState::new(repo, http_client, resolver, quic_pool)
            .with_visitor_sink(visitor_sink.clone());
        let router = build_router_with_limits(state, limits);

        Ok(Self {
            port,
            listener,
            router,
            visitor_sink,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Runs the HTTP server until `Ctrl+C` or `SIGTERM` is received, enforcing a 10s drain ceiling
    /// and flushing queued PDPL visitor telemetry before exit.
    pub async fn run_until_stopped(self) -> anyhow::Result<()> {
        let addr = self.listener.local_addr()?;
        tracing::info!(%addr, "ipv6-audit web server listening");

        let sink_for_shutdown = self.visitor_sink;
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
        let server = std::future::IntoFuture::into_future(
            axum::serve(
                self.listener,
                self.router
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                shutdown_signal().await;
                let _ = drain_tx.send(());
            }),
        );

        tokio::select! {
            res = server => res?,
            _ = async {
                if drain_rx.await.is_ok() {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::warn!("graceful shutdown drain exceeded 10s; forcing clean exit");
            }
        }

        sink_for_shutdown.flush().await;
        tracing::info!("ipv6-audit web server shut down cleanly");
        Ok(())
    }
}

async fn wait_for_ctrl_c() {
    match tokio::signal::ctrl_c().await {
        Ok(()) => tracing::info!("received Ctrl+C signal"),
        Err(err) => {
            tracing::warn!(error = %err, "failed to install Ctrl+C handler");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(unix)]
async fn wait_for_sigterm() {
    use tokio::signal::unix::{signal, SignalKind};

    match signal(SignalKind::terminate()) {
        Ok(mut stream) => {
            stream.recv().await;
            tracing::info!("received SIGTERM signal");
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to install SIGTERM handler");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_sigterm() {
    std::future::pending::<()>().await;
}

async fn shutdown_signal() {
    tokio::select! {
        _ = wait_for_ctrl_c() => {}
        _ = wait_for_sigterm() => {}
    }
}
