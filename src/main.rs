// src/main.rs

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rustls::crypto::aws_lc_rs::default_provider;

use ipv6_audit::batch::{run_cli_batch, BatchAuditConfig};
use ipv6_audit::diagnostics::{run_init_admin_cli, run_ipv6_hev3_self_test};
use ipv6_audit::domain::BrowserProfile;
use ipv6_audit::report::ReportLang;
use ipv6_audit::startup::{bootstrap_dotenv, init_tracing, Application};

// =====================================================================
// CLI ARGUMENTS
// =====================================================================

#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CliBrowserProfile {
    /// iOS/macOS WebKit Default (50ms DNS / 250ms HEv3 stagger / 500ms dual-stall gate)
    #[default]
    Safari,
    /// Android/Desktop Chromium & Cốc Cốc (50ms DNS / 300ms HEv3 fallback timer)
    Chrome,
    /// Firefox HEv3 (25ms DNS / 50ms x2 exponential stagger / 150ms TCP gate)
    Firefox,
}

impl From<CliBrowserProfile> for BrowserProfile {
    fn from(cli_profile: CliBrowserProfile) -> Self {
        match cli_profile {
            CliBrowserProfile::Safari => Self::Safari,
            CliBrowserProfile::Chrome => Self::Chrome,
            CliBrowserProfile::Firefox => Self::Firefox,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CliReportLang {
    #[default]
    Vi,
    En,
}

impl From<CliReportLang> for ReportLang {
    fn from(lang: CliReportLang) -> Self {
        match lang {
            CliReportLang::Vi => Self::Vi,
            CliReportLang::En => Self::En,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the dual-stack web portal and Probe API server
    Serve {
        /// Address to bind the HTTP server (Caddy proxies TLS/QUIC to this port)
        #[arg(long, env = "BIND_ADDR", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,

        /// PostgreSQL connection string (falls back to in-memory storage if omitted)
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,
    },

    /// Interactively provision an OWASP Argon2id Admin Account ID & Passphrase (zero shell-history leak)
    InitAdmin {
        /// Scoped Admin Account ID (non-generic, 3..=64 lowercase ASCII chars)
        #[arg(long, default_value = "tvn-noc-admin")]
        username: String,

        /// Read passphrase from stdin (for Vault/Ansible pipes) instead of interactive masked TTY
        #[arg(long, default_value_t = false)]
        password_stdin: bool,

        /// Optional .env file path to update in place (applies chmod 0600 on Linux)
        #[arg(long)]
        write_env: Option<PathBuf>,

        /// Overwrite existing ADMIN_PASSWORD_HASH in target .env (explicit credential rotation)
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Args, Debug)]
#[group(required = false, multiple = false)]
struct InputGroup {
    /// Path to the text file containing domains, URLs, emails, or scraped notes
    #[arg(short, long)]
    input: Option<PathBuf>,

    /// A single domain or URL to scan directly
    #[arg(short, long)]
    domain: Option<String>,

    /// DEV: 4-point check verifying Global IPv6 route, Type-65 DNS, TLS 1.3, and UDP/443 QUIC
    #[arg(long)]
    self_test: bool,
}

#[derive(Parser, Debug)]
#[command(author, version, about = "IPv6 Audit Engine")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
    #[command(flatten)]
    inputs: InputGroup,
    /// Maximum number of concurrent network requests (1..=1024)
    #[arg(
        short,
        long,
        default_value_t = 16,
        value_parser = clap::value_parser!(u16).range(1..=1024)
    )]
    concurrency: u16,
    /// EXPERT MODE: Perform a parent-TLD referral trace (`RD=0`) to enforce IPv6 Glue compliance
    #[arg(long, default_value_t = false)]
    strict_compliance: bool,
    /// [Default: enabled] Execute Happy Eyeballs v3 QUIC/TCP Protocol Racing
    #[arg(long, default_value_t = true)]
    hev3_audit: bool,
    /// Disable UDP/443 QUIC racing and run strict TCP+TLS 1.3 Layer-7 checks only
    #[arg(long = "no-hev3", default_value_t = false)]
    no_hev3: bool,
    /// Emulate a specific browser's Happy Eyeballs v3 fallback schedule
    #[arg(long, value_enum, default_value_t = CliBrowserProfile::Safari)]
    emulate: CliBrowserProfile,
    /// Generate executive Typst PDF report in Vietnamese (`vi`) or English (`en`)
    #[arg(long, value_enum, default_value_t = CliReportLang::Vi)]
    lang: CliReportLang,
}

// =====================================================================
// MAIN ENGINE EXECUTOR
// =====================================================================

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Load .env.{APP_ENV} / .env on the single main thread BEFORE spawning Tokio workers
    bootstrap_dotenv();
    let _ = default_provider().install_default();

    // 2. Initialize Structured JSON Telemetry (driven by RUST_LOG)
    init_tracing();

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.thread_stack_size(8 * 1024 * 1024).enable_all();
    if let Some(workers) = std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&n| (1..=64).contains(&n))
    {
        rt_builder.worker_threads(workers);
    }

    rt_builder.build()?.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    // 3. Parse Arguments & Dispatch Subcommands
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Serve { bind, database_url }) => {
            Application::build(bind, database_url)
                .await?
                .run_until_stopped()
                .await?;
            return Ok(());
        }
        Some(Commands::InitAdmin {
            username,
            password_stdin,
            write_env,
            force,
        }) => {
            run_init_admin_cli(&username, password_stdin, write_env.as_deref(), force)?;
            return Ok(());
        }
        None => {}
    }

    if cli.inputs.self_test {
        run_ipv6_hev3_self_test().await?;
        return Ok(());
    }

    if cli.inputs.domain.is_none() && cli.inputs.input.is_none() {
        return Err(
            "Provide --domain, --input, --self-test, or run the `serve` subcommand (see --help)"
                .into(),
        );
    }

    run_cli_batch(BatchAuditConfig {
        input_file: cli.inputs.input,
        single_domain: cli.inputs.domain,
        concurrency: cli.concurrency,
        strict_compliance: cli.strict_compliance,
        enable_hev3: cli.hev3_audit && !cli.no_hev3,
        profile: cli.emulate.into(),
        lang: cli.lang.into(),
    })
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_default_concurrency_is_16_and_hev3_enabled() {
        let cli = Cli::parse_from(["ipv6-audit", "-d", "viettel.vn"]);
        assert_eq!(cli.concurrency, 16);
        assert!(cli.hev3_audit && !cli.no_hev3);
        assert_eq!(cli.emulate, CliBrowserProfile::Safari);
    }

    #[test]
    fn cli_no_hev3_flag_disables_quic_racing() {
        let cli = Cli::parse_from(["ipv6-audit", "-d", "viettel.vn", "--no-hev3"]);
        assert!(cli.no_hev3);
    }

    #[test]
    fn cli_parses_all_hev3_browser_profiles() {
        for (flag, expected) in [
            ("safari", BrowserProfile::Safari),
            ("chrome", BrowserProfile::Chrome),
            ("firefox", BrowserProfile::Firefox),
        ] {
            let cli = Cli::parse_from(["ipv6-audit", "-d", "vnnic.vn", "--emulate", flag]);
            assert_eq!(BrowserProfile::from(cli.emulate), expected);
        }
    }
}

/*
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use rustls::crypto::aws_lc_rs::default_provider;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use ipv6_audit::domain::primitives::{
    build_ipv6_http_client, build_resilient_resolver, execute_tls_tcp_handshake,
    format_vantage_ipv4_only_diagnosis, has_vantage_ipv6_egress, inspect_https_record,
    resilient_aaaa_lookup, DomainReport, ValidatedDomain,
};
use ipv6_audit::domain::target_sanitizer::extract_targets_from_line;
use ipv6_audit::domain::BrowserProfile as DomainBrowserProfile;
use ipv6_audit::engine::scan_endpoint_with_profile;
use ipv6_audit::quic_audit;
use ipv6_audit::{dto, report};

// =====================================================================
// CLI ARGUMENTS
// =====================================================================

#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CliBrowserProfile {
    /// iOS/macOS WebKit Default (50ms DNS / 250ms HEv3 stagger / 500ms dual-stall gate)
    #[default]
    Safari,
    /// Android/Desktop Chromium & Cốc Cốc (50ms DNS / 300ms HEv3 fallback timer)
    Chrome,
    /// Firefox HEv3 (25ms DNS / 50ms x2 exponential stagger / 150ms TCP gate)
    Firefox,
}

impl From<CliBrowserProfile> for DomainBrowserProfile {
    fn from(cli_profile: CliBrowserProfile) -> Self {
        match cli_profile {
            CliBrowserProfile::Safari => Self::Safari,
            CliBrowserProfile::Chrome => Self::Chrome,
            CliBrowserProfile::Firefox => Self::Firefox,
        }
    }
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, Default)]
pub enum CliReportLang {
    #[default]
    Vi,
    En,
}

impl From<CliReportLang> for report::ReportLang {
    fn from(l: CliReportLang) -> Self {
        match l {
            CliReportLang::Vi => Self::Vi,
            CliReportLang::En => Self::En,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the dual-stack web portal and Probe API server
    Serve {
        /// Address to bind the HTTP server (Caddy proxies TLS/QUIC to this port)
        #[arg(long, env = "BIND_ADDR", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,

        /// PostgreSQL connection string (falls back to in-memory storage if omitted)
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,
    },

    /// Interactively provision an OWASP Argon2id Admin Account ID & Passphrase (zero shell-history leak)
    InitAdmin {
        /// Scoped Admin Account ID (non-generic, 3..=64 lowercase ASCII chars)
        #[arg(long, default_value = "tvn-noc-admin")]
        username: String,

        /// Read passphrase from stdin (for Vault/Ansible pipes) instead of interactive masked TTY
        #[arg(long, default_value_t = false)]
        password_stdin: bool,

        /// Optional .env file path to update in place (applies chmod 0600 on Linux)
        #[arg(long)]
        write_env: Option<PathBuf>,

        /// Overwrite existing ADMIN_PASSWORD_HASH in target .env (explicit credential rotation)
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Args, Debug)]
#[group(required = false, multiple = false)]
struct InputGroup {
    /// Path to the text file containing domains, URLs, emails, or scraped notes
    #[arg(short, long)]
    pub input: Option<PathBuf>,

    /// A single domain or URL to scan directly
    #[arg(short, long)]
    pub domain: Option<String>,

    /// DEV: 4-point check verifying Global IPv6 route, Type-65 DNS, TLS 1.3, and UDP/443 QUIC
    #[arg(long)]
    pub self_test: bool,
}

#[derive(Parser, Debug)]
#[command(author, version, about = "IPv6 Audit Engine")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    inputs: InputGroup,

    /// Maximum number of concurrent network requests (1..=1024)
    #[arg(
        short,
        long,
        default_value_t = 16,
        value_parser = clap::value_parser!(u16).range(1..=1024)
    )]
    concurrency: u16,

    /// EXPERT MODE: Perform a parent-TLD referral trace (`RD=0`) to enforce IPv6 Glue compliance
    #[arg(long, default_value_t = false)]
    strict_compliance: bool,

    /// [Default: enabled] Execute Happy Eyeballs v3 QUIC/TCP Protocol Racing
    #[arg(long, default_value_t = true)]
    hev3_audit: bool,

    /// Disable UDP/443 QUIC racing and run strict TCP+TLS 1.3 Layer-7 checks only
    #[arg(long = "no-hev3", default_value_t = false)]
    no_hev3: bool,

    /// Emulate a specific browser's Happy Eyeballs v3 fallback schedule
    #[arg(long, value_enum, default_value_t = CliBrowserProfile::Safari)]
    pub emulate: CliBrowserProfile,

    /// Generate executive Typst PDF report in Vietnamese (`vi`) or English (`en`)
    #[arg(long, value_enum, default_value_t = CliReportLang::Vi)]
    pub lang: CliReportLang,
}

/// Sanitizes single-target domains or IPv6 literals (e.g. `2606:4700:4700::1111`)
/// into cross-platform filename stems so colons never trigger Windows NTFS errors.
fn sanitize_filename_stem(raw: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = mapped.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        "audit_target".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Executes a 4-point self-test immune to HTTP `301/302` redirect policies and OS DNS hangs.
async fn run_ipv6_hev3_self_test() -> Result<(), Box<dyn std::error::Error>> {
    info!("Executing 4-Point IPv6 & HEv3 Self-Test...");

    if !has_vantage_ipv6_egress().await {
        error!(
            "❌ FATAL: Host lacks outbound Global Unicast IPv6 routing (2000::/3). Check ISP/router IPv6 settings."
        );
        return Err("Host has no outbound IPv6 route (IPv4-only vantage point)".into());
    }

    let resolver = build_resilient_resolver().await?;
    let canary_host = "cloudflare.com";
    let canary_domain = ValidatedDomain::try_new(canary_host)?;
    let v6_ips = resilient_aaaa_lookup(&resolver, canary_host).await?;
    let Some(target_v6) = v6_ips.into_iter().next() else {
        error!("❌ FAILED: DNS resolver returned zero AAAA records for {canary_host}");
        return Err("DNS AAAA lookup stripped or empty during self-test".into());
    };
    let https_rr = inspect_https_record(&resolver, canary_host).await;
    info!(
        %target_v6,
        advertises_h3 = https_rr.advertises_h3,
        lookup_ms = https_rr.lookup_ms,
        "DNS AAAA & Type-65 HTTPS introspection verified"
    );

    let target_addr = SocketAddr::new(IpAddr::V6(target_v6), 443);
    tokio::time::timeout(
        Duration::from_secs(5),
        execute_tls_tcp_handshake(target_addr, &canary_domain),
    )
    .await
    .map_err(|_| "IPv6 TCP+TLS 1.3 self-test timed out (5s)")??;
    info!(%target_addr, "IPv6 TCP + TLS 1.3 handshake verified");

    let pool = quic_audit::QuicEndpointPool::new(1)?;
    let ep = pool.next_endpoint();
    match tokio::time::timeout(
        Duration::from_secs(3),
        quic_audit::execute_quic_audit(&ep, target_addr, &canary_domain),
    )
    .await
    {
        Ok(Ok(_)) => {
            info!(
                "✅ SUCCESS: Full HEv3 capability verified (Global IPv6 + Type-65 DNS + TLS 1.3 + UDP/443 QUIC)."
            );
            Ok(())
        }
        Ok(Err(err)) => {
            error!(
                error = %err,
                "⚠️ PARTIAL: IPv6 TCP+TLS 1.3 works, but outbound UDP/443 QUIC failed — local firewall may cause false QUIC Trap alerts."
            );
            Err(format!("Outbound IPv6 UDP/443 QUIC blocked: {err}").into())
        }
        Err(_) => {
            error!(
                "⚠️ PARTIAL: IPv6 TCP+TLS 1.3 works, but outbound UDP/443 QUIC timed out (3s) — local firewall drops UDP/443."
            );
            Err("Outbound IPv6 UDP/443 QUIC timed out (local firewall drop)".into())
        }
    }
}

// =====================================================================
// MAIN ENGINE EXECUTOR
// =====================================================================

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 0. Load .env.{APP_ENV} / .env on the single main thread BEFORE spawning Tokio workers
    ipv6_audit::startup::bootstrap_dotenv();
    let _ = default_provider().install_default();

    // 1. Initialize Structured JSON Telemetry (driven by RUST_LOG)
    ipv6_audit::startup::init_tracing();

    // let runtime = tokio::runtime::Builder::new_multi_thread()
    // .enable_all()
    // .build()?;

    /*
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()?;

    runtime.block_on(async_main())
    */

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.thread_stack_size(8 * 1024 * 1024).enable_all();

    if let Some(workers) = std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&n| (1..=64).contains(&n))
    {
        rt_builder.worker_threads(workers);
    }

    let runtime = rt_builder.build()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    // 2. Parse Arguments & Dispatch Subcommands
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Serve { bind, database_url }) => {
            let app = ipv6_audit::startup::Application::build(bind, database_url).await?;
            app.run_until_stopped().await?;
            return Ok(());
        }
        Some(Commands::InitAdmin {
            username,
            password_stdin,
            write_env,
            force,
        }) => {
            let clean_user = ipv6_audit::web::admin_auth::validate_admin_username(&username)?;
            let pass = if password_stdin {
                let mut line = zeroize::Zeroizing::new(String::new());
                std::io::stdin().read_line(&mut line)?;
                while line.ends_with(['\r', '\n']) {
                    line.pop();
                }
                line
            } else {
                eprintln!(
                    "Provisioning NOC Admin Account '{clean_user}' (NIST SP 800-63B: >= 15 chars, spaces allowed)"
                );
                let p1 = zeroize::Zeroizing::new(rpassword::prompt_password(
                    "Enter Admin Passphrase: ",
                )?);
                let p2 = zeroize::Zeroizing::new(rpassword::prompt_password(
                    "Confirm Admin Passphrase: ",
                )?);
                if p1.as_str() != p2.as_str() {
                    return Err("Passphrases did not match; aborting.".into());
                }
                p1
            };

            let phc = ipv6_audit::web::admin_auth::hash_admin_password_phc(&clean_user, &pass)?;
            if let Some(env_path) = write_env {
                ipv6_audit::web::admin_auth::upsert_env_file_credentials(
                    &env_path,
                    &clean_user,
                    &phc,
                    force,
                )?;
                eprintln!(
                    "✅ Wrote ADMIN_USERNAME='{clean_user}' and Argon2id ADMIN_PASSWORD_HASH to {}",
                    env_path.display()
                );
            } else {
                println!("ADMIN_USERNAME={clean_user}");
                println!("ADMIN_PASSWORD_HASH='{phc}'");
            }
            return Ok(());
        }
        None => {}
    }

    /*
    if let Some(Commands::Serve { bind, database_url }) = cli.command {
        let app = ipv6_audit::startup::Application::build(bind, database_url).await?;
        app.run_until_stopped().await?;
        return Ok(());
    }
    */

    if !cli.inputs.self_test && cli.inputs.domain.is_none() && cli.inputs.input.is_none() {
        return Err(
            "Provide --domain, --input, --self-test, or run the `serve` subcommand (see --help)"
                .into(),
        );
    }

    if cli.inputs.self_test {
        return run_ipv6_hev3_self_test().await;
    }

    let domain_profile = DomainBrowserProfile::from(cli.emulate);

    let target_display = cli.inputs.domain.as_deref().unwrap_or("Bulk Mode");

    /*
    info!(
        concurrency = cli.concurrency,
        profile = ?domain_profile,
        "Starting IPv6 Audit Engine v0.3.0 for target: {target_display}"
    );
    */

    info!(
        concurrency = cli.concurrency,
        profile = ?domain_profile,
        version = env!("CARGO_PKG_VERSION"),
        "Starting IPv6 Audit Engine for target: {target_display}"
    );

    // 3. Collect, Extract & Deduplicate Targets via BTreeSet Before Allocating Sockets
    let mut unique_targets: BTreeSet<String> = BTreeSet::new();

    if let Some(raw_domain) = cli.inputs.domain {
        let extracted = extract_targets_from_line(&raw_domain);
        if extracted.is_empty() {
            return Err(format!("Invalid target domain or URL: '{raw_domain}'").into());
        }
        unique_targets.extend(extracted);
    } else if let Some(input_path) = cli.inputs.input {
        let file = File::open(&input_path)
            .map_err(|e| format!("Failed to open input file '{}': {e}", input_path.display()))?;
        let reader = BufReader::new(file);

        let mut non_empty_lines: usize = 0;
        let mut skipped_prose_lines: usize = 0;
        let mut total_extracted: usize = 0;

        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            non_empty_lines += 1;

            let extracted = extract_targets_from_line(trimmed);
            if extracted.is_empty() {
                skipped_prose_lines += 1;
            } else {
                total_extracted += extracted.len();
                unique_targets.extend(extracted);
            }
        }

        let duplicates_removed = total_extracted.saturating_sub(unique_targets.len());
        info!(
            unique_targets = unique_targets.len(),
            non_empty_lines,
            duplicates_removed,
            skipped_prose_lines,
            "Sanitized and deduplicated bulk target list"
        );
    }

    if unique_targets.is_empty() {
        warn!("No valid targets found in input. Exiting.");
        return Ok(());
    }

    // 4. Initialize Resilient Clients & Adaptive QUIC Socket Pool
    let client = build_ipv6_http_client(Duration::from_secs(5))?;
    let resolver = build_resilient_resolver().await?;

    if !has_vantage_ipv6_egress().await {
        warn!(
            "Auditor host currently lacks outbound Global Unicast IPv6 routing; DNS/MX/NS/Glue will be audited via IPv4 and Layer-7 marked WARN [VANTAGE-IPV4-ONLY]"
        );
    }

    let desired_stripes = unique_targets
        .len()
        .min(usize::from(cli.concurrency))
        .clamp(1, 16);

    let enable_hev3 = cli.hev3_audit && !cli.no_hev3;
    let quic_pool = if enable_hev3 {
        match quic_audit::QuicEndpointPool::new(desired_stripes) {
            Ok(pool) => {
                info!(
                    stripes = pool.stripe_count(),
                    "HEv3 Audit enabled: Initialized striped IPv6 QUIC socket pool"
                );
                Some(pool)
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "IPv6 QUIC socket pool unavailable on this host; degrading gracefully to TCP+TLS / DNS-only mode"
                );
                None
            }
        }
    } else {
        info!("HEv3 QUIC racing disabled via --no-hev3; running strict TCP+TLS 1.3 checks");
        None
    };

    // 5. Execute Bounded Sliding-Window Engine Tasks (O(concurrency) RAM + 12ms Burst Pacing)
    let target_count = unique_targets.len();
    let max_in_flight = usize::from(cli.concurrency).min(target_count);
    let strict_compliance = cli.strict_compliance;

    let mut targets_iter = unique_targets.into_iter();
    let mut join_set: JoinSet<Option<DomainReport>> = JoinSet::new();

    let spawn_next = |set: &mut JoinSet<Option<DomainReport>>, target: String| {
        let resolver_clone = resolver.clone();
        let client_clone = client.clone();
        let quic_ref = quic_pool
            .as_ref()
            .map(quic_audit::QuicEndpointPool::next_endpoint);

        set.spawn(async move {
            match scan_endpoint_with_profile(
                &client_clone,
                &resolver_clone,
                &target,
                strict_compliance,
                quic_ref.as_deref(),
                domain_profile,
            )
            .await
            {
                Ok(report) => Some(report),
                Err(e) => {
                    warn!("Skipping target '{target}': {e}");
                    None
                }
            }
        });
    };

    for idx in 0..max_in_flight {
        if let Some(target) = targets_iter.next() {
            if idx > 0 && max_in_flight > 1 {
                tokio::time::sleep(Duration::from_millis(12)).await;
            }
            spawn_next(&mut join_set, target);
        }
    }

    // 6. Stream & Synthesize Results Immediately as Workers Complete
    let mut dossier: Vec<dto::AuditReport> = Vec::with_capacity(target_count);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    while !join_set.is_empty() {
        let res = tokio::select! {
            biased;
            _ = &mut ctrl_c => {
                warn!(
                    completed = dossier.len(),
                    inflight = join_set.len(),
                    "Received Ctrl+C; aborting in-flight audit tasks cleanly"
                );
                join_set.abort_all();
                return Err("Audit cancelled by Ctrl+C".into());
            }
            next_done = join_set.join_next() => {
                match next_done {
                    Some(r) => r,
                    None => break,
                }
            }
        };

        if let Some(next_target) = targets_iter.next() {
            spawn_next(&mut join_set, next_target);
        }

        match res {
            Ok(Some(mut report)) => {
                if report.route_locality.is_none() && report.resolved_ipv4.is_some() {
                    report.route_locality = Some(
                        ipv6_audit::domain::locality::inspect_target_route_locality(
                            Some(&resolver),
                            &report.domain,
                            report.resolved_ipv4,
                            report.resolved_ipv6,
                            false,
                            None,
                        )
                        .await,
                    );
                }
                let mut recon_dto = dto::AuditReport {
                    domain: report.domain.as_str().to_string(),
                    web_ipv6_ready: report.web_ipv6_ready,
                    web_ipv6_reachable: report.web_ipv6_reachable,
                    mx_ipv6_ready: report.mx_ipv6_ready,
                    ns_ipv6_ready: report.ns_ipv6_ready,
                    strict_glue_ready: report.strict_glue_ready.unwrap_or(!strict_compliance),
                    probe_rtt_ms: report.probe_rtt_ms,
                    fallback_penalty_ms: report.fallback_penalty_ms,
                    hev3_verdict: Some(report.hev3_verdict),
                    route_locality: report.route_locality.as_ref().map(|r| r.locality),
                    route_summary: report
                        .route_locality
                        .as_ref()
                        .map(|r| r.summary_label.clone()),
                    rtt_delta_ms: report.route_locality.as_ref().and_then(|r| r.rtt_delta_ms),
                    vulnerability_status: String::new(),
                };
                recon_dto.synthesize_full_diagnosis(
                    domain_profile,
                    Some(&report.https_rr),
                    report.rolling_metrics.as_ref(),
                );
                if recon_dto.web_ipv6_ready
                    && !recon_dto.web_ipv6_reachable
                    && !has_vantage_ipv6_egress().await
                {
                    recon_dto.vulnerability_status = format_vantage_ipv4_only_diagnosis(
                        recon_dto.mx_ipv6_ready,
                        recon_dto.ns_ipv6_ready,
                        recon_dto.strict_glue_ready,
                        &report.https_rr,
                    );
                }
                dossier.push(recon_dto);
            }
            Ok(None) => {}
            Err(join_err) if !join_err.is_cancelled() => {
                error!("Audit worker task panicked: {join_err}");
            }
            Err(_) => {}
        }
    }

    // Sort deterministically by domain for reproducible bulk CSV/PDF diffs
    dossier.sort_by(|a, b| a.domain.cmp(&b.domain));

    let base_filename = match dossier.as_slice() {
        [] => {
            warn!("No valid targets were scanned. Exiting.");
            return Ok(());
        }
        [single] => sanitize_filename_stem(&single.domain),
        _ => "bulk_audit_results".to_string(),
    };

    // 7. Output Generation
    let csv_filename = format!("{base_filename}_audit.csv");
    let pdf_filename = format!("{base_filename}_audit.pdf");

    info!("Writing final report to: {csv_filename}");
    let mut wtr = csv::Writer::from_path(&csv_filename)?;
    for record in &dossier {
        wtr.serialize(record)?;
    }
    wtr.flush()?;
    info!("✅ Audit complete. CSV saved.");

    info!(
        lang = ?cli.lang,
        "Compiling executive PDF report to: {pdf_filename}"
    );
    if let Err(e) = report::generate_pdf_with_lang(&dossier, &pdf_filename, cli.lang.into()) {
        error!("❌ Failed to generate PDF report: {e}");
        return Err(format!("Failed to generate PDF report: {e}").into());
    }
    info!("✅ Executive PDF report saved to {pdf_filename}.");

    Ok(())
}

// =====================================================================
// STANDARD UNIT TESTS
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_default_concurrency_is_16_and_hev3_enabled() {
        let cli = Cli::parse_from(["ipv6-audit", "-d", "viettel.vn"]);
        assert_eq!(cli.concurrency, 16);
        assert!(cli.hev3_audit && !cli.no_hev3);
        assert_eq!(cli.emulate, CliBrowserProfile::Safari);
    }

    #[test]
    fn cli_no_hev3_flag_disables_quic_racing() {
        let cli = Cli::parse_from(["ipv6-audit", "-d", "viettel.vn", "--no-hev3"]);
        assert!(cli.no_hev3);
    }

    #[test]
    fn cli_parses_all_hev3_browser_profiles() {
        for (flag, expected) in [
            ("safari", DomainBrowserProfile::Safari),
            ("chrome", DomainBrowserProfile::Chrome),
            ("firefox", DomainBrowserProfile::Firefox),
        ] {
            let cli = Cli::parse_from(["ipv6-audit", "-d", "vnnic.vn", "--emulate", flag]);
            assert_eq!(DomainBrowserProfile::from(cli.emulate), expected);
        }
    }

    #[test]
    fn filename_stem_sanitizer_protects_windows_ntfs_from_ipv6_colons() {
        assert_eq!(sanitize_filename_stem("www.vnnic.vn"), "www.vnnic.vn");
        assert_eq!(
            sanitize_filename_stem("2606:4700:4700::1111"),
            "2606_4700_4700__1111"
        );
    }
}
*/
