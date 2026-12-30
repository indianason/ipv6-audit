// src/main.rs

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rustls::crypto::aws_lc_rs::default_provider;

use ipv6_audit::batch::{run_cli_batch, BatchAuditConfig};
use ipv6_audit::diagnostics::{run_init_admin_cli, run_ipv6_hev3_self_test};
use ipv6_audit::domain::{BrowserProfile, RelyingPartyPqcPolicy};
use ipv6_audit::report::ReportLang;
use ipv6_audit::startup::{bootstrap_dotenv, init_tracing, Application};

// =====================================================================
// CLI ARGUMENTS (Keeps `src/domain` clap-free)
// =====================================================================

#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CliBrowserProfile {
    /// iOS/macOS WebKit Default (25ms DNS / 250ms HEv3 stagger / 500ms dual-stall gate)
    #[default]
    Safari,
    /// Android/Desktop Chromium & Cốc Cốc (25ms DNS / 300ms HEv3 fallback timer)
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
pub enum CliPqcPolicy {
    /// ETRI P0: Legacy classical RFC 5280 validation only
    P0,
    /// ETRI P1 [Default]: Opportunistic PQC — report hybrid vs classical without failing CLI exit
    #[default]
    P1,
    /// Practical 2027-2030 TCVN transport policy: require ML-KEM-768/1024 on active TLS 1.3/QUIC legs
    KemTcvn,
    /// Strict ETRI P2: Hybrid-Required — evaluate BOTH TCVN ML-KEM transport AND PQC/Composite X.509 PKI
    P2,
    /// Strict ETRI P3: Hybrid + Continuity — P2 plus PQC hosting continuity extension
    P3,
}

impl From<CliPqcPolicy> for RelyingPartyPqcPolicy {
    fn from(policy: CliPqcPolicy) -> Self {
        match policy {
            CliPqcPolicy::P0 => Self::P0Legacy,
            CliPqcPolicy::P1 | CliPqcPolicy::KemTcvn => Self::P1Opportunistic,
            CliPqcPolicy::P2 => Self::P2HybridRequired,
            CliPqcPolicy::P3 => Self::P3Continuity,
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

    /// DEV: 5-point check verifying local FIPS 203 ML-KEM, Global IPv6 route, Type-65 DNS, TLS 1.3, and UDP/443 QUIC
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
    /// PQC relying-party policy evaluated in reports & logs (pass `--enforce-pqc-gate` to fail CI exit)
    #[arg(long, value_enum, default_value_t = CliPqcPolicy::P1)]
    pqc_policy: CliPqcPolicy,
    /// Strict CI gate: return a non-zero exit code if any audited domain fails `--pqc-policy`
    #[arg(long, default_value_t = false)]
    enforce_pqc_gate: bool,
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
        pqc_policy: cli.pqc_policy.into(),
        enforce_tcvn_kem_only: cli.pqc_policy == CliPqcPolicy::KemTcvn,
        enforce_pqc_gate: cli.enforce_pqc_gate,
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
        assert_eq!(cli.pqc_policy, CliPqcPolicy::P1);
        assert!(!cli.enforce_pqc_gate);
    }

    #[test]
    fn cli_no_hev3_flag_disables_quic_racing() {
        let cli = Cli::parse_from(["ipv6-audit", "-d", "viettel.vn", "--no-hev3"]);
        assert!(cli.no_hev3);
    }

    #[test]
    fn cli_parses_all_hev3_browser_profiles_and_etri_pqc_policies() {
        for (flag, expected) in [
            ("safari", BrowserProfile::Safari),
            ("chrome", BrowserProfile::Chrome),
            ("firefox", BrowserProfile::Firefox),
        ] {
            let cli = Cli::parse_from(["ipv6-audit", "-d", "vnnic.vn", "--emulate", flag]);
            assert_eq!(BrowserProfile::from(cli.emulate), expected);
        }

        for (pflag, pexpected) in [
            ("p0", RelyingPartyPqcPolicy::P0Legacy),
            ("p1", RelyingPartyPqcPolicy::P1Opportunistic),
            ("kem-tcvn", RelyingPartyPqcPolicy::P1Opportunistic),
            ("p2", RelyingPartyPqcPolicy::P2HybridRequired),
            ("p3", RelyingPartyPqcPolicy::P3Continuity),
        ] {
            let cli = Cli::parse_from([
                "ipv6-audit",
                "-d",
                "vnnic.vn",
                "--pqc-policy",
                pflag,
                "--enforce-pqc-gate",
            ]);
            assert_eq!(RelyingPartyPqcPolicy::from(cli.pqc_policy), pexpected);
            assert_eq!(cli.pqc_policy == CliPqcPolicy::KemTcvn, pflag == "kem-tcvn");
            assert!(cli.enforce_pqc_gate);
        }
    }
}
