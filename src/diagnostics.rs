// src/diagnostics.rs

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use thiserror::Error;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use crate::domain::primitives::{
    build_resilient_resolver, execute_tls_tcp_handshake, has_vantage_ipv6_egress,
    inspect_https_record, resilient_aaaa_lookup, ValidatedDomain,
};
use crate::quic_audit::{self, QuicEndpointPool};
use crate::web::admin_auth::{
    hash_admin_password_phc, upsert_env_file_credentials, validate_admin_username,
};

/// Ordered multi-ASN Anycast canary ring so `--self-test` never fails on a single-provider outage:
/// 1. Cloudflare (`AS13335`) — verifies AAAA + RFC 9460 Type-65 HTTPS (`alpn="h3"`) + TLS 1.3 + QUIC.
/// 2. Google Edge (`AS15169`) — independent ASN backup verifying AAAA + TLS 1.3 + UDP/443 QUIC.
/// 3. Fastly Edge (`AS54113`) — independent ASN backup verifying AAAA + TLS 1.3 + UDP/443 QUIC.
pub const DEFAULT_SELF_TEST_CANARIES: &[&str] =
    &["cloudflare.com", "www.google.com", "www.fastly.com"];

#[derive(Debug, Error)]
pub enum DiagnosticsError {
    #[error("host has no outbound Global Unicast IPv6 route (IPv4-only vantage point)")]
    NoIpv6VantageRoute,
    #[error("failed to initialize DNS resolver: {0}")]
    ResolverInit(String),
    #[error("failed to initialize IPv6 QUIC socket: {0}")]
    QuicSocketInit(String),
    #[error(
        "outbound IPv6 UDP/443 QUIC failed across all ASN canaries (local firewall drop): {0}"
    )]
    OutboundQuicBlocked(String),
    #[error("all self-test IPv6 canaries failed DNS AAAA or TCP+TLS 1.3 probes: {0}")]
    AllCanariesFailed(String),
    #[error("admin credential provisioning failed: {0}")]
    AdminProvision(String),
    #[error("diagnostics I/O error: {0}")]
    Io(#[from] io::Error),
}

#[inline]
const fn is_routable_gua_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    if seg[0] == 0x2001
        && (seg[1] == 0x0db8
            || seg[1] == 0x0000
            || (seg[1] == 0x0002 && seg[2] == 0x0000)
            || (seg[1] & 0xfff0) == 0x0010)
    {
        return false;
    }
    true
}

/// Parses a comma-separated `SELF_TEST_CANARY_HOSTS` override while preserving priority order,
/// falling back to [`DEFAULT_SELF_TEST_CANARIES`] when unset or blank.
#[must_use]
pub fn resolve_self_test_canaries(env_override: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(raw) = env_override {
        for entry in raw.split(',') {
            let host = entry.trim().trim_end_matches('.').to_ascii_lowercase();
            if !host.is_empty() && !out.contains(&host) {
                out.push(host);
            }
        }
    }
    if out.is_empty() {
        out.extend(
            DEFAULT_SELF_TEST_CANARIES
                .iter()
                .copied()
                .map(str::to_owned),
        );
    }
    out
}

/// Executes a multi-ASN 4-point self-test verifying Global IPv6 egress, DNS AAAA/Type-65 HTTPS,
/// IPv6 TCP+TLS 1.3, and outbound IPv6 UDP/443 HTTP/3 QUIC.
pub async fn run_ipv6_hev3_self_test() -> Result<(), DiagnosticsError> {
    info!("Executing 4-Point Multi-ASN IPv6 & HEv3 Self-Test...");

    if !has_vantage_ipv6_egress().await {
        error!(
            "❌ FATAL: Host lacks outbound Global Unicast IPv6 routing (2000::/3). Check ISP/router IPv6 settings."
        );
        return Err(DiagnosticsError::NoIpv6VantageRoute);
    }

    let resolver = build_resilient_resolver()
        .await
        .map_err(|e| DiagnosticsError::ResolverInit(e.to_string()))?;
    let pool =
        QuicEndpointPool::new(1).map_err(|e| DiagnosticsError::QuicSocketInit(e.to_string()))?;

    let env_override = std::env::var("SELF_TEST_CANARY_HOSTS").ok();
    let canaries = resolve_self_test_canaries(env_override.as_deref());

    let mut saw_any_tls13_ok = false;
    let mut failure_notes: Vec<String> = Vec::with_capacity(canaries.len());

    for canary_host in &canaries {
        let Ok(canary_domain) = ValidatedDomain::try_new(canary_host) else {
            warn!(canary = %canary_host, "Skipping malformed self-test canary host");
            failure_notes.push(format!("{canary_host}: malformed host"));
            continue;
        };
        let host = canary_domain.as_str();

        let v6_ips = match resilient_aaaa_lookup(&resolver, host).await {
            Ok(ips) => ips,
            Err(err) => {
                warn!(canary = %host, error = %err, "Self-test AAAA lookup failed; trying next canary");
                failure_notes.push(format!("{host}: DNS AAAA error ({err})"));
                continue;
            }
        };

        let Some(target_v6) = v6_ips.into_iter().find(|&ip| is_routable_gua_v6(ip)) else {
            warn!(canary = %host, "Self-test canary returned zero routable AAAA records; trying next canary");
            failure_notes.push(format!("{host}: zero routable AAAA"));
            continue;
        };

        let https_rr = inspect_https_record(&resolver, host).await;
        info!(
            canary = %host,
            %target_v6,
            https_rr_present = https_rr.record_present,
            advertises_h3 = https_rr.advertises_h3,
            lookup_ms = https_rr.lookup_ms,
            "DNS AAAA & Type-65 HTTPS introspection verified"
        );

        let target_addr = SocketAddr::new(IpAddr::V6(target_v6), 443);
        match tokio::time::timeout(
            Duration::from_secs(5),
            execute_tls_tcp_handshake(target_addr, &canary_domain),
        )
        .await
        {
            Ok(Ok(_)) => {
                saw_any_tls13_ok = true;
                info!(canary = %host, %target_addr, "IPv6 TCP + TLS 1.3 handshake verified");
            }
            Ok(Err(err)) => {
                warn!(canary = %host, %target_addr, error = %err, "IPv6 TCP+TLS 1.3 failed; trying next canary");
                failure_notes.push(format!("{host}: TLS 1.3 failed ({err})"));
                continue;
            }
            Err(_) => {
                warn!(canary = %host, %target_addr, "IPv6 TCP+TLS 1.3 timed out (5s); trying next canary");
                failure_notes.push(format!("{host}: TLS 1.3 timed out (5s)"));
                continue;
            }
        }

        let ep = pool.next_endpoint();
        let _permit = quic_audit::acquire_quic_handshake_permit().await;
        match tokio::time::timeout(
            Duration::from_secs(3),
            quic_audit::execute_quic_audit(&ep, target_addr, &canary_domain),
        )
        .await
        {
            Ok(Ok(_)) => {
                info!(
                    canary = %host,
                    %target_addr,
                    "✅ SUCCESS: Full HEv3 capability verified (Global IPv6 + Type-65 DNS + TLS 1.3 + UDP/443 QUIC)."
                );
                return Ok(());
            }
            Ok(Err(err)) => {
                warn!(canary = %host, error = %err, "IPv6 UDP/443 QUIC failed; trying next ASN canary");
                failure_notes.push(format!("{host}: UDP/443 QUIC failed ({err})"));
            }
            Err(_) => {
                warn!(canary = %host, "IPv6 UDP/443 QUIC timed out (3s); trying next ASN canary");
                failure_notes.push(format!("{host}: UDP/443 QUIC timed out (3s)"));
            }
        }
    }

    let summary = failure_notes.join("; ");
    if saw_any_tls13_ok {
        error!(
            details = %summary,
            "⚠️ PARTIAL: IPv6 TCP+TLS 1.3 works, but outbound UDP/443 QUIC failed across all ASN canaries — local firewall may cause false QUIC Trap alerts."
        );
        Err(DiagnosticsError::OutboundQuicBlocked(summary))
    } else {
        error!(
            details = %summary,
            "❌ FAILED: All self-test IPv6 canaries failed DNS AAAA or TCP+TLS 1.3 probes."
        );
        Err(DiagnosticsError::AllCanariesFailed(summary))
    }
}

/// Provisions an OWASP Argon2id NOC Admin Account interactively or from stdin with zero shell-history exposure.
pub fn run_init_admin_cli(
    username: &str,
    password_stdin: bool,
    write_env: Option<&Path>,
    force: bool,
) -> Result<(), DiagnosticsError> {
    let clean_user = validate_admin_username(username)
        .map_err(|e| DiagnosticsError::AdminProvision(e.to_string()))?;

    let pass = if password_stdin {
        let mut line = Zeroizing::new(String::new());
        io::stdin().read_line(&mut line)?;
        while line.ends_with(['\r', '\n']) {
            line.pop();
        }
        line
    } else {
        eprintln!(
            "Provisioning NOC Admin Account '{clean_user}' (NIST SP 800-63B: >= 15 chars, spaces allowed)"
        );
        let p1 = Zeroizing::new(rpassword::prompt_password("Enter Admin Passphrase: ")?);
        let p2 = Zeroizing::new(rpassword::prompt_password("Confirm Admin Passphrase: ")?);
        if p1.as_str() != p2.as_str() {
            return Err(DiagnosticsError::AdminProvision(
                "Passphrases did not match; aborting.".to_string(),
            ));
        }
        p1
    };

    let phc = hash_admin_password_phc(&clean_user, &pass)
        .map_err(|e| DiagnosticsError::AdminProvision(e.to_string()))?;

    if let Some(env_path) = write_env {
        upsert_env_file_credentials(env_path, &clean_user, &phc, force)
            .map_err(|e| DiagnosticsError::AdminProvision(e.to_string()))?;
        eprintln!(
            "✅ Wrote ADMIN_USERNAME='{clean_user}' and Argon2id ADMIN_PASSWORD_HASH to {}",
            env_path.display()
        );
    } else {
        println!("ADMIN_USERNAME={clean_user}");
        println!("ADMIN_PASSWORD_HASH='{phc}'");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_canary_resolver_preserves_order_and_falls_back_to_3_asn_ring() {
        assert_eq!(
            resolve_self_test_canaries(None),
            vec!["cloudflare.com", "www.google.com", "www.fastly.com"]
        );
        assert_eq!(
            resolve_self_test_canaries(Some(" ,  ")),
            vec!["cloudflare.com", "www.google.com", "www.fastly.com"]
        );
        assert_eq!(
            resolve_self_test_canaries(Some(" NEW.AP.VN., cloudflare.com , new.ap.vn ")),
            vec!["new.ap.vn", "cloudflare.com"]
        );
    }

    #[test]
    fn routable_gua_guard_rejects_documentation_loopback_and_teredo() {
        assert!(is_routable_gua_v6("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_routable_gua_v6("::1".parse().unwrap()));
        assert!(!is_routable_gua_v6("2001:db8::1".parse().unwrap()));
        assert!(!is_routable_gua_v6("2001:0::1".parse().unwrap()));
    }
}
