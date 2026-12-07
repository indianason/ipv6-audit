// src/web/admin_auth.rs

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Algorithm, Argon2, Params, Version,
};

use axum::{
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use tokio::sync::Semaphore;

use crate::domain::visitor::AnonymizedSubnet;
use crate::infra::visitor_flusher::constant_time_str_eq;

pub const ADMIN_SESSION_COOKIE: &str = "ipv6_admin_session";
pub const ADMIN_CSRF_HEADER: &str = "x-requested-with";
pub const ADMIN_CSRF_VALUE: &str = "ipv6-audit-admin";

/// NIST SP 800-63B Rev. 4 single-factor memorized secret minimum for privileged operators.
pub const MIN_ADMIN_PASSWORD_CHARS: usize = 15;
pub const MAX_ADMIN_PASSWORD_CHARS: usize = 128;

const SESSION_TTL: Duration = Duration::from_secs(8 * 3600);
const MAX_ACTIVE_ADMIN_SESSIONS: usize = 32;
const MAX_TRACKED_SUBNETS: usize = 1024;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_FAILED_ATTEMPTS: u8 = 5;
const MAX_CONCURRENT_ARGON2_HASHES: usize = 4;

const RESERVED_GENERIC_IDS: &[&str] = &[
    "admin",
    "administrator",
    "root",
    "superuser",
    "operator",
    "noc",
    "postgres",
    "user",
    "test",
    "guest",
];

const BLOCKED_CONTEXT_SUBSTRINGS: &[&str] = &[
    "transvina",
    "ipv6-audit",
    "ipv6audit",
    "password",
    "changeme",
    "12345678",
    "qwertyui",
];

#[derive(Debug, Clone)]
pub struct AdminAccountConfig {
    pub username: String,
    pub password_hash: String,
}

impl AdminAccountConfig {
    /// Loads and validates `ADMIN_USERNAME` + `ADMIN_PASSWORD_HASH` (`$argon2id$...`) from env.
    pub fn from_env() -> Result<Option<Self>, String> {
        let user_opt = std::env::var("ADMIN_USERNAME")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let hash_opt = std::env::var("ADMIN_PASSWORD_HASH")
            .ok()
            .map(|s| s.trim().replace("$$", "$"))
            .filter(|s| !s.is_empty());

        match (user_opt, hash_opt) {
            (None, None) => Ok(None),
            (Some(_), None) | (None, Some(_)) => {
                Err("ADMIN_USERNAME and ADMIN_PASSWORD_HASH must both be set together".to_string())
            }
            (Some(username), Some(password_hash)) => {
                if password_hash.contains("CHANGE_ME") {
                    return Err(
                        "ADMIN_PASSWORD_HASH contains placeholder text; run `ipv6-audit init-admin`"
                            .to_string(),
                    );
                }
                let clean_user = validate_admin_username(&username)?;
                let parsed = PasswordHash::new(&password_hash).map_err(|e| {
                    format!("ADMIN_PASSWORD_HASH is not a valid Argon2id PHC string: {e}")
                })?;
                if parsed.algorithm.as_str() != "argon2id" {
                    return Err(
                        "ADMIN_PASSWORD_HASH must use the argon2id algorithm ($argon2id$...)"
                            .to_string(),
                    );
                }
                Ok(Some(Self {
                    username: clean_user,
                    password_hash,
                }))
            }
        }
    }
}

/// Validates a scoped Admin Account ID (`3..=64` lowercase ASCII, non-generic).
pub fn validate_admin_username(raw: &str) -> Result<String, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() < 3 || normalized.len() > 64 {
        return Err("Admin Account ID must be between 3 and 64 characters".to_string());
    }
    if RESERVED_GENERIC_IDS.contains(&normalized.as_str()) {
        return Err(format!(
            "Account ID '{normalized}' is a generic dictionary target; use a scoped ID like 'tvn-noc-admin'"
        ));
    }
    let bytes = normalized.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err("Admin Account ID must start with a lowercase letter or digit".to_string());
    }
    if !bytes.iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'@')
    }) {
        return Err(
            "Admin Account ID may only contain lowercase letters, digits, '-', '_', '.', or '@'"
                .to_string(),
        );
    }
    Ok(normalized)
}

/// Enforces NIST SP 800-63B Rev. 4 passphrase rules (preserves spaces, blocks context words).
pub fn validate_admin_passphrase(username: &str, password: &str) -> Result<(), String> {
    if password.chars().any(char::is_control) {
        return Err("Passphrase must not contain control characters".to_string());
    }
    let char_count = password.chars().count();
    if char_count < MIN_ADMIN_PASSWORD_CHARS {
        return Err(format!(
            "Passphrase must be at least {MIN_ADMIN_PASSWORD_CHARS} characters (NIST SP 800-63B single-factor admin standard)"
        ));
    }
    if char_count > MAX_ADMIN_PASSWORD_CHARS || password.len() > 256 {
        return Err(format!(
            "Passphrase must not exceed {MAX_ADMIN_PASSWORD_CHARS} characters (256 UTF-8 bytes)"
        ));
    }

    let distinct_chars: HashSet<char> = password.chars().collect();
    if distinct_chars.len() < 6 {
        return Err(
            "Passphrase contains too many repeated characters (require >= 6 distinct characters)"
                .to_string(),
        );
    }

    let lower = password.to_lowercase();
    let user_lower = username.trim().to_ascii_lowercase();
    if user_lower.len() >= 3 && lower.contains(&user_lower) {
        return Err("Passphrase must not contain the Admin Account ID".to_string());
    }
    for bad in BLOCKED_CONTEXT_SUBSTRINGS {
        if lower.contains(bad) {
            return Err(format!(
                "Passphrase must not contain context-specific or commonly breached word '{bad}'"
            ));
        }
    }

    Ok(())
}

fn build_owasp_argon2() -> Result<Argon2<'static>, String> {
    let params = Params::new(19_456, 2, 1, Some(32)).map_err(|e| format!("argon2 params: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/*
/// Generates an OWASP Argon2id PHC string (`v=19, m=19456 KiB, t=2, p=1`, 128-bit CSPRNG salt).
pub fn hash_admin_password_phc(username: &str, password: &str) -> Result<String, String> {
    let clean_user = validate_admin_username(username)?;
    validate_admin_passphrase(&clean_user, password)?;

    let mut salt_bytes = [0u8; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut salt_bytes)
        .map_err(|_| "OS CSPRNG unavailable while generating Argon2id salt".to_string())?;

    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|e| format!("salt encode error: {e}"))?;
    let argon2 = build_owasp_argon2()?;

    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("argon2id hash failed: {e}"))
}
*/

/// Generates an OWASP Argon2id PHC string (`v=19, m=19456 KiB, t=2, p=1`, 128-bit CSPRNG salt).
pub fn hash_admin_password_phc(username: &str, password: &str) -> Result<String, String> {
    let clean_user = validate_admin_username(username)?;
    validate_admin_passphrase(&clean_user, password)?;

    let mut salt_bytes = [0u8; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut salt_bytes)
        .map_err(|_| "OS CSPRNG unavailable while generating Argon2id salt".to_string())?;

    let argon2 = build_owasp_argon2()?;

    argon2
        .hash_password_with_salt(password.as_bytes(), &salt_bytes)
        .map(|h| h.to_string())
        .map_err(|e| format!("argon2id hash failed: {e}"))
}

/// Idempotently writes `ADMIN_USERNAME` and single-quoted `ADMIN_PASSWORD_HASH` into an `.env` file
/// and applies `chmod 0600` on Unix hosts.
pub fn upsert_env_file_credentials(
    path: &Path,
    username: &str,
    phc_hash: &str,
    force: bool,
) -> std::io::Result<()> {
    let existing = if path.exists() {
        std::fs::read_to_string(path)?
    } else if Path::new(".env.development.example").exists() && path == Path::new(".env") {
        std::fs::read_to_string(".env.development.example")?
    } else {
        String::new()
    };

    let has_active_hash = existing.lines().any(|line| {
        line.trim()
            .strip_prefix("ADMIN_PASSWORD_HASH=")
            .map(|v| v.trim().trim_matches(['\'', '"']))
            .is_some_and(|v| !v.is_empty() && !v.contains("CHANGE_ME"))
    });

    if !force && has_active_hash {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "Admin credentials already exist in target .env; pass --force to rotate them",
        ));
    }

    let user_line = format!("ADMIN_USERNAME={username}");
    let hash_line = format!("ADMIN_PASSWORD_HASH='{phc_hash}'");
    let mut wrote_user = false;
    let mut wrote_hash = false;
    let mut out_lines: Vec<String> = Vec::new();

    for line in existing.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("ADMIN_USERNAME=") {
            out_lines.push(user_line.clone());
            wrote_user = true;
        } else if trimmed.starts_with("ADMIN_PASSWORD_HASH=") {
            out_lines.push(hash_line.clone());
            wrote_hash = true;
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !wrote_user {
        out_lines.push(user_line);
    }
    if !wrote_hash {
        out_lines.push(hash_line);
    }

    let mut final_body = out_lines.join("\n");
    final_body.push('\n');
    std::fs::write(path, final_body)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

fn verify_phc_password(password: &str, phc_str: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_str) else {
        return false;
    };
    let Ok(argon2) = build_owasp_argon2() else {
        return false;
    };
    argon2.verify_password(password.as_bytes(), &parsed).is_ok()
}

/*
/// Computed at most once per process to equalize timing when an unknown username is submitted.
fn dummy_argon2id_phc() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        let salt = SaltString::encode_b64(&[0x5a_u8; 16]).expect("valid 16-byte salt");
        build_owasp_argon2()
            .and_then(|a| {
                a.hash_password(b"dummy-anti-enumeration-verifier-secret", &salt)
                    .map(|h| h.to_string())
                    .map_err(|e| e.to_string())
            })
            .unwrap_or_else(|_| {
                "$argon2id$v=19$m=19456,t=2,p=1$WlpaWlpaWlpaWlpaWlpaWg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    .to_string()
            })
    })
}
*/

/// Computed at most once per process to equalize timing when an unknown username is submitted.
fn dummy_argon2id_phc() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        build_owasp_argon2()
            .and_then(|a| {
                a.hash_password_with_salt(
                    b"dummy-anti-enumeration-verifier-secret",
                    &[0x5a_u8; 16],
                )
                .map(|h| h.to_string())
                .map_err(|e| e.to_string())
            })
            .unwrap_or_else(|_| {
                "$argon2id$v=19$m=19456,t=2,p=1$WlpaWlpaWlpaWlpaWlpaWg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    .to_string()
            })
    })
}

#[derive(Debug, Clone)]
struct SessionRecord {
    principal: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct FailureRecord {
    attempts: u8,
    window_start: Instant,
}

#[derive(Debug)]
pub struct AdminAuthGuard {
    account: Option<AdminAccountConfig>,
    hash_semaphore: Semaphore,
    sessions: RwLock<HashMap<[u8; 32], SessionRecord>>,
    failures: RwLock<HashMap<String, FailureRecord>>,
}

impl Default for AdminAuthGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAuthMode {
    CookieSession,
    BearerToken,
    LoopbackDev,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAuthInfo {
    pub mode: AdminAuthMode,
    pub principal: String,
}

/// Compact 24-byte `Copy` rejection enum avoiding `clippy::result_large_err` stack bloat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAuthError {
    CredentialsNotConfiguredOnServer,
    WanForbiddenWithoutToken,
    CsprngUnavailable,
    AuthBusy,
    Unauthorized(&'static str),
    RateLimited { retry_after_secs: u64 },
}

impl IntoResponse for AdminAuthError {
    fn into_response(self) -> Response {
        match self {
            Self::CredentialsNotConfiguredOnServer => (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "Admin credentials are not configured on this server (run `ipv6-audit init-admin`)"
                })),
            )
                .into_response(),
            Self::WanForbiddenWithoutToken => (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "ADMIN_USERNAME + ADMIN_PASSWORD_HASH must be configured to access /api/admin/* over WAN"
                })),
            )
                .into_response(),
            Self::CsprngUnavailable => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "OS CSPRNG unavailable" })),
            )
                .into_response(),
            Self::AuthBusy => (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "2")],
                Json(json!({ "error": "authentication verifier busy; please retry in 2 seconds" })),
            )
                .into_response(),
            Self::Unauthorized(msg) => (
                StatusCode::UNAUTHORIZED,
                [(
                    header::WWW_AUTHENTICATE,
                    "Bearer realm=\"ipv6-audit-admin\"",
                )],
                Json(json!({ "error": msg })),
            )
                .into_response(),
            Self::RateLimited { retry_after_secs } => {
                let retry_str = retry_after_secs.to_string();
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, retry_str.as_str())],
                    Json(json!({
                        "error": "too many failed sign-in attempts; subnet temporarily locked",
                        "retry_after_secs": retry_after_secs
                    })),
                )
                    .into_response()
            }
        }
    }
}

impl AdminAuthGuard {
    pub fn new() -> Self {
        #[cfg(not(test))]
        let account = match AdminAccountConfig::from_env() {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::error!(
                    target: "ipv6_audit::security",
                    error = %err,
                    "invalid admin account configuration"
                );
                None
            }
        };

        #[cfg(test)]
        let account = None;

        Self::with_account(account)
    }

    pub fn with_account(account: Option<AdminAccountConfig>) -> Self {
        Self {
            account,
            hash_semaphore: Semaphore::new(MAX_CONCURRENT_ARGON2_HASHES),
            sessions: RwLock::new(HashMap::new()),
            failures: RwLock::new(HashMap::new()),
        }
    }

    pub fn has_password_account(&self) -> bool {
        self.account.is_some()
    }

    fn subnet_key(client_ip: Option<IpAddr>) -> String {
        client_ip
            .and_then(AnonymizedSubnet::from_client_ip)
            .map(|s| s.cidr_string())
            .or_else(|| client_ip.map(|ip| ip.to_string()))
            .unwrap_or_else(|| "unknown-subnet".to_string())
    }

    fn check_rate_limit(&self, key: &str) -> Result<(), u64> {
        let Ok(guard) = self.failures.read() else {
            return Ok(());
        };
        if let Some(rec) = guard.get(key) {
            let elapsed = rec.window_start.elapsed();
            if elapsed < RATE_LIMIT_WINDOW && rec.attempts >= MAX_FAILED_ATTEMPTS {
                let retry_secs = RATE_LIMIT_WINDOW.saturating_sub(elapsed).as_secs().max(1);
                return Err(retry_secs);
            }
        }
        Ok(())
    }

    fn record_failure(&self, key: String) -> u8 {
        let Ok(mut guard) = self.failures.write() else {
            return 1;
        };
        if guard.len() >= MAX_TRACKED_SUBNETS {
            guard.retain(|_, v| v.window_start.elapsed() < RATE_LIMIT_WINDOW);
            if guard.len() >= MAX_TRACKED_SUBNETS {
                guard.clear();
            }
        }
        let now = Instant::now();
        let entry = guard.entry(key).or_insert(FailureRecord {
            attempts: 0,
            window_start: now,
        });
        if entry.window_start.elapsed() >= RATE_LIMIT_WINDOW {
            entry.attempts = 1;
            entry.window_start = now;
        } else {
            entry.attempts = entry.attempts.saturating_add(1);
        }
        entry.attempts
    }

    fn clear_failures(&self, key: &str) {
        if let Ok(mut guard) = self.failures.write() {
            guard.remove(key);
        }
    }

    fn validate_session_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let raw_hex = extract_session_cookie(headers)?;
        let id = decode_hex_32(raw_hex)?;
        let guard = self.sessions.read().ok()?;
        let rec = guard.get(&id)?;
        (Instant::now() < rec.expires_at).then(|| rec.principal.clone())
    }

    fn mint_session_cookie(
        &self,
        principal: String,
        is_https: bool,
    ) -> Result<String, AdminAuthError> {
        let mut raw_id = [0u8; 32];
        if rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut raw_id)
            .is_err()
        {
            return Err(AdminAuthError::CsprngUnavailable);
        }

        if let Ok(mut guard) = self.sessions.write() {
            let now = Instant::now();
            guard.retain(|_, rec| now < rec.expires_at);
            if guard.len() >= MAX_ACTIVE_ADMIN_SESSIONS {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, rec)| rec.expires_at)
                    .map(|(&k, _)| k)
                {
                    guard.remove(&oldest_key);
                }
            }
            guard.insert(
                raw_id,
                SessionRecord {
                    principal,
                    expires_at: now + SESSION_TTL,
                },
            );
        }

        let hex_token = encode_hex_32(&raw_id);
        let secure_attr = if is_https { "; Secure" } else { "" };
        Ok(format!(
            "{ADMIN_SESSION_COOKIE}={hex_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure_attr}",
            SESSION_TTL.as_secs()
        ))
    }

    /// Authenticates `username + password` (Argon2id) or optional M2M `token` and mints an `HttpOnly` cookie.
    pub async fn authenticate_and_mint_cookie(
        &self,
        expected_token: Option<&str>,
        username: Option<&str>,
        password: Option<&str>,
        provided_token: Option<&str>,
        client_ip: Option<IpAddr>,
        is_https: bool,
    ) -> Result<(String, String), AdminAuthError> {
        let rate_key = Self::subnet_key(client_ip);
        if let Err(retry_after_secs) = self.check_rate_limit(&rate_key) {
            return Err(AdminAuthError::RateLimited { retry_after_secs });
        }

        // Primary Path: Account ID + Salted Argon2id Passphrase (anti-enumeration protected)
        if username.is_some() || password.is_some() {
            let Some(account) = &self.account else {
                return Err(AdminAuthError::CredentialsNotConfiguredOnServer);
            };
            let user_clean = username.unwrap_or("").trim().to_ascii_lowercase();
            let pw_zeroizing = zeroize::Zeroizing::new(password.unwrap_or("").to_string());

            let Ok(_permit) = self.hash_semaphore.try_acquire() else {
                return Err(AdminAuthError::AuthBusy);
            };

            let user_matches = constant_time_str_eq(&account.username, &user_clean);
            let target_phc = if user_matches {
                account.password_hash.clone()
            } else {
                dummy_argon2id_phc().to_string()
            };

            let pw_matches = tokio::task::spawn_blocking(move || {
                verify_phc_password(pw_zeroizing.as_str(), &target_phc)
            })
            .await
            .unwrap_or(false);

            if !(user_matches && pw_matches) {
                let count = self.record_failure(rate_key.clone());
                tracing::warn!(
                    target: "ipv6_audit::security",
                    masked_subnet = %rate_key,
                    failed_attempts = count,
                    "rejected invalid admin sign-in attempt"
                );
                return Err(AdminAuthError::Unauthorized(
                    "invalid Account ID or Passphrase",
                ));
            }

            self.clear_failures(&rate_key);
            let principal = account.username.clone();
            let cookie = self.mint_session_cookie(principal.clone(), is_https)?;
            tracing::info!(
                target: "ipv6_audit::security",
                principal = %principal,
                masked_subnet = %rate_key,
                "admin session established"
            );
            return Ok((cookie, principal));
        }

        // Secondary Path: Optional M2M ADMIN_API_TOKEN fallback
        let Some(expected) = expected_token else {
            return Err(AdminAuthError::CredentialsNotConfiguredOnServer);
        };
        let raw_tok = provided_token.unwrap_or("").trim();
        if raw_tok.is_empty() || !constant_time_str_eq(expected, raw_tok) {
            let count = self.record_failure(rate_key.clone());
            tracing::warn!(
                target: "ipv6_audit::security",
                masked_subnet = %rate_key,
                failed_attempts = count,
                "rejected invalid admin token attempt"
            );
            return Err(AdminAuthError::Unauthorized("invalid admin token"));
        }

        self.clear_failures(&rate_key);
        let principal = "token-operator".to_string();
        let cookie = self.mint_session_cookie(principal.clone(), is_https)?;
        Ok((cookie, principal))
    }

    pub fn revoke_cookie(&self, headers: &HeaderMap, is_https: bool) -> String {
        if let Some(id) = extract_session_cookie(headers).and_then(decode_hex_32) {
            if let Ok(mut guard) = self.sessions.write() {
                guard.remove(&id);
            }
        }
        let secure_attr = if is_https { "; Secure" } else { "" };
        format!(
            "{ADMIN_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure_attr}"
        )
    }

    pub fn authorize_request(
        &self,
        expected_token: Option<&str>,
        headers: &HeaderMap,
        client_ip: Option<IpAddr>,
        unproxied_loopback: bool,
    ) -> Result<AdminAuthInfo, AdminAuthError> {
        let any_configured = self.account.is_some() || expected_token.is_some();
        if !any_configured {
            return if unproxied_loopback {
                Ok(AdminAuthInfo {
                    mode: AdminAuthMode::LoopbackDev,
                    principal: "loopback-dev".to_string(),
                })
            } else {
                Err(AdminAuthError::WanForbiddenWithoutToken)
            };
        }

        let rate_key = Self::subnet_key(client_ip);
        if let Err(retry_after_secs) = self.check_rate_limit(&rate_key) {
            return Err(AdminAuthError::RateLimited { retry_after_secs });
        }

        if let Some(principal) = self.validate_session_cookie(headers) {
            return Ok(AdminAuthInfo {
                mode: AdminAuthMode::CookieSession,
                principal,
            });
        }

        if let Some(expected) = expected_token {
            if let Some(provided) = extract_bearer_or_admin_token(headers) {
                if constant_time_str_eq(expected, provided) {
                    self.clear_failures(&rate_key);
                    return Ok(AdminAuthInfo {
                        mode: AdminAuthMode::BearerToken,
                        principal: "bearer-api".to_string(),
                    });
                }
                let count = self.record_failure(rate_key.clone());
                tracing::warn!(
                    target: "ipv6_audit::security",
                    masked_subnet = %rate_key,
                    failed_attempts = count,
                    "rejected invalid admin bearer token"
                );
                return Err(AdminAuthError::Unauthorized("invalid admin token"));
            }
        }

        Err(AdminAuthError::Unauthorized("authentication required"))
    }
}

pub fn has_csrf_admin_header(headers: &HeaderMap) -> bool {
    headers
        .get(ADMIN_CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(ADMIN_CSRF_VALUE))
}

fn extract_bearer_or_admin_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok);
            }
        }
    }
    headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<&str> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == ADMIN_SESSION_COOKIE {
                let v_trim = v.trim();
                if !v_trim.is_empty() {
                    return Some(v_trim);
                }
            }
        }
    }
    None
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    let mut out = [0u8; 32];
    for (out_byte, &[hi_raw, lo_raw]) in out.iter_mut().zip(pairs) {
        let hi = char::from(hi_raw).to_digit(16)? as u8;
        let lo = char::from(lo_raw).to_digit(16)? as u8;
        *out_byte = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_account_and_passphrase_policy_blocks_generic_ids_and_context_words() {
        assert!(validate_admin_username("admin").is_err());
        assert!(validate_admin_username("root").is_err());
        assert_eq!(
            validate_admin_username("TVN-NOC-Admin").as_deref(),
            Ok("tvn-noc-admin")
        );

        // Spaces allowed (>= 15 chars), never trimmed
        assert!(validate_admin_passphrase("tvn-noc-admin", "amber lotus mekong river 29").is_ok());

        // Rejects short (< 15 chars), repeated chars, username substring, and service context words
        assert!(validate_admin_passphrase("tvn-noc-admin", "short-pass-123").is_err());
        assert!(validate_admin_passphrase("tvn-noc-admin", "aaaaaaaaaaaaaaa").is_err());
        assert!(validate_admin_passphrase("tvn-noc-admin", "my-tvn-noc-admin-secret-99").is_err());
        assert!(validate_admin_passphrase("tvn-noc-admin", "Transvina-Secret-2026!").is_err());
    }

    #[tokio::test]
    async fn argon2id_account_lifecycle_verifies_and_rejects_wrong_credentials() {
        let phc = hash_admin_password_phc("tvn-noc-admin", "lotus-banyan-halong-9482")
            .expect("hash valid passphrase");
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));

        let guard = AdminAuthGuard::with_account(Some(AdminAccountConfig {
            username: "tvn-noc-admin".to_string(),
            password_hash: phc,
        }));

        let bad_user = guard
            .authenticate_and_mint_cookie(
                None,
                Some("unknown-operator"),
                Some("lotus-banyan-halong-9482"),
                None,
                None,
                true,
            )
            .await;
        assert!(matches!(bad_user, Err(AdminAuthError::Unauthorized(_))));

        let (set_cookie, principal) = guard
            .authenticate_and_mint_cookie(
                None,
                Some("TVN-NOC-ADMIN"),
                Some("lotus-banyan-halong-9482"),
                None,
                None,
                true,
            )
            .await
            .expect("valid credentials mint session");
        assert_eq!(principal, "tvn-noc-admin");
        assert!(set_cookie.contains("HttpOnly; SameSite=Strict"));

        let cookie_pair = set_cookie.split(';').next().unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::COOKIE, cookie_pair.parse().unwrap());

        let auth_info = guard
            .authorize_request(None, &hdrs, None, false)
            .expect("cookie session valid");
        assert_eq!(auth_info.mode, AdminAuthMode::CookieSession);
        assert_eq!(auth_info.principal, "tvn-noc-admin");
    }
}
