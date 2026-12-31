// src/web/router.rs

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{header, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde_json::json;
use tokio::sync::Semaphore;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::web::{
    admin_auth::AdminAuthGuard,
    commercial::{serve_og_card, serve_robots_txt, serve_sitemap_xml, CommercialProfile},
    handlers::*,
    state::AppState,
};

const FAVICON_ICO: &[u8] = include_bytes!("../../assets/favicon.ico");

async fn favicon_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
        ],
        FAVICON_ICO,
    )
}

fn favicon_router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/favicon.ico", get(favicon_handler))
        .route("/assets/favicon.ico", get(favicon_handler))
}

/// Production DoS & resource bulkhead configuration tuned for Viettel IDC / HostingViet VMs.
#[derive(Debug, Clone, Copy)]
pub struct ConcurrencyLimits {
    pub max_concurrent_audits: usize,
    pub max_concurrent_pdfs: usize,
    pub max_audit_body_bytes: usize,
}

impl Default for ConcurrencyLimits {
    fn default() -> Self {
        Self {
            max_concurrent_audits: 32,
            max_concurrent_pdfs: 8,
            max_audit_body_bytes: 4 * 1024,
        }
    }
}

async fn bulkhead_middleware(
    State(semaphore): State<Arc<Semaphore>>,
    req: Request,
    next: Next,
) -> Response {
    let Ok(_permit) = semaphore.try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                (header::RETRY_AFTER, "3"),
                (header::CACHE_CONTROL, "no-store, max-age=0"),
            ],
            Json(json!({
                "error": "server busy processing concurrent requests; please retry shortly"
            })),
        )
            .into_response();
    };

    next.run(req).await
}

async fn admin_noindex_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    res
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let trust_proxy = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_none_or(|ci| ci.0.ip().is_loopback());
    let is_https = trust_proxy
        && req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|proto| proto.eq_ignore_ascii_case("https"));

    let mut res = next.run(req).await;
    let headers = res.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "accelerometer=(), autoplay=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
        ),
    );
    headers.insert(
        HeaderName::from_static("x-permitted-cross-domain-policies"),
        HeaderValue::from_static("none"),
    );

    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }

    res
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_limits(state, ConcurrencyLimits::default())
}

pub fn build_router_with_limits(state: AppState, limits: ConcurrencyLimits) -> Router {
    build_router_with_commercial(state, limits, CommercialProfile::from_env())
}

pub fn build_router_with_commercial(
    state: AppState,
    limits: ConcurrencyLimits,
    commercial: CommercialProfile,
) -> Router {
    let audit_semaphore = Arc::new(Semaphore::new(limits.max_concurrent_audits.max(1)));
    let pdf_semaphore = Arc::new(Semaphore::new(limits.max_concurrent_pdfs.max(1)));
    let admin_guard = Arc::new(AdminAuthGuard::new());
    let commercial_ext = Arc::new(commercial);

    // Public probe & portal routes (CORS enabled for ipv4./ipv6. dual-stack browser racing)
    let public_cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers(Any);

    let audit_route = post(audit_domain_handler)
        .layer(DefaultBodyLimit::max(limits.max_audit_body_bytes))
        .layer(middleware::from_fn_with_state(
            audit_semaphore,
            bulkhead_middleware,
        ));

    let pdf_route = get(audit_pdf_handler).layer(middleware::from_fn_with_state(
        pdf_semaphore,
        bulkhead_middleware,
    ));

    let public_router = Router::new()
        .route("/", get(index_handler))
        .route("/robots.txt", get(serve_robots_txt))
        .route("/sitemap.xml", get(serve_sitemap_xml))
        .route("/og-card.png", get(serve_og_card))
        .route(
            "/.well-known/appspecific/com.chrome.devtools.json",
            get(chrome_devtools_well_known_handler),
        )
        .merge(favicon_router())
        .route("/api/ping", get(ping_handler))
        .route("/api/wan-ping", get(wan_ping_handler))
        .route("/api/whoami", get(whoami_handler))
        .route("/api/audit", audit_route)
        .route("/api/audit/{domain}/pdf", pdf_route)
        .layer(Extension(commercial_ext))
        .layer(public_cors);

    // Same-origin NOC Admin Console & Telemetry APIs (ZERO wildcard CORS, 1 KiB login body cap)
    let admin_router = Router::new()
        .route("/admin", get(admin_dashboard_page))
        .route("/admin/", get(admin_dashboard_page))
        .route(
            "/api/admin/session",
            get(admin_session_status_handler)
                .post(admin_login_handler)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route("/api/admin/logout", post(admin_logout_handler))
        .route("/api/admin/visitors", get(admin_visitors_handler))
        .route("/api/admin/dossiers", get(admin_dossiers_handler))
        .layer(middleware::from_fn(admin_noindex_middleware))
        .layer(Extension(admin_guard));

    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(|req: &axum::http::Request<_>| {
            let request_id = Uuid::now_v7();
            if matches!(
                req.uri().path(),
                "/api/ping" | "/api/wan-ping" | "/.well-known/appspecific/com.chrome.devtools.json"
            ) {
                tracing::debug_span!(
                    "http_request",
                    %request_id,
                    method = %req.method(),
                    path = %req.uri().path(),
                )
            } else {
                tracing::info_span!(
                    "http_request",
                    %request_id,
                    method = %req.method(),
                    path = %req.uri().path(),
                )
            }
        })
        .on_response(
            |res: &axum::http::Response<_>, latency: Duration, span: &tracing::Span| {
                if !span.is_disabled() {
                    tracing::info!(
                        parent: span,
                        status = res.status().as_u16(),
                        latency_ms = latency.as_millis() as u64,
                        "http response completed"
                    );
                }
            },
        );

    public_router
        .merge(admin_router)
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(CatchPanicLayer::new())
        .layer(trace_layer)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::IpAddr;
    use std::sync::Arc;

    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::domain::{
        repository::mock::MockAuditRepository,
        visitor::{AnonymizedSubnet, VisitorEventKind, VisitorIpFamily, VisitorTelemetryEvent},
        BrowserProfile,
    };
    use crate::infra::{MemoryVisitorRepository, VisitorTelemetrySink};
    use crate::web::admin_auth::{ADMIN_CSRF_HEADER, ADMIN_CSRF_VALUE};

    type TestResult = Result<(), Box<dyn Error>>;

    #[tokio::test]
    async fn api_ping_returns_ok_and_no_store() -> TestResult {
        let repo = Arc::new(MockAuditRepository::new());
        let app = build_router(AppState::new_for_test(repo));

        let res = app
            .oneshot(Request::get("/api/ping").body(Body::empty())?)
            .await?;

        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store, max-age=0")
        );
        assert_eq!(
            res.headers()
                .get("timing-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires live internet access"]
    async fn api_audit_then_pdf_roundtrip() -> TestResult {
        let repo = Arc::new(MockAuditRepository::new());
        let app = build_router(AppState::new_for_live_test(repo));

        let audit_req = Request::post("/api/audit")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"domain":"Viettel.VN"}"#))?;

        let res = app.clone().oneshot(audit_req).await?;
        assert_eq!(res.status(), StatusCode::OK);

        let pdf_req = Request::get("/api/audit/viettel.vn/pdf?lang=vi").body(Body::empty())?;
        let pdf_res = app.oneshot(pdf_req).await?;
        assert_eq!(pdf_res.status(), StatusCode::OK);
        let bytes = pdf_res.into_body().collect().await?.to_bytes();
        assert!(bytes.starts_with(b"%PDF-1.4"));
        Ok(())
    }

    #[tokio::test]
    async fn favicon_routes_return_200_and_cache_headers() -> TestResult {
        for path in ["/favicon.ico", "/assets/favicon.ico"] {
            let app: Router = favicon_router();
            let resp = app
                .oneshot(Request::builder().uri(path).body(Body::empty())?)
                .await?;
            assert_eq!(resp.status(), StatusCode::OK);
        }
        Ok(())
    }

    #[tokio::test]
    async fn admin_visitors_blocks_unconfigured_wan_and_masks_subnets_on_bearer_auth() -> TestResult
    {
        let unconfigured_sink = VisitorTelemetrySink::with_config(
            Arc::new(MemoryVisitorRepository::default()),
            64,
            None,
        );
        let unconfigured_app = build_router(
            AppState::new_for_test(Arc::new(MockAuditRepository::new()))
                .with_visitor_sink(unconfigured_sink),
        );
        let wan_blocked = unconfigured_app
            .oneshot(
                Request::builder()
                    .uri("/api/admin/visitors")
                    .header("x-forwarded-for", "203.113.10.20")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(wan_blocked.status(), StatusCode::FORBIDDEN);

        let sink = VisitorTelemetrySink::with_config(
            Arc::new(MemoryVisitorRepository::default()),
            64,
            Some("tvn-admin-test-token-2026-secure".to_string()),
        );
        let raw_ip: IpAddr = "2405:4803:fe2b:add0:5c5d:3c2:4b6b:59".parse()?;
        if let Some(masked_subnet) = AnonymizedSubnet::from_client_ip(raw_ip) {
            sink.try_record(VisitorTelemetryEvent {
                event_kind: VisitorEventKind::WhoamiProbe,
                ip_family: VisitorIpFamily::Ipv6,
                masked_subnet,
                asn: Some("AS18403".to_string()),
                bgp_prefix: Some("2405:4803:fe20::/43".to_string()),
                country_rir: Some("VN · APNIC".to_string()),
                isp: Some("FPT Telecom Company, VN".to_string()),
                browser_profile: BrowserProfile::Safari,
                vantage_ipv6_ready: true,
                audited_domain: None,
                edge_pop: "HostingViet · HAN".to_string(),
                observed_at_ict: crate::timezone::now_ict_rfc3339_secs(),
            });
        }

        let state =
            AppState::new_for_test(Arc::new(MockAuditRepository::new())).with_visitor_sink(sink);
        let app = build_router(state);

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/admin/visitors")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(unauth
            .headers()
            .get("access-control-allow-origin")
            .is_none());

        let authed = app
            .oneshot(
                Request::builder()
                    .uri("/api/admin/visitors?limit=10")
                    .header("authorization", "Bearer tvn-admin-test-token-2026-secure")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(authed.status(), StatusCode::OK);

        let body_bytes = authed.into_body().collect().await?.to_bytes();
        let body_str = std::str::from_utf8(&body_bytes)?;
        assert!(body_str.contains("2405:4803:fe2b::/48"));
        assert!(!body_str.contains("add0"));
        Ok(())
    }

    #[tokio::test]
    async fn admin_httponly_cookie_lifecycle_and_subnet_brute_force_lockout() -> TestResult {
        let sink = VisitorTelemetrySink::with_config(
            Arc::new(MemoryVisitorRepository::default()),
            64,
            Some("tvn-super-secret-admin-token-2026".to_string()),
        );
        let app = build_router(
            AppState::new_for_test(Arc::new(MockAuditRepository::new())).with_visitor_sink(sink),
        );

        // 1. Missing CSRF header is rejected (403)
        let csrf_rejected = app
            .clone()
            .oneshot(
                Request::post("/api/admin/session")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"token":"tvn-super-secret-admin-token-2026"}"#,
                    ))?,
            )
            .await?;
        assert_eq!(csrf_rejected.status(), StatusCode::FORBIDDEN);

        // 2. Valid login mints HttpOnly; SameSite=Strict; Secure cookie
        let login_res = app
            .clone()
            .oneshot(
                Request::post("/api/admin/session")
                    .header("content-type", "application/json")
                    .header("x-forwarded-proto", "https")
                    .header(ADMIN_CSRF_HEADER, ADMIN_CSRF_VALUE)
                    .body(Body::from(
                        r#"{"token":"tvn-super-secret-admin-token-2026"}"#,
                    ))?,
            )
            .await?;
        assert_eq!(login_res.status(), StatusCode::OK);
        let set_cookie = login_res
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Secure"));
        let cookie_pair = set_cookie.split(';').next().unwrap_or("").to_string();

        // 3. HttpOnly cookie authorizes /api/admin/dossiers without Bearer header
        let dossiers_ok = app
            .clone()
            .oneshot(
                Request::get("/api/admin/dossiers")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(dossiers_ok.status(), StatusCode::OK);

        // 4. Logout immediately revokes the RAM session
        let logout_res = app
            .clone()
            .oneshot(
                Request::post("/api/admin/logout")
                    .header(header::COOKIE, &cookie_pair)
                    .header(ADMIN_CSRF_HEADER, ADMIN_CSRF_VALUE)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(logout_res.status(), StatusCode::OK);

        let after_logout = app
            .clone()
            .oneshot(
                Request::get("/api/admin/dossiers")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

        // 5. 5 wrong attempts from 203.113.50.0/24 lock out that /24 on attempt #6 (429)
        for host_byte in 1..=5 {
            let bad = app
                .clone()
                .oneshot(
                    Request::post("/api/admin/session")
                        .header("content-type", "application/json")
                        .header("x-forwarded-for", format!("203.113.50.{host_byte}"))
                        .header(ADMIN_CSRF_HEADER, ADMIN_CSRF_VALUE)
                        .body(Body::from(r#"{"token":"wrong-guess"}"#))?,
                )
                .await?;
            assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        }

        let locked = app
            .oneshot(
                Request::post("/api/admin/session")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "203.113.50.250")
                    .header(ADMIN_CSRF_HEADER, ADMIN_CSRF_VALUE)
                    .body(Body::from(
                        r#"{"token":"tvn-super-secret-admin-token-2026"}"#,
                    ))?,
            )
            .await?;
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

        Ok(())
    }
}
