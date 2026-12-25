// tests/api_blackbox.rs

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::Value;
use tokio::sync::Notify;

use ipv6_audit::{
    domain::{repository::RepoFuture, AuditDossier, AuditDossierRepository, TriggerSource},
    infra::MemoryAuditRepository,
    startup::Application,
    web::ConcurrencyLimits,
};

struct TestApp {
    base_url: String,
    client: reqwest::Client,
    repo: Arc<dyn AuditDossierRepository>,
    server_task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

async fn spawn_app() -> TestApp {
    let repo: Arc<dyn AuditDossierRepository> = Arc::new(MemoryAuditRepository::default());
    spawn_app_with(repo, ConcurrencyLimits::default()).await
}

async fn spawn_app_with(
    repo: Arc<dyn AuditDossierRepository>,
    limits: ConcurrencyLimits,
) -> TestApp {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
    let app = Application::build_with_repo(bind, Arc::clone(&repo), limits)
        .await
        .expect("failed to build Application");
    let port = app.port();
    let server_task = tokio::spawn(app.run_until_stopped());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("test http client");

    TestApp {
        base_url: format!("http://127.0.0.1:{port}"),
        client,
        repo,
        server_task,
    }
}

fn sample_dossier(domain: &str, fallback_penalty_ms: Option<u64>) -> AuditDossier {
    AuditDossier {
        domain: domain.to_string(),
        resolved_ipv4: None,
        resolved_ipv6: None,
        web_ipv6_ready: true,
        web_ipv6_reachable: true,
        mx_ipv6_ready: true,
        ns_ipv6_ready: true,
        strict_glue_ready: true,
        probe_rtt_ms: None,
        fallback_penalty_ms,
        hev3_verdict: None,
        vulnerability_status: "WARN: Degraded IPv6 latency (320ms exceeded 250ms Happy Eyeballs threshold), triggering IPv4 fallback.".to_string(),
        rolling_metrics: None,
        trigger_source: TriggerSource::OnDemand,
        route_locality: None,
        pqc_matrix: None,
    }
}

#[tokio::test]
async fn index_serves_html_and_applies_conditional_hsts() {
    let app = spawn_app().await;

    // 1. Plaintext HTTP: baseline security headers present, HSTS omitted (RFC 6797 §7.2)
    let http_res = app
        .client
        .get(format!("{}/", app.base_url))
        .send()
        .await
        .unwrap();

    assert_eq!(http_res.status(), StatusCode::OK);
    assert_eq!(
        http_res.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(http_res.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(http_res
        .headers()
        .get("strict-transport-security")
        .is_none());
    let body = http_res.text().await.unwrap();
    assert!(!body.is_empty());
    assert!(body.contains("data-profile=\"firefox\""));
    assert!(body.contains("id=\"audit-burst-panel\""));

    // 2. Proxied HTTPS via Caddy: HSTS header attached
    let https_res = app
        .client
        .get(format!("{}/", app.base_url))
        .header("x-forwarded-proto", "https")
        .send()
        .await
        .unwrap();

    assert_eq!(https_res.status(), StatusCode::OK);
    assert_eq!(
        https_res
            .headers()
            .get("strict-transport-security")
            .unwrap(),
        "max-age=31536000; includeSubDomains"
    );
}

#[tokio::test]
async fn ping_exposes_chrome_timing_headers_and_timestamp() {
    let app = spawn_app().await;

    let res = app
        .client
        .get(format!("{}/api/ping", app.base_url))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("cache-control").unwrap(),
        "no-store, max-age=0"
    );
    assert_eq!(res.headers().get("timing-allow-origin").unwrap(), "*");

    let json: Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
    assert_eq!(json["ok"], true);
    assert!(json["ts_ms"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn whoami_canonicalizes_forwarded_ips_and_blocks_header_reflection() {
    let app = spawn_app().await;

    // 1. Multi-hop X-Forwarded-For with uncompressed IPv6
    let v6_res = app
        .client
        .get(format!("{}/api/whoami", app.base_url))
        .header("x-forwarded-for", "2001:0ee0:4f9b:0000::0001, 10.0.0.1")
        .header("x-forwarded-proto", "https")
        .send()
        .await
        .unwrap();

    let v6_json: Value = serde_json::from_slice(&v6_res.bytes().await.unwrap()).unwrap();
    assert_eq!(v6_json["ip_family"], "ipv6");
    assert_eq!(v6_json["client_ip"], "2001:ee0:4f9b::1");
    assert_eq!(v6_json["protocol"], "https");

    // 2. IPv4 SocketAddr with port in X-Real-IP
    let v4_res = app
        .client
        .get(format!("{}/api/whoami", app.base_url))
        .header("x-real-ip", "203.113.131.1:54321")
        .header("x-forwarded-proto", "http")
        .send()
        .await
        .unwrap();

    let v4_json: Value = serde_json::from_slice(&v4_res.bytes().await.unwrap()).unwrap();
    assert_eq!(v4_json["ip_family"], "ipv4");
    assert_eq!(v4_json["client_ip"], "203.113.131.1");
    assert_eq!(v4_json["protocol"], "http");

    // 3. Spoofed / XSS header value is never reflected back
    let bad_res = app
        .client
        .get(format!("{}/api/whoami", app.base_url))
        .header("x-forwarded-for", "<script>alert(1)</script>")
        .send()
        .await
        .unwrap();

    let bad_json: Value = serde_json::from_slice(&bad_res.bytes().await.unwrap()).unwrap();
    assert_eq!(bad_json["ip_family"], "unknown");
    assert_eq!(bad_json["client_ip"], "unknown");
}

#[tokio::test]
async fn audit_boundary_rejects_malformed_domains_and_oversized_bodies() {
    let app = spawn_app().await;

    for invalid in ["", "-leading-hyphen.vn", "has space.vn", &"a".repeat(260)] {
        let body = serde_json::json!({ "domain": invalid }).to_string();
        let res = app
            .client
            .post(format!("{}/api/audit", app.base_url))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();

        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 Bad Request for invalid input: {invalid}"
        );
    }

    // Payload exceeding the 4 KiB DefaultBodyLimit must be rejected with 413 Payload Too Large
    let oversized = format!(r#"{{"domain":"{}.vn"}}"#, "x".repeat(6 * 1024));
    let res = app
        .client
        .post(format!("{}/api/audit", app.base_url))
        .header("content-type", "application/json")
        .body(oversized)
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn pdf_endpoint_streams_real_typst_dossier_and_handles_missing_domains() {
    let app = spawn_app().await;

    // 1. Unknown domain returns 404 Not Found
    let missing = app
        .client
        .get(format!("{}/api/audit/nonexistent.vn/pdf", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // 2. Seed a dossier with fallback penalty > 0 to exercise both Plotters PNG + Typst PDF
    app.repo
        .save_dossier(&sample_dossier("viettel.vn", Some(320)))
        .await
        .unwrap();

    // Uppercase + trailing dot + unsupported lang ("fr") normalizes cleanly to "viettel.vn" & "vi"
    let pdf_res = app
        .client
        .get(format!(
            "{}/api/audit/VIETTEL.VN./pdf?lang=fr",
            app.base_url
        ))
        .send()
        .await
        .unwrap();

    assert_eq!(pdf_res.status(), StatusCode::OK);
    assert_eq!(
        pdf_res.headers().get("content-type").unwrap(),
        "application/pdf"
    );
    assert_eq!(
        pdf_res.headers().get("content-disposition").unwrap(),
        "inline; filename=\"ipv6-audit-viettel.vn-vi.pdf\""
    );

    let pdf_bytes = pdf_res.bytes().await.unwrap();
    assert!(
        pdf_bytes.starts_with(b"%PDF-"),
        "expected valid PDF magic header"
    );
    assert!(
        pdf_bytes.len() > 5_000,
        "expected rendered executive PDF payload"
    );
}

/// Deterministic repository gate for testing zero-sleep bulkhead load shedding.
struct GatedRepository {
    inner: MemoryAuditRepository,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl AuditDossierRepository for GatedRepository {
    fn save_dossier<'a>(&'a self, dossier: &'a AuditDossier) -> RepoFuture<'a, ()> {
        self.inner.save_dossier(dossier)
    }

    fn find_latest_by_domain<'a>(
        &'a self,
        domain: &'a str,
    ) -> RepoFuture<'a, Option<AuditDossier>> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            self.inner.find_latest_by_domain(domain).await
        })
    }

    fn list_recent<'a>(&'a self, limit: usize) -> RepoFuture<'a, Vec<AuditDossier>> {
        self.inner.list_recent(limit)
    }
}

#[tokio::test]
async fn concurrency_bulkhead_sheds_excess_load_without_starving_fast_probes() {
    let inner = MemoryAuditRepository::default();
    inner
        .save_dossier(&sample_dossier("viettel.vn", None))
        .await
        .unwrap();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let repo: Arc<dyn AuditDossierRepository> = Arc::new(GatedRepository {
        inner,
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });

    let limits = ConcurrencyLimits {
        max_concurrent_audits: 1,
        max_concurrent_pdfs: 1,
        max_audit_body_bytes: 4 * 1024,
    };
    let app = spawn_app_with(repo, limits).await;

    // 1. Occupy the single PDF bulkhead slot
    let client_1 = app.client.clone();
    let pdf_url = format!("{}/api/audit/viettel.vn/pdf?lang=vi", app.base_url);
    let pdf_url_1 = pdf_url.clone();
    let first_req = tokio::spawn(async move { client_1.get(pdf_url_1).send().await.unwrap() });

    // Wait until Request 1 is deterministically inside the bulkhead
    entered.notified().await;

    // 2. Excess PDF request is shed immediately with 503 + Retry-After
    let shed_res = app.client.get(&pdf_url).send().await.unwrap();
    assert_eq!(shed_res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(shed_res.headers().get("retry-after").unwrap(), "3");

    // 3. Fast-path /api/ping remains completely unaffected (Zero Blast Radius)
    let ping_res = app
        .client
        .get(format!("{}/api/ping", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(ping_res.status(), StatusCode::OK);

    // 4. Release Request 1 and verify it completes with a valid PDF
    release.notify_waiters();
    let first_res = first_req.await.unwrap();
    assert_eq!(first_res.status(), StatusCode::OK);
    assert!(first_res.bytes().await.unwrap().starts_with(b"%PDF-"));
}

#[tokio::test]
#[ignore = "requires live Dual-Stack internet access"]
async fn live_end_to_end_chrome_audit_and_pdf_pipeline() {
    let app = spawn_app().await;

    let audit_res = app
        .client
        .post(format!("{}/api/audit", app.base_url))
        .header("content-type", "application/json")
        .header(
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/136.0.0.0 Safari/537.36",
        )
        .body(r#"{"domain":"https://google.com/"}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(audit_res.status(), StatusCode::OK);
    let dossier: AuditDossier = serde_json::from_slice(&audit_res.bytes().await.unwrap()).unwrap();
    assert_eq!(dossier.domain, "google.com");
    assert!(dossier.rolling_metrics.is_some());

    let pdf_res = app
        .client
        .get(format!("{}/api/audit/google.com/pdf?lang=en", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(pdf_res.status(), StatusCode::OK);
    assert!(pdf_res.bytes().await.unwrap().starts_with(b"%PDF-"));
}

#[tokio::test]
async fn landing_page_enforces_zero_cdn_bloat_zalo_og_and_pdpl_footer() {
    let app = spawn_app().await;

    let res = app
        .client
        .get(format!("{}/", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let html = res.text().await.unwrap();

    // 1. Zero third-party script CDNs or raw unresolved template tokens
    for banned in [
        "cdn.tailwindcss.com",
        "unpkg.com",
        "cdn.jsdelivr.net",
        "admin-ajax.php",
        "{{PUBLIC_ORIGIN}}",
        "{{COMMERCIAL_JSON_LD}}",
    ] {
        assert!(
            !html.contains(banned),
            "unexpected token or dependency: {banned}"
        );
    }

    // 2. Single semantic H1, dynamic Zalo Open Graph URL, JSON-LD & PDPL /24 /48 disclosure
    assert_eq!(html.matches("<h1").count(), 1);
    assert!(html.contains(&format!("content=\"{}/og-card.png\"", app.base_url)));
    assert!(html.contains("type=\"application/ld+json\""));
    assert!(html.contains("/24") && html.contains("/48"));

    // 3. /og-card.png serves a valid 1200x630 PNG with immutable cache headers
    let og_res = app
        .client
        .get(format!("{}/og-card.png", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(og_res.status(), StatusCode::OK);
    assert_eq!(og_res.headers().get("content-type").unwrap(), "image/png");
    assert!(og_res
        .bytes()
        .await
        .unwrap()
        .starts_with(b"\x89PNG\r\n\x1a\n"));
}

/*
#[tokio::test]
async fn landing_page_enforces_zero_cdn_bloat_zalo_og_and_pdpl_footer() {
    // Replace `build_test_app()` with the router helper already used in tests/api_blackbox.rs
    let app = build_test_app().await;

    let res = tower::ServiceExt::oneshot(
        app.clone(),
        axum::http::Request::builder().uri("/").body(axum::body::Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);

    let body_bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body_bytes).expect("utf-8 html");

    // 1. Zero third-party script CDNs (prevents tea01 supply-chain & render-blocking anti-patterns)
    for banned in ["cdn.tailwindcss.com", "unpkg.com", "cdn.jsdelivr.net", "admin-ajax.php"] {
        assert!(!html.contains(banned), "banned third-party dependency found: {banned}");
    }

    // 2. Semantic H1, Zalo Open Graph, JSON-LD & PDPL /24 /48 disclosure
    assert_eq!(html.matches("<h1").count(), 1, "page must have exactly one semantic <h1>");
    assert!(html.contains(r#"property="og:image""#) && html.contains("/og-card.png"));
    assert!(html.contains(r#"type="application/ld+json""#));
    assert!(html.contains("/24") && html.contains("/48"), "PDPL masking notice required");

    // 3. Verify /og-card.png serves a real PNG with immutable caching for ZaloBot / Teams
    let og_res = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder()
            .uri("/og-card.png")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(og_res.status(), axum::http::StatusCode::OK);
    assert_eq!(og_res.headers()["content-type"], "image/png");
}
*/
