// src/web/commercial.rs

#![forbid(unsafe_code)]

use std::env;
use std::io::Cursor;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Extension, Request},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use image::{ImageFormat, Rgb, RgbImage};
use serde::Serialize;

use crate::report::ReportLang;

const APP_NAME: &str = env!("CARGO_PKG_NAME");
const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const APP_VERSION_RAW: &str = env!("CARGO_PKG_VERSION");

/// Concise (`< 150` chars) CISO-first Bilingual SEO meta descriptions avoiding Google SERP truncation.
pub const META_DESC_VI: &str = "Kiểm toán 6 cổng IPv6-Only (QĐ 3369/QĐ-BKHCN), Bẫy QUIC, Glue TLD & Hậu lượng tử TCVN (ML-KEM · QĐ 125, 1226/QĐ-TTg) — xuất PDF điều hành tức thì.";
pub const META_DESC_EN: &str = "6-Gate IPv6-Only (Decision 3369), QUIC Trap, TLD Glue & TCVN Post-Quantum (ML-KEM · RFC 10024) enterprise audit from Hanoi with instant Typst PDFs.";

pub const OG_DESC_VI: &str = "Kiểm toán 6 cổng IPv6-Only (QĐ 3369), Bẫy QUIC, Glue TLD & mật mã Hậu lượng tử TCVN (ML-KEM) — kết xuất hồ sơ PDF điều hành từ Hà Nội.";
pub const OG_DESC_EN: &str = "Audit 6-Gate IPv6-Only readiness, QUIC Traps, TLD Glue & 4-leg TCVN Post-Quantum (ML-KEM) from Hanoi with board-ready Typst PDF dossiers.";

const OG_ALT_VI: &str =
    "Biểu đồ kiểm toán 6 cổng IPv6-Only, Happy Eyeballs v3 HTTP/3 QUIC & Hậu lượng tử TCVN (ML-KEM)";
const OG_ALT_EN: &str = "6-Gate Happy Eyeballs v3, HTTP/3 QUIC & TCVN ML-KEM Waterfall";

const JSON_LD_DESC_VI: &str = "Công cụ kiểm toán 6 cổng IPv6-Only (QĐ 3369/QĐ-BKHCN), Happy Eyeballs v3 (HTTP/3 QUIC) và Mật mã Hậu lượng tử TCVN (QĐ 125 & 1226/QĐ-TTg · ML-KEM).";
const JSON_LD_DESC_EN: &str = "Enterprise 6-Gate IPv6-Only (Decision 3369/QĐ-BKHCN), Happy Eyeballs v3 (HTTP/3 QUIC), and TCVN Post-Quantum (ML-KEM · RFC 10024) readiness auditor.";

/// Pure 12-Factor commercial & legal identity loaded strictly from `TRANSVINA_*` env vars.
/// Contains zero hardcoded corporate defaults—unset fields remain `None` (vendor-neutral OSS mode).
#[derive(Debug, Clone, Default)]
pub struct CommercialProfile {
    pub public_origin: Option<String>,
    pub brand_name: Option<String>,
    pub legal_name: Option<String>,
    pub tax_id: Option<String>,
    pub address_vi: Option<String>,
    pub address_en: Option<String>,
    pub hotline_display: Option<String>,
    pub hotline_tel_uri: Option<String>,
    pub zalo_url: Option<String>,
    pub noc_email: Option<String>,
    fixed_html_vi_cache: OnceLock<Bytes>,
    fixed_html_en_cache: OnceLock<Bytes>,
    og_png_cache: OnceLock<Bytes>,
}

impl CommercialProfile {
    #[must_use]
    pub fn from_env() -> Self {
        let hotline_raw = env_non_empty("TRANSVINA_HOTLINE");
        let hotline_tel_uri = hotline_raw
            .as_deref()
            .and_then(sanitize_tel_digits)
            .map(|digits| format!("tel:{digits}"));
        let hotline_display = if hotline_tel_uri.is_some() {
            hotline_raw
        } else {
            None
        };

        Self {
            public_origin: env_non_empty("TRANSVINA_PUBLIC_ORIGIN")
                .as_deref()
                .and_then(sanitize_http_url),
            brand_name: env_non_empty("TRANSVINA_BRAND_NAME"),
            legal_name: env_non_empty("TRANSVINA_LEGAL_NAME"),
            tax_id: env_non_empty("TRANSVINA_TAX_ID"),
            address_vi: env_non_empty("TRANSVINA_ADDRESS_VI"),
            address_en: env_non_empty("TRANSVINA_ADDRESS_EN"),
            hotline_display,
            hotline_tel_uri,
            zalo_url: env_non_empty("TRANSVINA_ZALO_URL")
                .as_deref()
                .and_then(sanitize_http_url),
            noc_email: env_non_empty("TRANSVINA_NOC_EMAIL").filter(|e| is_safe_email(e)),
            fixed_html_vi_cache: OnceLock::new(),
            fixed_html_en_cache: OnceLock::new(),
            og_png_cache: OnceLock::new(),
        }
    }

    #[must_use]
    pub fn has_contact_channels(&self) -> bool {
        self.zalo_url.is_some() || self.hotline_tel_uri.is_some() || self.noc_email.is_some()
    }

    #[must_use]
    pub fn has_entity_metadata(&self) -> bool {
        self.legal_name.is_some() || self.tax_id.is_some() || self.address_vi.is_some()
    }

    #[must_use]
    pub fn effective_site_name(&self) -> &str {
        self.brand_name.as_deref().unwrap_or(APP_NAME)
    }

    /// Resolves the canonical dual-stack origin (`TRANSVINA_PUBLIC_ORIGIN` when set, else validated
    /// request origin with loopback-gated `X-Forwarded-Proto` and `ipv4.`/`ipv6.` prefix stripping).
    #[must_use]
    pub fn resolve_canonical_origin(
        &self,
        headers: &HeaderMap,
        connect_ip: Option<IpAddr>,
    ) -> String {
        if let Some(fixed) = self.public_origin.as_deref() {
            return fixed.to_string();
        }
        resolve_request_origin_with_peer(headers, connect_ip, true)
    }

    /// Backward-compatible Vietnamese (`ReportLang::Vi`) HTML renderer.
    #[must_use]
    pub fn render_index_bytes(&self, template: &'static str, headers: &HeaderMap) -> Bytes {
        self.render_index_bytes_with_lang(template, headers, None, ReportLang::Vi)
    }

    /// Serves pre-compiled O(1) `Bytes` per language (`ReportLang::Vi` | `ReportLang::En`) when
    /// `TRANSVINA_PUBLIC_ORIGIN` is configured, or compiles dynamically from validated headers in dev/CI.
    #[must_use]
    pub fn render_index_bytes_with_lang(
        &self,
        template: &'static str,
        headers: &HeaderMap,
        connect_ip: Option<IpAddr>,
        lang: ReportLang,
    ) -> Bytes {
        if let Some(fixed_origin) = self.public_origin.as_deref() {
            let slot = match lang {
                ReportLang::Vi => &self.fixed_html_vi_cache,
                ReportLang::En => &self.fixed_html_en_cache,
            };
            return slot
                .get_or_init(|| {
                    Bytes::from(self.compile_html_with_lang(template, fixed_origin, lang))
                })
                .clone();
        }
        let dynamic_origin = resolve_request_origin_with_peer(headers, connect_ip, true);
        Bytes::from(self.compile_html_with_lang(template, &dynamic_origin, lang))
    }

    #[must_use]
    pub fn compile_html(&self, template: &str, origin: &str) -> String {
        self.compile_html_with_lang(template, origin, ReportLang::Vi)
    }

    #[must_use]
    pub fn compile_html_with_lang(&self, template: &str, origin: &str, lang: ReportLang) -> String {
        let site_name = self.effective_site_name();
        let is_en = matches!(lang, ReportLang::En);

        let (
            html_lang,
            page_title,
            meta_desc,
            canonical_url,
            og_locale,
            og_alt_locale,
            og_desc,
            og_alt,
        ) = if is_en {
            (
                "en",
                format!(
                    "{site_name} — 6-Gate IPv6-Only (Decision 3369), HEv3 HTTP/3 & TCVN Post-Quantum (ML-KEM) Audit"
                ),
                META_DESC_EN,
                format!("{origin}/?lang=en"),
                "en_US",
                "vi_VN",
                OG_DESC_EN,
                OG_ALT_EN,
            )
        } else {
            (
                "vi",
                format!(
                    "{site_name} — Kiểm toán 6 Cổng IPv6-Only (QĐ 3369/QĐ-BKHCN), HEv3 HTTP/3 & Hậu lượng tử TCVN (ML-KEM)"
                ),
                META_DESC_VI,
                format!("{origin}/"),
                "vi_VN",
                "en_US",
                OG_DESC_VI,
                OG_ALT_VI,
            )
        };

        let json_ld = escape_json_for_html_script(&self.build_json_ld_for_lang(origin, lang));
        let client_json = escape_json_for_html_script(&self.build_client_config_json());

        let public_host = extract_host_from_origin(origin);
        let brand_host_html = format_brand_host_html(public_host);

        template
            .replace("{{HTML_LANG}}", html_lang)
            .replace("{{APP_VERSION}}", APP_VERSION)
            .replace("{{OG_SITE_NAME}}", &escape_html(site_name))
            .replace("{{PAGE_TITLE}}", &escape_html(&page_title))
            .replace("{{META_DESCRIPTION}}", &escape_html(meta_desc))
            .replace("{{CANONICAL_URL}}", &escape_html(&canonical_url))
            .replace("{{OG_LOCALE}}", og_locale)
            .replace("{{OG_LOCALE_ALT}}", og_alt_locale)
            .replace("{{OG_DESCRIPTION}}", &escape_html(og_desc))
            .replace("{{OG_IMAGE_ALT}}", &escape_html(og_alt))
            .replace("{{PUBLIC_ORIGIN}}", &escape_html(origin))
            .replace("{{PUBLIC_HOST}}", &escape_html(public_host))
            .replace("{{BRAND_HOST_HTML}}", &brand_host_html)
            .replace("{{COMMERCIAL_JSON_LD}}", &json_ld)
            .replace("{{COMMERCIAL_CLIENT_JSON}}", &client_json)
    }

    /// Serializes Schema.org `@graph` (`WebApplication` + optional `Organization`) for default Vietnamese.
    #[must_use]
    pub fn build_json_ld(&self, origin: &str) -> String {
        self.build_json_ld_for_lang(origin, ReportLang::Vi)
    }

    /// Serializes localized Schema.org `@graph` (`WebApplication` + optional `Organization`).
    /// Never emits empty `"taxID": ""` or unconfigured corporate fields.
    #[must_use]
    pub fn build_json_ld_for_lang(&self, origin: &str, lang: ReportLang) -> String {
        let is_en = matches!(lang, ReportLang::En);
        let app_id = format!("{origin}/#webapp");
        let org_id = format!("{origin}/#organization");
        let app_url = if is_en {
            format!("{origin}/?lang=en")
        } else {
            format!("{origin}/")
        };
        let site_name = self.effective_site_name();

        let mut graph = Vec::with_capacity(2);
        let provider_ref = if let Some(legal) = self.legal_name.as_deref() {
            let street_opt = if is_en {
                self.address_en.as_deref().or(self.address_vi.as_deref())
            } else {
                self.address_vi.as_deref()
            };
            let address = street_opt.map(|street| PostalAddress {
                schema_type: "PostalAddress",
                address_country: "VN",
                street_address: street,
            });
            graph.push(JsonLdNode::Organization {
                id: &org_id,
                name: legal,
                alternate_name: self.brand_name.as_deref(),
                url: origin,
                email: self.noc_email.as_deref(),
                telephone: self.hotline_display.as_deref(),
                tax_id: self.tax_id.as_deref(),
                address,
            });
            Some(EntityRef { id: &org_id })
        } else {
            None
        };

        graph.push(JsonLdNode::WebApplication {
            id: &app_id,
            name: site_name,
            software_version: APP_VERSION_RAW,
            url: &app_url,
            application_category: "SecurityApplication",
            operating_system: "All",
            in_language: ["vi-VN", "en-US"],
            area_served: "VN",
            description: if is_en {
                JSON_LD_DESC_EN
            } else {
                JSON_LD_DESC_VI
            },
            provider: provider_ref,
            offers: OfferNode {
                schema_type: "Offer",
                price: "0",
                price_currency: "VND",
            },
        });

        let payload = JsonLdRoot {
            context: "https://schema.org",
            graph,
        };

        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
    }

    /// Builds `robots.txt`, preventing duplicate indexing on `ipv4.*`/`ipv6.*` probe hosts
    /// while advertising `/sitemap.xml` on the canonical dual-stack portal.
    #[must_use]
    pub fn build_robots_txt(
        &self,
        canonical_origin: &str,
        is_single_stack_probe_host: bool,
    ) -> String {
        if is_single_stack_probe_host {
            return "User-agent: *\nDisallow: /\n".to_string();
        }
        format!(
            "User-agent: *\nAllow: /\nAllow: /og-card.png\nAllow: /favicon.ico\nDisallow: /admin\nDisallow: /api/\n\nSitemap: {canonical_origin}/sitemap.xml\n"
        )
    }

    /// Builds a bilingual `sitemap.xml` with reciprocal `xhtml:link rel="alternate" hreflang="vi|en|x-default"`.
    #[must_use]
    pub fn build_sitemap_xml(&self, canonical_origin: &str) -> String {
        let esc = escape_html(canonical_origin);
        let vi_url = format!("{esc}/");
        let en_url = format!("{esc}/?lang=en");
        format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"\n",
                "        xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n",
                "  <url>\n",
                "    <loc>{vi}</loc>\n",
                "    <xhtml:link rel=\"alternate\" hreflang=\"vi\" href=\"{vi}\"/>\n",
                "    <xhtml:link rel=\"alternate\" hreflang=\"en\" href=\"{en}\"/>\n",
                "    <xhtml:link rel=\"alternate\" hreflang=\"x-default\" href=\"{vi}\"/>\n",
                "    <changefreq>weekly</changefreq>\n",
                "    <priority>1.0</priority>\n",
                "  </url>\n",
                "  <url>\n",
                "    <loc>{en}</loc>\n",
                "    <xhtml:link rel=\"alternate\" hreflang=\"vi\" href=\"{vi}\"/>\n",
                "    <xhtml:link rel=\"alternate\" hreflang=\"en\" href=\"{en}\"/>\n",
                "    <xhtml:link rel=\"alternate\" hreflang=\"x-default\" href=\"{vi}\"/>\n",
                "    <changefreq>weekly</changefreq>\n",
                "    <priority>0.9</priority>\n",
                "  </url>\n",
                "</urlset>\n"
            ),
            vi = vi_url,
            en = en_url
        )
    }

    fn build_client_config_json(&self) -> String {
        let cfg = ClientCommercialConfig {
            has_contacts: self.has_contact_channels(),
            has_entity: self.has_entity_metadata(),
            brand_name: self.brand_name.as_deref(),
            legal_name: self.legal_name.as_deref(),
            tax_id: self.tax_id.as_deref(),
            address_vi: self.address_vi.as_deref(),
            address_en: self.address_en.as_deref(),
            hotline_display: self.hotline_display.as_deref(),
            hotline_tel_uri: self.hotline_tel_uri.as_deref(),
            zalo_url: self.zalo_url.as_deref(),
            noc_email: self.noc_email.as_deref(),
        };
        serde_json::to_string(&cfg)
            .unwrap_or_else(|_| r#"{"has_contacts":false,"has_entity":false}"#.to_string())
    }

    #[must_use]
    pub fn og_card_png_bytes(&self) -> Bytes {
        self.og_png_cache
            .get_or_init(|| Bytes::from(generate_og_card_png(self.effective_site_name())))
            .clone()
    }
}

/// True when `Host` begins with `ipv4.` or `ipv6.` (single-stack probe subdomains).
#[must_use]
pub fn is_single_stack_probe_host_header(headers: &HeaderMap) -> bool {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|h| h.get(..5))
        .is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("ipv4.") || prefix.eq_ignore_ascii_case("ipv6.")
        })
}

fn extract_host_from_origin(origin: &str) -> &str {
    let without_scheme = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let authority = without_scheme.split('/').next().unwrap_or("localhost");
    let host = if !authority.starts_with('[') {
        authority.split(':').next().unwrap_or(authority)
    } else {
        authority
    };
    if !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        host
    } else {
        "localhost"
    }
}

fn format_brand_host_html(host: &str) -> String {
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return format!(r#"<span class="cy">{}</span>"#, escape_html(host));
    }
    let parts: Vec<&str> = host.split('.').collect();
    match parts.as_slice() {
        [first, last] => format!(
            r#"<span class="cy">{}</span><span class="mut">.{}</span>"#,
            escape_html(first),
            escape_html(last)
        ),
        [first, middle @ .., last] => format!(
            r#"<span class="cy">{}</span>.{}<span class="mut">.{}</span>"#,
            escape_html(first),
            escape_html(&middle.join(".")),
            escape_html(last)
        ),
        _ => escape_html(host),
    }
}

/// `GET /og-card.png` — Serves a cached `1200x630` 6-Gate Waterfall PNG from RAM for Zalo & Teams.
pub async fn serve_og_card(Extension(commercial): Extension<Arc<CommercialProfile>>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
        ],
        commercial.og_card_png_bytes(),
    )
        .into_response()
}

/// `GET /robots.txt` — Directs crawlers to `/sitemap.xml` while excluding `/admin`, `/api/`, and `ipv4.`/`ipv6.` probe hosts.
pub async fn serve_robots_txt(
    Extension(commercial): Extension<Arc<CommercialProfile>>,
    req: Request,
) -> Response {
    let connect_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let headers = req.headers();
    let is_probe_sub = is_single_stack_probe_host_header(headers);
    let origin = commercial.resolve_canonical_origin(headers, connect_ip);
    let body = commercial.build_robots_txt(&origin, is_probe_sub);

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}

/// `GET /sitemap.xml` — Serves the bilingual (`vi` + `en` + `x-default`) XML sitemap.
pub async fn serve_sitemap_xml(
    Extension(commercial): Extension<Arc<CommercialProfile>>,
    req: Request,
) -> Response {
    let connect_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let origin = commercial.resolve_canonical_origin(req.headers(), connect_ip);
    let xml = commercial.build_sitemap_xml(&origin);

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        xml,
    )
        .into_response()
}

fn generate_og_card_png(headline: &str) -> Vec<u8> {
    const W: u32 = 1200;
    const H: u32 = 630;

    let mut img = RgbImage::from_pixel(W, H, Rgb([10, 14, 20]));
    let cyan = Rgb([34, 211, 238]);
    let emerald = Rgb([52, 211, 153]);
    let amber = Rgb([232, 149, 58]);
    let red = Rgb([248, 113, 113]);

    fill_rect(&mut img, 0, 0, W, 8, cyan);
    fill_rect(&mut img, 48, 48, W - 96, H - 96, Rgb([13, 18, 26]));
    stroke_rect(&mut img, 48, 48, W - 96, H - 96, 2, Rgb([30, 41, 59]));

    draw_text(&mut img, 92, 92, 5, Rgb([230, 237, 243]), headline);
    let subhead = format!("V{APP_VERSION_RAW} | 6-GATE HEV3 + HTTP/3 QUIC + TCVN ML-KEM");
    draw_text(&mut img, 92, 148, 3, cyan, &subhead);

    draw_text(&mut img, 92, 224, 3, emerald, "IPV6 QUIC H3    14MS [PASS]");
    fill_rect(&mut img, 92, 258, 980, 34, Rgb([10, 14, 20]));
    fill_rect(&mut img, 92, 258, 220, 34, emerald);

    draw_text(&mut img, 92, 322, 3, red, "QUIC TRAP     +300MS [STALL]");
    fill_rect(&mut img, 92, 356, 980, 34, Rgb([10, 14, 20]));
    fill_rect(&mut img, 92, 356, 760, 34, red);

    draw_text(
        &mut img,
        92,
        420,
        3,
        amber,
        "IPV4 TCP H2     42MS [FALLBACK]",
    );
    fill_rect(&mut img, 92, 454, 980, 34, Rgb([10, 14, 20]));
    fill_rect(&mut img, 520, 454, 310, 34, amber);

    // WCAG AA/AAA `#a3b1c2` muted caption parity with Stage 2 web palette
    draw_text(
        &mut img,
        92,
        528,
        2,
        Rgb([163, 177, 194]),
        "POST-QUANTUM TLS 1.3 | RFC 9460 SVCB | PDPL /24 /48 RAM MASK",
    );

    let mut out = Vec::with_capacity(24 * 1024);
    if img
        .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .is_err()
    {
        return Vec::new();
    }
    out
}

fn fill_rect(img: &mut RgbImage, x0: u32, y0: u32, w: u32, h: u32, color: Rgb<u8>) {
    let x_end = (x0 + w).min(img.width());
    let y_end = (y0 + h).min(img.height());
    for y in y0..y_end {
        for x in x0..x_end {
            img.put_pixel(x, y, color);
        }
    }
}

fn stroke_rect(img: &mut RgbImage, x0: u32, y0: u32, w: u32, h: u32, t: u32, color: Rgb<u8>) {
    fill_rect(img, x0, y0, w, t, color);
    fill_rect(img, x0, y0 + h.saturating_sub(t), w, t, color);
    fill_rect(img, x0, y0, t, h, color);
    fill_rect(img, x0 + w.saturating_sub(t), y0, t, h, color);
}

fn draw_text(img: &mut RgbImage, mut x: u32, y: u32, scale: u32, color: Rgb<u8>, text: &str) {
    let max_x = img.width().saturating_sub(92 + 5 * scale);
    for ch in text.chars() {
        if x > max_x {
            break;
        }
        let rows = glyph_5x7(ch);
        for (row_idx, row_bits) in rows.iter().enumerate() {
            let row_u32 = u32::try_from(row_idx).unwrap_or(0);
            for col in 0..5_u32 {
                if (row_bits >> (4 - col)) & 1 == 1 {
                    fill_rect(
                        img,
                        x + col * scale,
                        y + row_u32 * scale,
                        scale,
                        scale,
                        color,
                    );
                }
            }
        }
        x += 6 * scale;
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b10010, 0b10010, 0b10010, 0b11111, 0b00010, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        '+' => [
            0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '|' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        '[' | '(' => [
            0b01110, 0b01000, 0b01000, 0b01000, 0b01000, 0b01000, 0b01110,
        ],
        ']' | ')' => [
            0b01110, 0b00010, 0b00010, 0b00010, 0b00010, 0b00010, 0b01110,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        ':' => [
            0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b01100, 0b00000,
        ],
        _ => [0; 7],
    }
}

/// Strips whitespace and optional outer quotes (handles `systemd`, `dotenvy`, and `docker --env-file`).
fn env_non_empty(key: &str) -> Option<String> {
    let raw = env::var(key).ok()?;
    let trimmed = raw.trim();
    let unquoted = if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    (!unquoted.is_empty()).then(|| unquoted.to_string())
}

fn sanitize_http_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    let allowed_scheme = lower.starts_with("https://")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://[::1]");
    let has_unsafe_chars = trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\'' | '<' | '>' | ' '));

    (allowed_scheme && !has_unsafe_chars).then(|| trimmed.to_string())
}

fn sanitize_tel_digits(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    for (idx, ch) in raw.trim().chars().enumerate() {
        if ch.is_ascii_digit() || (idx == 0 && ch == '+') {
            out.push(ch);
        }
    }
    let digit_count = out.chars().filter(char::is_ascii_digit).count();
    (digit_count >= 8).then_some(out)
}

fn is_safe_email(raw: &str) -> bool {
    let Some((local, domain)) = raw.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
}

fn resolve_request_origin_with_peer(
    headers: &HeaderMap,
    connect_ip: Option<IpAddr>,
    strip_single_stack_sub: bool,
) -> String {
    let trust_proxy = connect_ip.is_none_or(|ip| ip.is_loopback());
    let scheme = if trust_proxy {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|p| p.eq_ignore_ascii_case("https") || p.eq_ignore_ascii_case("http"))
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| "http".to_string())
    } else {
        "http".to_string()
    };

    let raw_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| is_safe_host_authority(h))
        .unwrap_or("127.0.0.1:8080");

    let host = if strip_single_stack_sub && raw_host.len() > 5 {
        let head = &raw_host[..5];
        if (head.eq_ignore_ascii_case("ipv4.") || head.eq_ignore_ascii_case("ipv6."))
            && raw_host[5..].contains('.')
        {
            &raw_host[5..]
        } else {
            raw_host
        }
    } else {
        raw_host
    };

    format!("{scheme}://{host}")
}

fn is_safe_host_authority(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 255 {
        return false;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((v6_lit, after)) = rest.split_once(']') else {
            return false;
        };
        let port_ok = after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
        return port_ok && v6_lit.parse::<Ipv6Addr>().is_ok();
    }
    let (host, port_ok) = match raw.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().is_ok_and(|n| n > 0)),
        None => (raw, true),
    };
    port_ok
        && !host.is_empty()
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn escape_json_for_html_script(json: &str) -> String {
    json.replace("</", "<\\/").replace("<!--", "<\\!--")
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Serialize)]
struct ClientCommercialConfig<'a> {
    has_contacts: bool,
    has_entity: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legal_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tax_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_vi: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_en: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hotline_display: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hotline_tel_uri: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    zalo_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    noc_email: Option<&'a str>,
}

#[derive(Serialize)]
struct JsonLdRoot<'a> {
    #[serde(rename = "@context")]
    context: &'static str,
    #[serde(rename = "@graph")]
    graph: Vec<JsonLdNode<'a>>,
}

#[derive(Serialize)]
#[serde(tag = "@type")]
enum JsonLdNode<'a> {
    Organization {
        #[serde(rename = "@id")]
        id: &'a str,
        name: &'a str,
        #[serde(rename = "alternateName", skip_serializing_if = "Option::is_none")]
        alternate_name: Option<&'a str>,
        url: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        telephone: Option<&'a str>,
        #[serde(rename = "taxID", skip_serializing_if = "Option::is_none")]
        tax_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<PostalAddress<'a>>,
    },
    WebApplication {
        #[serde(rename = "@id")]
        id: &'a str,
        name: &'a str,
        #[serde(rename = "softwareVersion")]
        software_version: &'static str,
        url: &'a str,
        #[serde(rename = "applicationCategory")]
        application_category: &'static str,
        #[serde(rename = "operatingSystem")]
        operating_system: &'static str,
        #[serde(rename = "inLanguage")]
        in_language: [&'static str; 2],
        #[serde(rename = "areaServed")]
        area_served: &'static str,
        description: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<EntityRef<'a>>,
        offers: OfferNode,
    },
}

#[derive(Serialize)]
struct PostalAddress<'a> {
    #[serde(rename = "@type")]
    schema_type: &'static str,
    #[serde(rename = "addressCountry")]
    address_country: &'static str,
    #[serde(rename = "streetAddress")]
    street_address: &'a str,
}

#[derive(Serialize)]
struct EntityRef<'a> {
    #[serde(rename = "@id")]
    id: &'a str,
}

#[derive(Serialize)]
struct OfferNode {
    #[serde(rename = "@type")]
    schema_type: &'static str,
    price: &'static str,
    #[serde(rename = "priceCurrency")]
    price_currency: &'static str,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn default_neutral_profile_emits_zero_corporate_identity_or_empty_tax_id() {
        let profile = CommercialProfile::default();
        assert!(!profile.has_contact_channels());
        assert!(!profile.has_entity_metadata());

        let raw = profile.build_json_ld("http://127.0.0.1:8080");
        assert!(!raw.contains("Organization"));
        assert!(!raw.contains("taxID"));

        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON-LD");
        assert_eq!(parsed["@graph"].as_array().map(Vec::len), Some(1));
        assert_eq!(parsed["@graph"][0]["url"], "http://127.0.0.1:8080/");
    }

    #[test]
    fn configured_profile_emits_organization_and_single_canonical_tel_uri() {
        let profile = CommercialProfile {
            public_origin: Some("https://example.vn".to_string()),
            brand_name: Some("Example Audit".to_string()),
            legal_name: Some("Example Co., Ltd".to_string()),
            tax_id: Some("0109999999".to_string()),
            hotline_display: Some("+84 912 345 678".to_string()),
            hotline_tel_uri: Some("tel:+84912345678".to_string()),
            ..CommercialProfile::default()
        };

        let ld = profile.build_json_ld("https://example.vn");
        let parsed: serde_json::Value = serde_json::from_str(&ld).expect("valid JSON-LD");
        assert_eq!(parsed["@graph"].as_array().map(Vec::len), Some(2));
        assert_eq!(parsed["@graph"][0]["taxID"], "0109999999");

        let cfg = profile.build_client_config_json();
        assert!(cfg.contains("\"hotline_tel_uri\":\"tel:+84912345678\""));
    }

    #[test]
    fn bilingual_seo_robots_sitemap_and_host_authority_guards_hold() {
        assert!(META_DESC_VI.chars().count() <= 155);
        assert!(META_DESC_EN.chars().count() <= 155);
        assert!(OG_DESC_VI.chars().count() <= 150);
        assert!(OG_DESC_EN.chars().count() <= 150);

        assert!(is_safe_host_authority("new.ap.vn"));
        assert!(is_safe_host_authority("127.0.0.1:8080"));
        assert!(is_safe_host_authority("[::1]:8080"));
        assert!(!is_safe_host_authority("evil.vn:99999"));
        assert!(!is_safe_host_authority("evil.vn:0"));
        assert!(!is_safe_host_authority("evil..vn"));
        assert!(!is_safe_host_authority("-evil.vn"));
        assert!(!is_safe_host_authority("[not-ipv6]:8080"));

        // Direct non-loopback WAN peer cannot spoof `X-Forwarded-Proto: https`, and `ipv6.` strips to apex
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "ipv6.new.ap.vn".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());

        let wan_peer = Some(IpAddr::V4(Ipv4Addr::new(203, 113, 131, 1)));
        assert_eq!(
            resolve_request_origin_with_peer(&headers, wan_peer, true),
            "http://new.ap.vn"
        );
        assert_eq!(
            resolve_request_origin_with_peer(&headers, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), true),
            "https://new.ap.vn"
        );

        let profile = CommercialProfile {
            public_origin: Some("https://new.ap.vn".to_string()),
            ..CommercialProfile::default()
        };
        let robots = profile.build_robots_txt("https://new.ap.vn", false);
        assert!(robots.contains("Disallow: /admin"));
        assert!(robots.contains("Sitemap: https://new.ap.vn/sitemap.xml"));

        let probe_robots = profile.build_robots_txt("https://new.ap.vn", true);
        assert_eq!(probe_robots, "User-agent: *\nDisallow: /\n");

        let sitemap = profile.build_sitemap_xml("https://new.ap.vn");
        assert!(sitemap.contains("<loc>https://new.ap.vn/</loc>"));
        assert!(sitemap.contains("<loc>https://new.ap.vn/?lang=en</loc>"));
        assert!(sitemap.contains("hreflang=\"x-default\" href=\"https://new.ap.vn/\""));
    }

    #[test]
    fn og_card_png_has_valid_header_and_exact_1200x630_dimensions() {
        let profile = CommercialProfile::default();
        let bytes = profile.og_card_png_bytes();
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        let decoded = image::load_from_memory_with_format(&bytes, ImageFormat::Png)
            .expect("valid PNG buffer");
        assert_eq!((decoded.width(), decoded.height()), (1200, 630));
    }
}
