// src/web/commercial.rs

use std::env;
use std::io::Cursor;
use std::sync::{Arc, OnceLock};

use axum::{
    body::Bytes,
    extract::Extension,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use image::{ImageFormat, Rgb, RgbImage};
use serde::Serialize;

const APP_NAME: &str = env!("CARGO_PKG_NAME");
const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const APP_VERSION_RAW: &str = env!("CARGO_PKG_VERSION");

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
    fixed_html_cache: OnceLock<Bytes>,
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
            fixed_html_cache: OnceLock::new(),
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

    /// Serves pre-compiled O(1) `Bytes` when `TRANSVINA_PUBLIC_ORIGIN` is configured,
    /// or resolves the origin dynamically from request headers in local/CI/on-prem runs.
    #[must_use]
    pub fn render_index_bytes(&self, template: &'static str, headers: &HeaderMap) -> Bytes {
        if let Some(fixed_origin) = self.public_origin.as_deref() {
            return self
                .fixed_html_cache
                .get_or_init(|| Bytes::from(self.compile_html(template, fixed_origin)))
                .clone();
        }
        let dynamic_origin = resolve_request_origin(headers);
        Bytes::from(self.compile_html(template, &dynamic_origin))
    }

    #[must_use]
    pub fn compile_html(&self, template: &str, origin: &str) -> String {
        let site_name = self.effective_site_name();
        let page_title = format!(
            "{site_name} — Kiểm tra IPv6-Only (QĐ 3369/QĐ-BKHCN), HEv3 HTTP/3 & Hậu lượng tử TCVN (QĐ 125 · 1226/QĐ-TTg)"
        );
        let json_ld = escape_json_for_html_script(&self.build_json_ld(origin));
        let client_json = escape_json_for_html_script(&self.build_client_config_json());

        let public_host = extract_host_from_origin(origin);
        let brand_host_html = format_brand_host_html(public_host);

        template
            .replace("{{APP_VERSION}}", APP_VERSION)
            .replace("{{OG_SITE_NAME}}", &escape_html(site_name))
            .replace("{{PAGE_TITLE}}", &escape_html(&page_title))
            .replace("{{PUBLIC_ORIGIN}}", &escape_html(origin))
            .replace("{{PUBLIC_HOST}}", &escape_html(public_host)) // New
            .replace("{{BRAND_HOST_HTML}}", &brand_host_html) // New
            .replace("{{COMMERCIAL_JSON_LD}}", &json_ld)
            .replace("{{COMMERCIAL_CLIENT_JSON}}", &client_json)
    }

    /// Serializes Schema.org `@graph` (`WebApplication` + optional `Organization`).
    /// Never emits empty `"taxID": ""` or unconfigured corporate fields.
    #[must_use]
    pub fn build_json_ld(&self, origin: &str) -> String {
        let app_id = format!("{origin}/#webapp");
        let org_id = format!("{origin}/#organization");
        let site_name = self.effective_site_name();

        let mut graph = Vec::with_capacity(2);
        let provider_ref = if let Some(legal) = self.legal_name.as_deref() {
            let address = self.address_vi.as_deref().map(|street| PostalAddress {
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
            url: origin,
            application_category: "SecurityApplication",
            operating_system: "All",
            in_language: ["vi-VN", "en-US"],
            area_served: "VN",
            description: "Công cụ chẩn đoán 6 cổng IPv6-Only (QĐ 3369/QĐ-BKHCN), Happy Eyeballs v3 (HTTP/3 QUIC) và Mật mã Hậu lượng tử TCVN (QĐ 125 & 1226/QĐ-TTg · ML-KEM).",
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
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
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

/// `GET /og-card.png` — Serves a cached `1200x630` 5-Gate Waterfall PNG from RAM for Zalo & Teams.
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

    draw_text(
        &mut img,
        92,
        528,
        2,
        Rgb([125, 133, 144]),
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

fn resolve_request_origin(headers: &HeaderMap) -> String {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|p| p.eq_ignore_ascii_case("https") || p.eq_ignore_ascii_case("http"))
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "http".to_string());

    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| is_safe_host_authority(h))
        .unwrap_or("127.0.0.1:8080");

    format!("{scheme}://{host}")
}

fn is_safe_host_authority(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 255
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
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
    fn og_card_png_has_valid_header_and_exact_1200x630_dimensions() {
        let profile = CommercialProfile::default();
        let bytes = profile.og_card_png_bytes();
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        let decoded = image::load_from_memory_with_format(&bytes, ImageFormat::Png)
            .expect("valid PNG buffer");
        assert_eq!((decoded.width(), decoded.height()), (1200, 630));
    }
}
