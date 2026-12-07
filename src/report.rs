// src/report.rs

use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::sync::Once;

use image::{ImageFormat, RgbImage};
use plotters::prelude::*;
use plotters::style::{register_font, FontStyle};
use serde::Serialize;

use crate::domain::locality::RouteLocalityKind;
use crate::domain::primitives::Hev3Verdict;
use crate::dto::AuditReport;

static INIT_FONTS: Once = Once::new();

/// Supported executive PDF dossier languages (kept clap-free for library purity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportLang {
    /// Tiếng Việt (default for Vietnamese enterprise & VNNIC mandate dossiers).
    #[default]
    Vi,
    /// English (for international engineering & board reporting).
    En,
}

impl ReportLang {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Vi => "vi",
            Self::En => "en",
        }
    }

    pub fn from_query(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("en") {
            Self::En
        } else {
            Self::Vi
        }
    }
}

#[derive(Serialize)]
struct TypstMeta {
    lang: &'static str,
    generated_at_ict: String,
    total_domains: usize,
    pass_count: usize,
    warn_count: usize,
    crit_count: usize,
}

#[derive(Serialize)]
struct TypstAuditRecord<'a> {
    domain: &'a str,
    web_ipv6_ready: bool,
    web_ipv6_reachable: bool,
    l7_state: &'static str,
    mx_ipv6_ready: bool,
    ns_ipv6_ready: bool,
    strict_glue_ready: bool,
    probe_rtt_ms: Option<u64>,
    fallback_penalty_ms: Option<u64>,
    hev3_verdict: Option<Hev3Verdict>,
    route_summary: String,
    route_state: &'static str,
    vulnerability_status: &'a str,
    severity: &'static str,
    badge_label: String,
    localized_diagnosis: String,
    localized_remediation: String,
    latency_summary: String,
    waterfall_file: Option<String>,
}

fn ensure_fonts_registered() {
    INIT_FONTS.call_once(|| {
        let _ = register_font(
            "sans-serif",
            FontStyle::Normal,
            include_bytes!("../fonts/Roboto-Regular.ttf"),
        );
        let _ = register_font(
            "sans-serif",
            FontStyle::Bold,
            include_bytes!("../fonts/Roboto-Bold.ttf"),
        );
        let _ = register_font(
            "sans-serif",
            FontStyle::Italic,
            include_bytes!("../fonts/Roboto-Italic.ttf"),
        );
    });
}

fn is_vantage_ipv4_only(record: &AuditReport) -> bool {
    matches!(record.hev3_verdict, Some(Hev3Verdict::VantageIpv4Only))
        || record
            .vulnerability_status
            .starts_with("WARN [VANTAGE-IPV4-ONLY]")
}

/// Formats `(route_summary, route_state)` for Typst PDF diagnostic tables (`"pass"` | `"warn"` | `"muted"`).
fn format_route_for_pdf(record: &AuditReport, lang: ReportLang) -> (String, &'static str) {
    let raw = record.route_summary.as_deref().unwrap_or("").trim();
    match record.route_locality {
        Some(RouteLocalityKind::DomesticVietnam) => {
            let label = if raw.is_empty() {
                match lang {
                    ReportLang::Vi => "Nội địa Việt Nam (VNIX)".to_string(),
                    ReportLang::En => "Domestic Vietnam (VNIX)".to_string(),
                }
            } else {
                raw.to_string()
            };
            (label, "pass")
        }
        Some(RouteLocalityKind::AsymmetricOverseasIpv6) => {
            let label = if raw.is_empty() {
                match lang {
                    ReportLang::Vi => "IPv6 vòng quốc tế (HKG/SIN)".to_string(),
                    ReportLang::En => "Asymmetric IPv6 Hairpin (HKG/SIN)".to_string(),
                }
            } else {
                raw.to_string()
            };
            (label, "warn")
        }
        Some(RouteLocalityKind::OverseasRegional | RouteLocalityKind::OverseasLongHaul) => {
            let state = if record.domain.ends_with(".vn") {
                "warn"
            } else {
                "pass"
            };
            let label = if raw.is_empty() {
                match lang {
                    ReportLang::Vi => "Hạ tầng Quốc tế (HKG/SIN/US)".to_string(),
                    ReportLang::En => "Overseas Hub (HKG/SIN/US)".to_string(),
                }
            } else {
                raw.to_string()
            };
            (label, state)
        }
        Some(RouteLocalityKind::AsymmetricOverseasIpv4) => {
            let label = if raw.is_empty() {
                match lang {
                    ReportLang::Vi => "IPv6 Nội địa VN (IPv4 Quốc tế)".to_string(),
                    ReportLang::En => "IPv6 Domestic VN (IPv4 Overseas)".to_string(),
                }
            } else {
                raw.to_string()
            };
            (label, "pass")
        }
        Some(RouteLocalityKind::Indeterminate) | None => match lang {
            ReportLang::Vi => ("Chưa xác định tuyến".to_string(), "muted"),
            ReportLang::En => ("Indeterminate Route".to_string(), "muted"),
        },
    }
}

/// Returns `true` only when the domain suffered an actual IPv6 blackhole/rejection or a
/// Happy Eyeballs QUIC Trap stall—never on IPv4-only auditor hosts or clean overseas RTTs.
fn has_happy_eyeballs_penalty(record: &AuditReport) -> bool {
    if !record.web_ipv6_ready || is_vantage_ipv4_only(record) {
        return false;
    }
    if !record.web_ipv6_reachable {
        return true;
    }
    if let Some(verdict) = record.hev3_verdict {
        return matches!(verdict, Hev3Verdict::QuicTrap | Hev3Verdict::AltSvcQuicTrap);
    }
    let s = record.vulnerability_status.as_str();
    record.fallback_penalty_ms.unwrap_or(0) > 0
        && (s.contains("Happy Eyeballs")
            || s.contains("QUIC Trap")
            || s.contains("Fallback Penalty")
            || s.starts_with("WARN: Degraded IPv6"))
}

/// Resolves the observed winning handshake RTT (`probe_rtt_ms`), falling back cleanly for legacy test structs.
fn effective_probe_rtt_ms(record: &AuditReport) -> Option<u64> {
    if record.probe_rtt_ms.is_some() {
        return record.probe_rtt_ms;
    }
    if record.hev3_verdict.is_none()
        && record.web_ipv6_reachable
        && !has_happy_eyeballs_penalty(record)
    {
        return record.fallback_penalty_ms;
    }
    None
}

fn format_zero_penalty_latency(rtt_ms: Option<u64>, lang: ReportLang) -> String {
    match (rtt_ms, lang) {
        (Some(rtt), ReportLang::Vi) => format!("{rtt} ms RTT · 0 ms phạt"),
        (Some(rtt), ReportLang::En) => format!("{rtt} ms RTT · 0 ms penalty"),
        (None, ReportLang::Vi) => "0 ms phạt".to_string(),
        (None, ReportLang::En) => "0 ms penalty".to_string(),
    }
}

/// Computes `(wasted_stall_ms, rescue_leg_ms)` for the Happy Eyeballs waterfall PNG.
fn waterfall_bar_durations(record: &AuditReport) -> (u64, u64) {
    let stall = record.fallback_penalty_ms.unwrap_or(250).max(1);
    let rescue = match record.hev3_verdict {
        Some(Hev3Verdict::QuicTrap) => record
            .probe_rtt_ms
            .map(|total| total.saturating_sub(stall).max(8))
            .unwrap_or(35),
        Some(Hev3Verdict::AltSvcQuicTrap) => record.probe_rtt_ms.unwrap_or(35).max(8),
        _ => 35,
    };
    (stall, rescue)
}

/// Generates an in-memory Happy Eyeballs waterfall PNG using English labels (backward-compatible).
pub fn generate_waterfall_png(penalty_ms: u64) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    generate_waterfall_png_with_lang(penalty_ms, ReportLang::En)
}

/// Generates a localized Happy Eyeballs waterfall chart in RAM (backward-compatible 2-arg signature).
pub fn generate_waterfall_png_with_lang(
    penalty_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    generate_waterfall_chart_png(penalty_ms, 40, lang)
}

fn generate_waterfall_chart_png(
    penalty_ms: u64,
    rescue_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    ensure_fonts_registered();
    let root_width = 800;
    let root_height = 250;
    let mut pixel_buffer = vec![0u8; (root_width * root_height * 3) as usize];

    let (x_axis_desc, y_timeout_lbl, y_fallback_lbl) = match lang {
        ReportLang::Vi => (
            "Thời gian chờ (mili-giây / ms)",
            "IPv6 / QUIC Bị Treo",
            "TCP / IPv4 Dự phòng",
        ),
        ReportLang::En => (
            "Time (milliseconds)",
            "IPv6 / QUIC Stall",
            "TCP / IPv4 Rescue",
        ),
    };

    {
        let root = BitMapBackend::with_buffer(&mut pixel_buffer, (root_width, root_height))
            .into_drawing_area();
        root.fill(&WHITE)?;

        let safe_penalty = penalty_ms.max(1);
        let safe_rescue = rescue_ms.max(8);
        let total_end = safe_penalty.saturating_add(safe_rescue);
        let max_x = ((total_end as f32) * 1.18).max((safe_penalty + 60) as f32);

        let mut chart = ChartBuilder::on(&root)
            .margin(20)
            .x_label_area_size(40)
            .y_label_area_size(165)
            .build_cartesian_2d(0f32..max_x, 0..3)?;

        chart
            .configure_mesh()
            .x_desc(x_axis_desc)
            .y_labels(2)
            .y_label_formatter(&|y| match y {
                1 => y_timeout_lbl.to_string(),
                2 => y_fallback_lbl.to_string(),
                _ => String::new(),
            })
            .draw()?;

        // Wasted IPv6 / QUIC stall window (Red)
        chart.draw_series(std::iter::once(Rectangle::new(
            [(0.0, 1), (safe_penalty as f32, 2)],
            RED.filled(),
        )))?;

        // TCP / IPv4 rescue leg (Green)
        chart.draw_series(std::iter::once(Rectangle::new(
            [(safe_penalty as f32, 2), (total_end as f32, 3)],
            GREEN.filled(),
        )))?;

        root.present()?;
    }

    let img = RgbImage::from_raw(root_width, root_height, pixel_buffer)
        .ok_or_else(|| std::io::Error::other("Failed to construct RgbImage from raw pixels"))?;

    let mut png_bytes: Vec<u8> = Vec::new();
    let mut cursor = Cursor::new(&mut png_bytes);
    img.write_to(&mut cursor, ImageFormat::Png)?;

    Ok(png_bytes)
}

fn localize_record<'a>(
    record: &'a AuditReport,
    lang: ReportLang,
    waterfall_file: Option<String>,
) -> TypstAuditRecord<'a> {
    let penalty_ms = record.fallback_penalty_ms.unwrap_or(0);
    let rtt_opt = effective_probe_rtt_ms(record);
    let is_he_penalty = has_happy_eyeballs_penalty(record);
    let status = record.vulnerability_status.as_str();
    let (route_summary, route_state) = format_route_for_pdf(record, lang);

    // 1. Gate 1 Failure: Domain lacks Web AAAA record
    /*
    if !record.web_ipv6_ready {
        let (badge, diag, rem, lat) = match lang {
            ReportLang::Vi => (
                "NGHIÊM TRỌNG: CHỈ IPV4".to_string(),
                format!(
                    "Tên miền {} chưa công bố bản ghi định tuyến AAAA. Website sẽ mất kết nối hoàn toàn trên các mạng di động và FTTH thuần IPv6 theo lộ trình 2026–2030.",
                    record.domain
                ),
                "Cấp phát địa chỉ IPv6 tĩnh trên cân bằng tải/CDN biên, công bố bản ghi DNS AAAA và kiểm thử bắt tay TLS 1.3 trên cả TCP/443 lẫn UDP/443.".to_string(),
                "Không có AAAA".to_string(),
            ),
            ReportLang::En => (
                "CRITICAL: IPV4-ONLY".to_string(),
                format!(
                    "Domain {} publishes no AAAA routing record. The web service drops completely offline on IPv6-only mobile and broadband networks.",
                    record.domain
                ),
                "Provision dual-stack IPv6 VIPs on your edge load balancer or CDN, publish DNS AAAA records, and verify TLS 1.3 over TCP/443 and UDP/443.".to_string(),
                "No AAAA Route".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: record.web_ipv6_reachable,
            l7_state: "fail",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: record.fallback_penalty_ms,
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "crit",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
        };
    }
    */

    // 1. Gate 1 Failure: Domain lacks native Web AAAA record (or only NAT64 was synthesized)
    if !record.web_ipv6_ready {
        let is_nat64 = status.contains("NAT64");
        let (badge, diag, rem, lat) = match (is_nat64, lang) {
            (true, ReportLang::Vi) => (
                "NGHIÊM TRỌNG: CHỈ NAT64 (IPV4)".to_string(),
                format!(
                    "Tên miền {} không có bản ghi AAAA IPv6 gốc — chỉ phát hiện địa chỉ biên dịch DNS64/NAT64 (64:ff9b::/96) trỏ về máy chủ IPv4 cũ.",
                    record.domain
                ),
                "Cấp phát địa chỉ Global Unicast IPv6 thực trên cân bằng tải/CDN biên và công bố bản ghi AAAA gốc thay vì phụ thuộc cổng biên dịch NAT64 của nhà mạng.".to_string(),
                "Chỉ NAT64 (Không AAAA gốc)".to_string(),
            ),
            (true, ReportLang::En) => (
                "CRITICAL: NAT64-ONLY (NO AAAA)".to_string(),
                format!(
                    "Domain {} publishes no native AAAA record—only DNS64/NAT64-synthesized IPv4 translation (64:ff9b::/96) was observed.",
                    record.domain
                ),
                "Provision native Global Unicast IPv6 VIPs on your edge load balancer or CDN and publish authoritative AAAA records.".to_string(),
                "NAT64-Only (No Native AAAA)".to_string(),
            ),
            (false, ReportLang::Vi) => (
                "NGHIÊM TRỌNG: CHỈ IPV4".to_string(),
                format!(
                    "Tên miền {} chưa công bố bản ghi định tuyến AAAA. Website sẽ mất kết nối hoàn toàn trên các mạng di động và FTTH thuần IPv6 theo lộ trình 2026–2030.",
                    record.domain
                ),
                "Cấp phát địa chỉ IPv6 tĩnh trên cân bằng tải/CDN biên, công bố bản ghi DNS AAAA và kiểm thử bắt tay TLS 1.3 trên cả TCP/443 lẫn UDP/443.".to_string(),
                "Không có AAAA".to_string(),
            ),
            (false, ReportLang::En) => (
                "CRITICAL: IPV4-ONLY".to_string(),
                format!(
                    "Domain {} publishes no AAAA routing record. The web service drops completely offline on IPv6-only mobile and broadband networks.",
                    record.domain
                ),
                "Provision dual-stack IPv6 VIPs on your edge load balancer or CDN, publish DNS AAAA records, and verify TLS 1.3 over TCP/443 and UDP/443.".to_string(),
                "No AAAA Route".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: record.web_ipv6_reachable,
            l7_state: "fail",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: record.fallback_penalty_ms,
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "crit",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
        };
    }

    // 2. Honest Vantage-Point Guard: Target has AAAA, but auditor host lacks IPv6 egress
    if is_vantage_ipv4_only(record) {
        let mut gaps_vi = Vec::new();
        if !record.mx_ipv6_ready {
            gaps_vi.push("MX thiếu AAAA");
        }
        if !record.ns_ipv6_ready {
            gaps_vi.push("NS thiếu AAAA");
        }
        if !record.strict_glue_ready {
            gaps_vi.push("thiếu Glue TLD");
        }
        let gap_note_vi = if gaps_vi.is_empty() {
            "Tất cả cổng DNS IPv6 (AAAA, MX, NS, Glue TLD) đều đạt chuẩn".to_string()
        } else {
            format!(
                "Có bản ghi Web AAAA nhưng phát hiện thiếu sót DNS ({})",
                gaps_vi.join("; ")
            )
        };

        let (badge, diag, rem, lat) = match lang {
            ReportLang::Vi => (
                "MÁY TRẠM IPV4-ONLY".to_string(),
                format!(
                    "{gap_note_vi}. Tuy nhiên kết nối mạng hiện tại của máy trạm kiểm toán chưa có định tuyến IPv6 ra ngoài — tạm bỏ qua phép đo chủ động Lớp 7 TLS/QUIC."
                ),
                "Chạy lại phiên kiểm toán từ mạng Dual-Stack hoặc máy chủ tại Viettel IDC để xác thực đầy đủ độ trễ đua giao thức Lớp 7 HTTP/3 QUIC và Gate 4.".to_string(),
                "Bỏ qua L7 (IPv4-Only)".to_string(),
            ),
            ReportLang::En => (
                "HOST IPV4-ONLY".to_string(),
                status.to_string(),
                "Re-run this audit from a Dual-Stack network or Viettel IDC node to actively verify Layer-7 HTTP/3 QUIC handshakes and Gate-4 micro-burst stability.".to_string(),
                "L7 Skipped (IPv4-Only)".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: false,
            l7_state: "skipped",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: None,
            fallback_penalty_ms: None,
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file: None,
        };
    }

    /*
    // 3. Fatal Layer-7 Failure: Blackhole Timeout, ECH Lockout, or Active Firewall Reject
    if !record.web_ipv6_reachable {
        let is_blackhole = matches!(record.hev3_verdict, Some(Hev3Verdict::BlackholeTimeout))
            || penalty_ms >= 4500;
        let stall = if is_blackhole {
            penalty_ms.max(5000)
        } else {
            penalty_ms.max(1)
        };
    }
    */

    // 3. Fatal Layer-7 Failure: H3 no-default-alpn Lockout, Blackhole Timeout, ECH Lockout, or Reject
    if !record.web_ipv6_reachable {
        if status.contains("no-default-alpn") {
            let lockout_stall = penalty_ms.max(250);
            let (badge, diag, rem, lat) = match lang {
                ReportLang::Vi => (
                    "KHÓA CỨNG NO-DEFAULT-ALPN".to_string(),
                    format!(
                        "Bản ghi DNS HTTPS của {} đặt `alpn=\"h3\"` kèm cờ `no-default-alpn` (RFC 9460 §7.1.2) trong khi cổng UDP/443 QUIC bị chặn — trình duyệt bị cấm rơi về TCP gây mất kết nối hoàn toàn (và treo thêm +2000 ms chờ tổng hợp NAT64 trên mạng 5G thuần IPv6).",
                        record.domain
                    ),
                    "Mở ngay lưu lượng inbound UDP/443 (QUIC HTTP/3) trên tường lửa biên/WAF, hoặc gỡ cờ `no-default-alpn` / bổ sung `h2` vào `alpn=\"h3,h2\"` trong bản ghi DNS HTTPS.".to_string(),
                    format!("Khóa cứng H3 (+{lockout_stall} ms)"),
                ),
                ReportLang::En => (
                    "H3 NO-DEFAULT-ALPN LOCKOUT".to_string(),
                    status.to_string(),
                    "Open inbound UDP/443 (HTTP/3 QUIC) on edge firewalls/WAFs immediately, or remove `no-default-alpn` / include `h2` in `alpn=\"h3,h2\"` within your DNS HTTPS record.".to_string(),
                    format!("H3 Lockout (+{lockout_stall} ms)"),
                ),
            };
            return TypstAuditRecord {
                domain: &record.domain,
                web_ipv6_ready: record.web_ipv6_ready,
                web_ipv6_reachable: false,
                l7_state: "fail",
                mx_ipv6_ready: record.mx_ipv6_ready,
                ns_ipv6_ready: record.ns_ipv6_ready,
                strict_glue_ready: record.strict_glue_ready,
                probe_rtt_ms: record.probe_rtt_ms,
                fallback_penalty_ms: record.fallback_penalty_ms,
                hev3_verdict: record.hev3_verdict,
                route_summary,
                route_state,
                vulnerability_status: status,
                severity: "crit",
                badge_label: badge,
                localized_diagnosis: diag,
                localized_remediation: rem,
                latency_summary: lat,
                waterfall_file,
            };
        }

        let is_blackhole = matches!(record.hev3_verdict, Some(Hev3Verdict::BlackholeTimeout))
            || penalty_ms >= 4500;
        let stall = if is_blackhole {
            penalty_ms.max(5000)
        } else {
            penalty_ms.max(1)
        };

        let (badge, diag, rem, lat) = match (is_blackhole, lang) {
            (true, ReportLang::Vi) => (
                format!("LỖ ĐEN IPV6 (+{stall} ms)"),
                format!(
                    "Phát hiện lỗ đen định tuyến IPv6: có bản ghi AAAA nhưng tường lửa/WAF làm rơi toàn bộ kết nối Lớp 7 suốt {stall} ms trước khi rơi về IPv4 (trên mạng di động 5G thuần IPv6 dùng NAT64, lỗi này gây treo thêm tối thiểu +2000 ms theo chuẩn IETF HEv3-06 §8)."
                ),
                "Mở lưu lượng IPv6 inbound trên cổng UDP/443 (QUIC HTTP/3), TCP/443 và ICMPv6 Type 2 (PMTUD) tại tường lửa biên/WAF; hoặc tạm gỡ bản ghi AAAA cho tới khi thông tuyến.".to_string(),
                format!("+{stall} ms (Lỗ đen)"),
            ),
            (true, ReportLang::En) => (
                format!("IPV6 BLACKHOLE (+{stall} ms)"),
                format!(
                    "Complete IPv6 Layer-7 blackhole: AAAA is advertised, but packets drop silently up to the {stall} ms ceiling before IPv4 fallback (adds >= +2000 ms Last Resort Local Synthesis Delay before NAT64 rescue on 5G IPv6-only networks per IETF HEv3-06 §8)."
                ),
                "Permit inbound IPv6 UDP/443 (HTTP/3 QUIC), TCP/443, and ICMPv6 Type 2 (PMTUD) across edge firewalls/WAFs, or withdraw the broken AAAA record.".to_string(),
                format!("+{stall} ms (Blackhole)"),
            ),
            (false, ReportLang::Vi) => (
                format!("TỪ CHỐI LỚP 7 ({stall} ms)"),
                format!(
                    "Có bản ghi AAAA nhưng máy chủ hoặc tường lửa chủ động từ chối bắt tay IPv6 TLS/QUIC sau {stall} ms ({status})."
                ),
                "Kiểm tra listener IPv6 `[::]:443` trên Nginx/Caddy/ALB, chứng chỉ TLS SNI và chính sách ACL tường lửa IPv6.".to_string(),
                format!("Từ chối L7 ({stall} ms)"),
            ),
            (false, ReportLang::En) => (
                format!("L7 REJECTED ({stall} ms)"),
                format!(
                    "Target publishes AAAA, but edge firewall or origin actively rejected IPv6 TLS/QUIC in {stall} ms ({status})."
                ),
                "Verify `[::]:443` listeners on your reverse proxy/load balancer, TLS SNI certificates, and IPv6 firewall ACLs.".to_string(),
                format!("L7 Rejected ({stall} ms)"),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: false,
            l7_state: "fail",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: record.fallback_penalty_ms,
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "crit",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
        };
    }

    // 4. Gate 3 QUIC Trap / Alt-Svc QUIC Trap (`fallback_penalty_ms > 0`)
    if is_he_penalty {
        let stall = penalty_ms.max(1);
        let is_alt_svc = matches!(record.hev3_verdict, Some(Hev3Verdict::AltSvcQuicTrap));

        let lat = match (is_alt_svc, rtt_opt, lang) {
            (true, Some(tcp_ms), ReportLang::Vi) => {
                format!("+{stall} ms lặp lại ({tcp_ms} ms TCP)")
            }
            (true, Some(tcp_ms), ReportLang::En) => {
                format!("+{stall} ms repeat ({tcp_ms} ms TCP)")
            }
            (false, Some(tot_ms), ReportLang::Vi) => {
                format!("+{stall} ms phạt ({tot_ms} ms tổng)")
            }
            (false, Some(tot_ms), ReportLang::En) => {
                format!("+{stall} ms stall ({tot_ms} ms total)")
            }
            (_, None, ReportLang::Vi) => format!("+{stall} ms (Phạt HEv3)"),
            (_, None, ReportLang::En) => format!("+{stall} ms (HEv3 Stall)"),
        };

        let (badge, diag, rem) = match (is_alt_svc, lang) {
            (true, ReportLang::Vi) => (
                format!("BẪY ALT-SVC QUIC (+{stall} ms)"),
                format!(
                    "Máy chủ quảng bá header HTTP `Alt-Svc: h3` nhưng tường lửa chặn ngầm cổng UDP/443 — khiến các lượt truy cập lặp lại bị treo +{stall} ms trước khi rơi về TCP."
                ),
                "Mở cổng inbound IPv6 UDP/443 tại tường lửa biên/WAF để thông tuyến HTTP/3 QUIC, hoặc tắt phát quảng bá `Alt-Svc: h3` trên web server.".to_string(),
            ),
            (true, ReportLang::En) => (
                format!("ALT-SVC QUIC TRAP (+{stall} ms)"),
                format!(
                    "Origin advertises HTTP `Alt-Svc: h3` while UDP/443 drops QUIC packets—stalling repeat browser visits by +{stall} ms before TCP fallback."
                ),
                "Open inbound IPv6 UDP/443 on edge firewalls/WAFs so HTTP/3 completes, or remove the broken `Alt-Svc: h3` response header.".to_string(),
            ),
            (false, ReportLang::Vi) => (
                format!("BẪY QUIC (+{stall} ms PHẠT)"),
                format!(
                    "Phát hiện Bẫy QUIC (QUIC Trap): bản ghi DNS HTTPS quảng bá `h3` nhưng gói tin UDP/443 bị rơi ngầm, làm trình duyệt bị treo +{stall} ms trước khi TCP dự phòng cứu kết nối."
                ),
                "Mở lưu lượng UDP/443 (QUIC) và ICMPv6 PMTUD trên tường lửa biên/load balancer, hoặc gỡ `alpn=\"h3\"` khỏi DNS HTTPS cho tới khi UDP/443 hoạt động.".to_string(),
            ),
            (false, ReportLang::En) => (
                format!("QUIC TRAP (+{stall} ms STALL)"),
                format!(
                    "QUIC Trap detected: DNS HTTPS advertises `alpn=\"h3\"` while UDP/443 silently drops packets, adding +{stall} ms of wasted Happy Eyeballs stall before TCP fallback."
                ),
                "Allow inbound UDP/443 and ICMPv6 PMTUD across edge firewalls/load balancers, or remove `alpn=\"h3\"` from DNS HTTPS until QUIC is operational.".to_string(),
            ),
        };

        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: Some(stall),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
        };
    }

    // Zero-stall reachable paths (`fallback_penalty_ms == 0`)
    let clean_lat = format_zero_penalty_latency(rtt_opt, lang);
    let rtt_display = rtt_opt.unwrap_or(0);

    // 5. Missing Parent TLD Glue
    if !record.strict_glue_ready && (status.contains("Glue") || status.starts_with("CRITICAL")) {
        let (badge, diag, rem) = match lang {
            ReportLang::Vi => (
                "CẢNH BÁO: THIẾU GLUE TLD".to_string(),
                "Web IPv6 phản hồi tốt (0 ms phạt), nhưng thiếu bản ghi Glue IPv6 cho Nameserver tại máy chủ tên miền cấp cao (VNNIC / TLD) — không phân giải được trên resolver thuần IPv6.".to_string(),
                "Đăng ký bản ghi Glue IPv6 (AAAA cho ns1/ns2...) tại nhà đăng ký tên miền để đồng bộ lên registry cấp cao (.vn / gTLD).".to_string(),
            ),
            ReportLang::En => (
                "WARN: MISSING TLD GLUE".to_string(),
                "Web IPv6 responds cleanly (0 ms penalty), but the parent TLD registry lacks IPv6 Glue records—breaking strict IPv6-only recursive resolution.".to_string(),
                "Register IPv6 Glue (AAAA host objects) for your authoritative nameservers at your domain registrar.".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: false,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file: None,
        };
    }

    // 6. Missing MX IPv6
    if !record.mx_ipv6_ready {
        let (badge, diag, rem) = match lang {
            ReportLang::Vi => (
                "CẢNH BÁO: THIẾU MX IPV6".to_string(),
                "Web IPv6 hoạt động ổn định (0 ms phạt), nhưng các máy chủ thư điện tử (Mail Exchange - MX) chưa hỗ trợ định tuyến AAAA IPv6.".to_string(),
                "Bổ sung bản ghi AAAA cho các hostname máy chủ MX và mở cổng SMTP/TLS qua IPv6 để nhận thư từ các hệ thống thuần IPv6.".to_string(),
            ),
            ReportLang::En => (
                "WARN: MISSING MX IPV6".to_string(),
                "Web IPv6 is healthy (0 ms penalty), but corporate Mail Exchange (MX) hosts lack IPv6 AAAA records.".to_string(),
                "Publish AAAA records for your MX mail hosts and enable dual-stack SMTP/TLS listeners.".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: false,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file: None,
        };
    }

    // 7. Route Locality (HKG/SIN Hairpin or Off-Shore .vn) & Transport / Type-65 Warnings
    if status.starts_with("WARN:") || route_state == "warn" {
        let is_route_warn = route_state == "warn";
        let (badge, diag, rem) = match (is_route_warn, lang) {
            (true, ReportLang::Vi) => (
                "CẢNH BÁO: ĐỊNH TUYẾN QUỐC TẾ".to_string(),
                format!(
                    "Kết nối IPv6 thành công ({rtt_display} ms RTT, 0 ms phạt), nhưng lưu lượng đang đi vòng hoặc đặt ngoài lãnh thổ Việt Nam ({route_summary}) — chịu rủi ro đứt cáp biển và lưu trữ dữ liệu xuyên biên giới (PDPL)."
                ),
                "Quảng bá dải IPv6 trực tiếp qua trạm trung chuyển quốc gia VNIX / Viettel IDC (HAN/SGN) hoặc bật PoP CDN nội địa Việt Nam cho cả IPv4 lẫn IPv6.".to_string(),
            ),
            (true, ReportLang::En) => (
                "WARN: OFF-SHORE / HAIRPIN ROUTE".to_string(),
                status.to_string(),
                "Peer IPv6 prefixes domestically at VNIX / Viettel IDC (HAN/SGN) or enable domestic Vietnam CDN edge PoPs on both IPv4 and IPv6.".to_string(),
            ),
            (false, ReportLang::Vi) => (
                "CẢNH BÁO: TỐI ƯU H3 / DNS".to_string(),
                format!(
                    "Kết nối IPv6 thành công ({rtt_display} ms RTT, 0 ms phạt), nhưng phát hiện điểm nghẽn tối ưu HEv3 / DNS HTTPS (Type 65): {status}"
                ),
                "Công bố bản ghi DNS HTTPS (Type 65) với alpn=\"h3\" + ipv6hint đồng bộ, mở UDP/443 nếu quảng bá h3 và tối ưu định tuyến BGP nội địa (VNIX).".to_string(),
            ),
            (false, ReportLang::En) => (
                "WARN: H3 / DNS HYGIENE".to_string(),
                status.to_string(),
                "Publish an RFC 9460 DNS HTTPS (Type 65) record with alpn=\"h3\" and symmetric ipv6hint, verify UDP/443 reachability, and optimize domestic VNIX peering.".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary,
            route_state,
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file: None,
        };
    }

    // 8. Fully Compliant 2030 Mandate (`OptimalQuic` or `CleanTcp` with all gates green)
    let proto_vi = if matches!(record.hev3_verdict, Some(Hev3Verdict::OptimalQuic)) {
        "IPv6 HTTP/3 QUIC"
    } else {
        "IPv6 HTTPS/TLS 1.3"
    };
    let proto_en = if matches!(record.hev3_verdict, Some(Hev3Verdict::OptimalQuic)) {
        "Native IPv6 HTTP/3 QUIC"
    } else {
        "Native IPv6 HTTPS/TLS 1.3"
    };

    let (badge, diag, rem) = match lang {
        ReportLang::Vi => (
            "ĐẠT CHUẨN LỘ TRÌNH 2030".to_string(),
            format!(
                "Hạ tầng tuân thủ toàn diện lộ trình IPv6 Việt Nam 2026–2030: đầy đủ AAAA, MX, NS và Glue TLD. Bắt tay {proto_vi} hoàn tất trong {rtt_display} ms (0 ms độ trễ phạt)."
            ),
            "Duy trì giám sát định kỳ chứng chỉ TLS, quy tắc tường lửa UDP/443 (HTTP/3) và tính nhất quán bản ghi Glue tại nhà đăng ký tên miền.".to_string(),
        ),
        ReportLang::En => (
            "2030 MANDATE COMPLIANT".to_string(),
            format!(
                "Infrastructure is fully 2026–2030 IPv6 Mandate Compliant across AAAA, MX, NS, and TLD Glue. {proto_en} completed in {rtt_display} ms (0 ms penalty)."
            ),
            "Maintain continuous monitoring on TLS renewals, UDP/443 HTTP/3 firewall rules, and registrar TLD Glue records.".to_string(),
        ),
    };

    TypstAuditRecord {
        domain: &record.domain,
        web_ipv6_ready: record.web_ipv6_ready,
        web_ipv6_reachable: true,
        l7_state: "pass",
        mx_ipv6_ready: record.mx_ipv6_ready,
        ns_ipv6_ready: record.ns_ipv6_ready,
        strict_glue_ready: record.strict_glue_ready,
        probe_rtt_ms: rtt_opt,
        fallback_penalty_ms: Some(0),
        hev3_verdict: record.hev3_verdict,
        route_summary,
        route_state,
        vulnerability_status: status,
        severity: "pass",
        badge_label: badge,
        localized_diagnosis: diag,
        localized_remediation: rem,
        latency_summary: clean_lat,
        waterfall_file: None,
    }
}

/// Compiles the Typst dossier in memory using the default language (`ReportLang::Vi`).
pub fn render_pdf_bytes(dossier: &[AuditReport]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    render_pdf_bytes_with_lang(dossier, ReportLang::default())
}

/// Compiles the localized (`vi` or `en`) Typst template into raw PDF bytes in RAM.
pub fn render_pdf_bytes_with_lang(
    dossier: &[AuditReport],
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let logo_bytes = include_bytes!("../assets/logo.png");
    let mut builder =
        typst_bake::document!("audit_template.typ").add_file("logo.png", logo_bytes.to_vec())?;

    let mut typst_records = Vec::with_capacity(dossier.len());
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut crit_count = 0usize;

    for (idx, record) in dossier.iter().enumerate() {
        let waterfall_file = if has_happy_eyeballs_penalty(record) {
            let (stall_ms, rescue_ms) = waterfall_bar_durations(record);
            if let Ok(png_bytes) = generate_waterfall_chart_png(stall_ms, rescue_ms, lang) {
                let safe_stem: String = record
                    .domain
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect();
                let image_name = format!("{safe_stem}_{idx}_waterfall.png");
                builder = builder.add_file(&image_name, png_bytes)?;
                Some(image_name)
            } else {
                None
            }
        } else {
            None
        };

        let view = localize_record(record, lang, waterfall_file);
        match view.severity {
            "pass" => pass_count += 1,
            "warn" => warn_count += 1,
            _ => crit_count += 1,
        }
        typst_records.push(view);
    }

    let meta = TypstMeta {
        lang: lang.as_code(),
        generated_at_ict: crate::timezone::format_ict_report_stamp(
            crate::timezone::now_ict(),
            matches!(lang, ReportLang::Vi),
        ),
        total_domains: typst_records.len(),
        pass_count,
        warn_count,
        crit_count,
    };

    let meta_bytes = serde_json::to_vec(&meta)?;
    let dossier_bytes = serde_json::to_vec(&typst_records)?;

    builder = builder
        .add_file("meta.json", meta_bytes)?
        .add_file("dossier.json", dossier_bytes)?;

    let pdf_bytes = builder.to_pdf()?;
    Ok(pdf_bytes)
}

/// CLI helper: compiles the default-language PDF in memory and writes it to `output_path`.
pub fn generate_pdf(
    dossier: &[AuditReport],
    output_path: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    generate_pdf_with_lang(dossier, output_path, ReportLang::default())
}

/// CLI helper: compiles the localized (`vi` or `en`) PDF in memory and writes it to `output_path`.
pub fn generate_pdf_with_lang(
    dossier: &[AuditReport],
    output_path: &str,
    lang: ReportLang,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let pdf_bytes = render_pdf_bytes_with_lang(dossier, lang)?;
    fs::write(output_path, pdf_bytes)?;
    tracing::info!(
        lang = lang.as_code(),
        "✅ Executive PDF report saved (Zero external dependencies)."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::domain::BrowserProfile;

    use super::*;

    fn sample_portfolio() -> Vec<AuditReport> {
        let mut fast_ok = AuditReport {
            domain: "google.com".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(24),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::OptimalQuic),
            route_locality: Some(RouteLocalityKind::DomesticVietnam),
            route_summary: Some("Domestic VN (HAN 24ms)".to_string()),
            rtt_delta_ms: Some(0),
            ..Default::default()
        };
        fast_ok.synthesize_diagnosis();

        let mut overseas_clean = AuditReport {
            domain: "us-origin.example.com".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(285),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::CleanTcp),
            route_locality: Some(RouteLocalityKind::OverseasLongHaul),
            route_summary: Some("Overseas Long-Haul (SJC 285ms)".to_string()),
            ..Default::default()
        };
        overseas_clean.synthesize_diagnosis();

        let mut firefox_trap = AuditReport {
            domain: "quic-trap.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(58),
            fallback_penalty_ms: Some(50),
            hev3_verdict: Some(Hev3Verdict::QuicTrap),
            ..Default::default()
        };
        firefox_trap.synthesize_full_diagnosis(BrowserProfile::Firefox, None, None);

        let mut vantage_skip = AuditReport {
            domain: "vnnic.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: false,
            mx_ipv6_ready: false,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            hev3_verdict: Some(Hev3Verdict::VantageIpv4Only),
            route_locality: Some(RouteLocalityKind::DomesticVietnam),
            route_summary: Some("Domestic VN (VN · AS24088 (9ms))".to_string()),
            ..Default::default()
        };
        vantage_skip.synthesize_diagnosis();

        let mut offshore_vn = AuditReport {
            domain: "saas-startup.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(44),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::OptimalQuic),
            route_locality: Some(RouteLocalityKind::OverseasRegional),
            route_summary: Some("Overseas Hub (SIN 44ms)".to_string()),
            ..Default::default()
        };
        offshore_vn.synthesize_diagnosis();

        let mut ipv4_only = AuditReport {
            domain: "dichvucong.gov.vn".to_string(),
            web_ipv6_ready: false,
            ..Default::default()
        };
        ipv4_only.synthesize_diagnosis();

        vec![
            fast_ok,
            overseas_clean,
            firefox_trap,
            vantage_skip,
            offshore_vn,
            ipv4_only,
        ]
    }

    #[test]
    fn report_distinguishes_clean_overseas_rtt_quic_trap_offshore_vn_and_vantage_ipv4_only() {
        let portfolio = sample_portfolio();

        // Non-.vn overseas 285ms server has 0ms stall -> pass, no waterfall
        assert!(!has_happy_eyeballs_penalty(&portfolio[1]));
        let overseas_view = localize_record(&portfolio[1], ReportLang::En, None);
        assert_eq!(overseas_view.severity, "pass");
        assert_eq!(overseas_view.route_state, "pass");
        assert_eq!(overseas_view.latency_summary, "285 ms RTT · 0 ms penalty");

        // Firefox 50ms QUIC Trap -> warn + waterfall
        assert!(has_happy_eyeballs_penalty(&portfolio[2]));
        let trap_view = localize_record(&portfolio[2], ReportLang::En, Some("wf.png".to_string()));
        assert_eq!(trap_view.severity, "warn");
        assert_eq!(trap_view.latency_summary, "+50 ms stall (58 ms total)");

        // Vantage IPv4-Only -> warn + l7_state "skipped", domestic route preserved
        assert!(!has_happy_eyeballs_penalty(&portfolio[3]));
        let vantage_view = localize_record(&portfolio[3], ReportLang::Vi, None);
        assert_eq!(vantage_view.severity, "warn");
        assert_eq!(vantage_view.l7_state, "skipped");
        assert_eq!(vantage_view.route_state, "pass");

        // Off-shore .vn domain hosted in Singapore -> warn on route_state & severity, 0ms waterfall
        assert!(!has_happy_eyeballs_penalty(&portfolio[4]));
        let offshore_view = localize_record(&portfolio[4], ReportLang::Vi, None);
        assert_eq!(offshore_view.severity, "warn");
        assert_eq!(offshore_view.route_state, "warn");
    }

    #[test]
    fn compiles_vietnamese_and_english_executive_pdfs_in_ram() {
        let portfolio = sample_portfolio();

        let vi_pdf = render_pdf_bytes_with_lang(&portfolio, ReportLang::Vi)
            .expect("Vietnamese Typst PDF should compile cleanly");
        let en_pdf = render_pdf_bytes_with_lang(&portfolio, ReportLang::En)
            .expect("English Typst PDF should compile cleanly");

        assert!(vi_pdf.starts_with(b"%PDF-"));
        assert!(en_pdf.starts_with(b"%PDF-"));
        assert!(vi_pdf.len() > 5_000);
        assert!(en_pdf.len() > 5_000);
        assert_ne!(
            vi_pdf, en_pdf,
            "Vietnamese and English PDF payloads must render distinct localized copy"
        );
    }
}

/*
use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::sync::Once;

use image::{ImageFormat, RgbImage};
use plotters::prelude::*;
use plotters::style::{register_font, FontStyle};
use serde::Serialize;

use crate::RouteLocalityKind;
use crate::domain::primitives::Hev3Verdict;
use crate::dto::AuditReport;

static INIT_FONTS: Once = Once::new();

/// Supported executive PDF dossier languages (kept clap-free for library purity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportLang {
    /// Tiếng Việt (default for Vietnamese enterprise & VNNIC mandate dossiers).
    #[default]
    Vi,
    /// English (for international engineering & board reporting).
    En,
}

impl ReportLang {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Vi => "vi",
            Self::En => "en",
        }
    }

    pub fn from_query(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("en") {
            Self::En
        } else {
            Self::Vi
        }
    }
}

#[derive(Serialize)]
struct TypstMeta {
    lang: &'static str,
    total_domains: usize,
    pass_count: usize,
    warn_count: usize,
    crit_count: usize,
}

#[derive(Serialize)]
struct TypstAuditRecord<'a> {
    domain: &'a str,
    web_ipv6_ready: bool,
    web_ipv6_reachable: bool,
    l7_state: &'static str,
    mx_ipv6_ready: bool,
    ns_ipv6_ready: bool,
    strict_glue_ready: bool,
    probe_rtt_ms: Option<u64>,
    fallback_penalty_ms: Option<u64>,
    hev3_verdict: Option<Hev3Verdict>,
    route_summary: String,
    route_state: &'static str, // "pass" | "warn" | "muted"
    vulnerability_status: &'a str,
    severity: &'static str,
    badge_label: String,
    localized_diagnosis: String,
    localized_remediation: String,
    latency_summary: String,
    waterfall_file: Option<String>,
}

fn ensure_fonts_registered() {
    INIT_FONTS.call_once(|| {
        let _ = register_font(
            "sans-serif",
            FontStyle::Normal,
            include_bytes!("../fonts/Roboto-Regular.ttf"),
        );
        let _ = register_font(
            "sans-serif",
            FontStyle::Bold,
            include_bytes!("../fonts/Roboto-Bold.ttf"),
        );
        let _ = register_font(
            "sans-serif",
            FontStyle::Italic,
            include_bytes!("../fonts/Roboto-Italic.ttf"),
        );
    });
}

fn is_vantage_ipv4_only(record: &AuditReport) -> bool {
    matches!(record.hev3_verdict, Some(Hev3Verdict::VantageIpv4Only))
        || record
            .vulnerability_status
            .starts_with("WARN [VANTAGE-IPV4-ONLY]")
}

/// Returns `true` only when the domain suffered an actual IPv6 blackhole/rejection or a
/// Happy Eyeballs QUIC Trap stall — never on IPv4-only auditor hosts or clean overseas RTTs.
fn has_happy_eyeballs_penalty(record: &AuditReport) -> bool {
    if !record.web_ipv6_ready || is_vantage_ipv4_only(record) {
        return false;
    }
    if !record.web_ipv6_reachable {
        return true;
    }
    if let Some(verdict) = record.hev3_verdict {
        return matches!(verdict, Hev3Verdict::QuicTrap | Hev3Verdict::AltSvcQuicTrap);
    }
    let s = record.vulnerability_status.as_str();
    record.fallback_penalty_ms.unwrap_or(0) > 0
        && (s.contains("Happy Eyeballs")
            || s.contains("QUIC Trap")
            || s.contains("Fallback Penalty")
            || s.starts_with("WARN: Degraded IPv6"))
}

/// Resolves the observed winning handshake RTT (`probe_rtt_ms`), falling back cleanly for legacy test structs.
fn effective_probe_rtt_ms(record: &AuditReport) -> Option<u64> {
    if record.probe_rtt_ms.is_some() {
        return record.probe_rtt_ms;
    }
    if record.hev3_verdict.is_none()
        && record.web_ipv6_reachable
        && !has_happy_eyeballs_penalty(record)
    {
        return record.fallback_penalty_ms;
    }
    None
}

fn format_zero_penalty_latency(rtt_ms: Option<u64>, lang: ReportLang) -> String {
    match (rtt_ms, lang) {
        (Some(rtt), ReportLang::Vi) => format!("{rtt} ms RTT · 0 ms phạt"),
        (Some(rtt), ReportLang::En) => format!("{rtt} ms RTT · 0 ms penalty"),
        (None, ReportLang::Vi) => "0 ms phạt".to_string(),
        (None, ReportLang::En) => "0 ms penalty".to_string(),
    }
}

/// Computes `route_summary` and 'route_state' for Hair-Pinning to check Major Global Anycast CDN/Cloud ASNs
fn format_route_for_pdf(record: &AuditReport, lang: ReportLang) -> (String, &'static str) {
    use crate::domain::locality::RouteLocalityKind;
    let raw = record.route_summary.as_deref().unwrap_or("");
    match record.route_locality {
        Some(RouteLocalityKind::DomesticVietnam) => (raw.to_string(), "pass"),
        Some(RouteLocalityKind::AsymmetricOverseasIpv6) => (raw.to_string(), "warn"),
        Some(RouteLocalityKind::OverseasRegional | RouteLocalityKind::OverseasLongHaul) => {
            let state = if record.domain.ends_with(".vn") {
                "warn"
            } else {
                "pass"
            };
            (raw.to_string(), state)
        }
        Some(RouteLocalityKind::AsymmetricOverseasIpv4) => (raw.to_string(), "pass"),
        _ => match lang {
            ReportLang::Vi => ("Chưa xác định".to_string(), "muted"),
            ReportLang::En => ("Indeterminate".to_string(), "muted"),
        },
    }
}

/// Computes `(wasted_stall_ms, rescue_leg_ms)` for the Happy Eyeballs waterfall PNG.
fn waterfall_bar_durations(record: &AuditReport) -> (u64, u64) {
    let stall = record.fallback_penalty_ms.unwrap_or(250).max(1);
    let rescue = match record.hev3_verdict {
        Some(Hev3Verdict::QuicTrap) => record
            .probe_rtt_ms
            .map(|total| total.saturating_sub(stall).max(8))
            .unwrap_or(35),
        Some(Hev3Verdict::AltSvcQuicTrap) => record.probe_rtt_ms.unwrap_or(35).max(8),
        _ => 35,
    };
    (stall, rescue)
}

/// Generates an in-memory Happy Eyeballs waterfall PNG using English labels (backward-compatible).
pub fn generate_waterfall_png(penalty_ms: u64) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    generate_waterfall_png_with_lang(penalty_ms, ReportLang::En)
}

/// Generates a localized Happy Eyeballs waterfall chart in RAM (backward-compatible 2-arg signature).
pub fn generate_waterfall_png_with_lang(
    penalty_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    generate_waterfall_chart_png(penalty_ms, 40, lang)
}

fn generate_waterfall_chart_png(
    penalty_ms: u64,
    rescue_ms: u64,
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    ensure_fonts_registered();
    let root_width = 800;
    let root_height = 250;
    let mut pixel_buffer = vec![0u8; (root_width * root_height * 3) as usize];

    let (x_axis_desc, y_timeout_lbl, y_fallback_lbl) = match lang {
        ReportLang::Vi => (
            "Thời gian chờ (mili-giây / ms)",
            "IPv6 / QUIC Bị Treo",
            "TCP / IPv4 Dự phòng",
        ),
        ReportLang::En => (
            "Time (milliseconds)",
            "IPv6 / QUIC Stall",
            "TCP / IPv4 Rescue",
        ),
    };

    {
        let root = BitMapBackend::with_buffer(&mut pixel_buffer, (root_width, root_height))
            .into_drawing_area();
        root.fill(&WHITE)?;

        let safe_penalty = penalty_ms.max(1);
        let safe_rescue = rescue_ms.max(8);
        let total_end = safe_penalty.saturating_add(safe_rescue);
        let max_x = ((total_end as f32) * 1.18).max((safe_penalty + 60) as f32);

        let mut chart = ChartBuilder::on(&root)
            .margin(20)
            .x_label_area_size(40)
            .y_label_area_size(165)
            .build_cartesian_2d(0f32..max_x, 0..3)?;

        chart
            .configure_mesh()
            .x_desc(x_axis_desc)
            .y_labels(2)
            .y_label_formatter(&|y| match y {
                1 => y_timeout_lbl.to_string(),
                2 => y_fallback_lbl.to_string(),
                _ => String::new(),
            })
            .draw()?;

        // Wasted IPv6 / QUIC stall window (Red)
        chart.draw_series(std::iter::once(Rectangle::new(
            [(0.0, 1), (safe_penalty as f32, 2)],
            RED.filled(),
        )))?;

        // TCP / IPv4 rescue leg (Green)
        chart.draw_series(std::iter::once(Rectangle::new(
            [(safe_penalty as f32, 2), (total_end as f32, 3)],
            GREEN.filled(),
        )))?;

        root.present()?;
    }

    let img = RgbImage::from_raw(root_width, root_height, pixel_buffer)
        .ok_or_else(|| std::io::Error::other("Failed to construct RgbImage from raw pixels"))?;

    let mut png_bytes: Vec<u8> = Vec::new();
    let mut cursor = Cursor::new(&mut png_bytes);
    img.write_to(&mut cursor, ImageFormat::Png)?;

    Ok(png_bytes)
}

fn localize_record<'a>(
    record: &'a AuditReport,
    lang: ReportLang,
    waterfall_file: Option<String>,
) -> TypstAuditRecord<'a> {
    let penalty_ms = record.fallback_penalty_ms.unwrap_or(0);
    let rtt_opt = effective_probe_rtt_ms(record);
    let is_he_penalty = has_happy_eyeballs_penalty(record);
    let status = record.vulnerability_status.as_str();

    // 1. Gate 1 Failure: Domain lacks Web AAAA record
    if !record.web_ipv6_ready {
        let (badge, diag, rem, lat) = match lang {
            ReportLang::Vi => (
                "NGHIÊM TRỌNG: CHỈ IPV4".to_string(),
                format!(
                    "Tên miền {} chưa công bố bản ghi định tuyến AAAA. Website sẽ mất kết nối hoàn toàn trên các mạng di động và FTTH thuần IPv6 theo lộ trình 2026–2030.",
                    record.domain
                ),
                "Cấp phát địa chỉ IPv6 tĩnh trên cân bằng tải/CDN biên, công bố bản ghi DNS AAAA và kiểm thử bắt tay TLS 1.3 trên cả TCP/443 lẫn UDP/443.".to_string(),
                "Không có AAAA".to_string(),
            ),
            ReportLang::En => (
                "CRITICAL: IPV4-ONLY".to_string(),
                format!(
                    "Domain {} publishes no AAAA routing record. The web service drops completely offline on IPv6-only mobile and broadband networks.",
                    record.domain
                ),
                "Provision dual-stack IPv6 VIPs on your edge load balancer or CDN, publish DNS AAAA records, and verify TLS 1.3 over TCP/443 and UDP/443.".to_string(),
                "No AAAA Route".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: record.web_ipv6_reachable,
            l7_state: "fail",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: record.fallback_penalty_ms,
            hev3_verdict: record.hev3_verdict,
            route_summary: Option::Some(RouteLocalityReport),
            route_state: &str, // "pass" | "warn" | "muted"
            vulnerability_status: status,
            severity: "crit",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
        };
    }

    // 2. Honest Vantage-Point Guard: Target has AAAA, but auditor host lacks IPv6 egress
    if is_vantage_ipv4_only(record) {
        let mut gaps_vi = Vec::new();
        if !record.mx_ipv6_ready {
            gaps_vi.push("MX thiếu AAAA");
        }
        if !record.ns_ipv6_ready {
            gaps_vi.push("NS thiếu AAAA");
        }
        if !record.strict_glue_ready {
            gaps_vi.push("thiếu Glue TLD");
        }
        let gap_note_vi = if gaps_vi.is_empty() {
            "Tất cả cổng DNS IPv6 (AAAA, MX, NS, Glue TLD) đều đạt chuẩn".to_string()
        } else {
            format!(
                "Có bản ghi Web AAAA nhưng phát hiện thiếu sót DNS ({})",
                gaps_vi.join("; ")
            )
        };

        let (badge, diag, rem, lat) = match lang {
            ReportLang::Vi => (
                "MÁY TRẠM IPV4-ONLY".to_string(),
                format!(
                    "{gap_note_vi}. Tuy nhiên kết nối mạng hiện tại của máy trạm kiểm toán chưa có định tuyến IPv6 ra ngoài — tạm bỏ qua phép đo chủ động Lớp 7 TLS/QUIC."
                ),
                "Chạy lại phiên kiểm toán từ mạng Dual-Stack hoặc máy chủ tại Viettel IDC để xác thực đầy đủ độ trễ đua giao thức Lớp 7 HTTP/3 QUIC và Gate 4.".to_string(),
                "Bỏ qua L7 (IPv4-Only)".to_string(),
            ),
            ReportLang::En => (
                "HOST IPV4-ONLY".to_string(),
                status.to_string(),
                "Re-run this audit from a Dual-Stack network or Viettel IDC node to actively verify Layer-7 HTTP/3 QUIC handshakes and Gate-4 micro-burst stability.".to_string(),
                "L7 Skipped (IPv4-Only)".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: false,
            l7_state: "skipped",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: None,
            fallback_penalty_ms: None,
            hev3_verdict: record.hev3_verdict,
            route_summary: String,
            route_state: &'static str, // "pass" | "warn" | "muted"
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file: None,
        };
    }

    // 3. Fatal Layer-7 Failure: Blackhole Timeout, ECH Lockout, or Active Firewall Reject
    if !record.web_ipv6_reachable {
        let is_blackhole = matches!(record.hev3_verdict, Some(Hev3Verdict::BlackholeTimeout))
            || penalty_ms >= 4500;
        let stall = if is_blackhole {
            penalty_ms.max(5000)
        } else {
            penalty_ms.max(1)
        };

        let (badge, diag, rem, lat) = match (is_blackhole, lang) {
            (true, ReportLang::Vi) => (
                format!("LỖ ĐEN IPV6 (+{stall} ms)"),
                format!(
                    "Phát hiện lỗ đen định tuyến IPv6: có bản ghi AAAA nhưng tường lửa/WAF làm rơi toàn bộ kết nối Lớp 7 suốt {stall} ms trước khi trình duyệt rơi về IPv4."
                ),
                "Mở lưu lượng IPv6 inbound trên cổng UDP/443 (QUIC HTTP/3), TCP/443 và ICMPv6 Type 2 (PMTUD) tại tường lửa biên/WAF; hoặc tạm gỡ bản ghi AAAA cho tới khi thông tuyến.".to_string(),
                format!("+{stall} ms (Lỗ đen)"),
            ),
            (true, ReportLang::En) => (
                format!("IPV6 BLACKHOLE (+{stall} ms)"),
                format!(
                    "Complete IPv6 Layer-7 blackhole: AAAA is advertised, but packets drop silently up to the {stall} ms ceiling before legacy IPv4 fallback."
                ),
                "Permit inbound IPv6 UDP/443 (HTTP/3 QUIC), TCP/443, and ICMPv6 Type 2 (PMTUD) across edge firewalls/WAFs, or withdraw the broken AAAA record.".to_string(),
                format!("+{stall} ms (Blackhole)"),
            ),
            (false, ReportLang::Vi) => (
                format!("TỪ CHỐI LỚP 7 ({stall} ms)"),
                format!(
                    "Có bản ghi AAAA nhưng máy chủ hoặc tường lửa chủ động từ chối bắt tay IPv6 TLS/QUIC sau {stall} ms ({status})."
                ),
                "Kiểm tra listener IPv6 `[::]:443` trên Nginx/Caddy/ALB, chứng chỉ TLS SNI và chính sách ACL tường lửa IPv6.".to_string(),
                format!("Từ chối L7 ({stall} ms)"),
            ),
            (false, ReportLang::En) => (
                format!("L7 REJECTED ({stall} ms)"),
                format!(
                    "Target publishes AAAA, but edge firewall or origin actively rejected IPv6 TLS/QUIC in {stall} ms ({status})."
                ),
                "Verify `[::]:443` listeners on your reverse proxy/load balancer, TLS SNI certificates, and IPv6 firewall ACLs.".to_string(),
                format!("L7 Rejected ({stall} ms)"),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: false,
            l7_state: "fail",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: record.fallback_penalty_ms,
            hev3_verdict: record.hev3_verdict,
            route_summary: String,
            route_state: &'static str, // "pass" | "warn" | "muted"
            vulnerability_status: status,
            severity: "crit",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
        };
    }

    // 4. Gate 3 QUIC Trap / Alt-Svc QUIC Trap (`fallback_penalty_ms > 0`)
    if is_he_penalty {
        let stall = penalty_ms.max(1);
        let is_alt_svc = matches!(record.hev3_verdict, Some(Hev3Verdict::AltSvcQuicTrap));

        let lat = match (is_alt_svc, rtt_opt, lang) {
            (true, Some(tcp_ms), ReportLang::Vi) => {
                format!("+{stall} ms lặp lại ({tcp_ms} ms TCP)")
            }
            (true, Some(tcp_ms), ReportLang::En) => {
                format!("+{stall} ms repeat ({tcp_ms} ms TCP)")
            }
            (false, Some(tot_ms), ReportLang::Vi) => {
                format!("+{stall} ms phạt ({tot_ms} ms tổng)")
            }
            (false, Some(tot_ms), ReportLang::En) => {
                format!("+{stall} ms stall ({tot_ms} ms total)")
            }
            (_, None, ReportLang::Vi) => format!("+{stall} ms (Phạt HEv3)"),
            (_, None, ReportLang::En) => format!("+{stall} ms (HEv3 Stall)"),
        };

        let (badge, diag, rem) = match (is_alt_svc, lang) {
            (true, ReportLang::Vi) => (
                format!("BẪY ALT-SVC QUIC (+{stall} ms)"),
                format!(
                    "Máy chủ quảng bá header HTTP `Alt-Svc: h3` nhưng tường lửa chặn ngầm cổng UDP/443 — khiến các lượt truy cập lặp lại bị treo +{stall} ms trước khi rơi về TCP."
                ),
                "Mở cổng inbound IPv6 UDP/443 tại tường lửa biên/WAF để thông tuyến HTTP/3 QUIC, hoặc tắt phát quảng bá `Alt-Svc: h3` trên web server.".to_string(),
            ),
            (true, ReportLang::En) => (
                format!("ALT-SVC QUIC TRAP (+{stall} ms)"),
                format!(
                    "Origin advertises HTTP `Alt-Svc: h3` while UDP/443 drops QUIC packets—stalling repeat browser visits by +{stall} ms before TCP fallback."
                ),
                "Open inbound IPv6 UDP/443 on edge firewalls/WAFs so HTTP/3 completes, or remove the broken `Alt-Svc: h3` response header.".to_string(),
            ),
            (false, ReportLang::Vi) => (
                format!("BẪY QUIC (+{stall} ms PHẠT)"),
                format!(
                    "Phát hiện Bẫy QUIC (QUIC Trap): bản ghi DNS HTTPS quảng bá `h3` nhưng gói tin UDP/443 bị rơi ngầm, làm trình duyệt bị treo +{stall} ms trước khi TCP dự phòng cứu kết nối."
                ),
                "Mở lưu lượng UDP/443 (QUIC) và ICMPv6 PMTUD trên tường lửa biên/load balancer, hoặc gỡ `alpn=\"h3\"` khỏi DNS HTTPS cho tới khi UDP/443 hoạt động.".to_string(),
            ),
            (false, ReportLang::En) => (
                format!("QUIC TRAP (+{stall} ms STALL)"),
                format!(
                    "QUIC Trap detected: DNS HTTPS advertises `alpn=\"h3\"` while UDP/443 silently drops packets, adding +{stall} ms of wasted Happy Eyeballs stall before TCP fallback."
                ),
                "Allow inbound UDP/443 and ICMPv6 PMTUD across edge firewalls/load balancers, or remove `alpn=\"h3\"` from DNS HTTPS until QUIC is operational.".to_string(),
            ),
        };

        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: record.probe_rtt_ms,
            fallback_penalty_ms: Some(stall),
            hev3_verdict: record.hev3_verdict,
            route_summary: String,
            route_state: &'static str, // "pass" | "warn" | "muted"
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: lat,
            waterfall_file,
        };
    }

    // Zero-stall reachable paths (`fallback_penalty_ms == 0`)
    let clean_lat = format_zero_penalty_latency(rtt_opt, lang);
    let rtt_display = rtt_opt.unwrap_or(0);

    // 5. Missing Parent TLD Glue
    if !record.strict_glue_ready && (status.contains("Glue") || status.starts_with("CRITICAL")) {
        let (badge, diag, rem) = match lang {
            ReportLang::Vi => (
                "CẢNH BÁO: THIẾU GLUE TLD".to_string(),
                "Web IPv6 phản hồi tốt (0 ms phạt), nhưng thiếu bản ghi Glue IPv6 cho Nameserver tại máy chủ tên miền cấp cao (VNNIC / TLD) — không phân giải được trên resolver thuần IPv6.".to_string(),
                "Đăng ký bản ghi Glue IPv6 (AAAA cho ns1/ns2...) tại nhà đăng ký tên miền để đồng bộ lên registry cấp cao (.vn / gTLD).".to_string(),
            ),
            ReportLang::En => (
                "WARN: MISSING TLD GLUE".to_string(),
                "Web IPv6 responds cleanly (0 ms penalty), but the parent TLD registry lacks IPv6 Glue records—breaking strict IPv6-only recursive resolution.".to_string(),
                "Register IPv6 Glue (AAAA host objects) for your authoritative nameservers at your domain registrar.".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: false,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary: String,
            route_state: &'static str, // "pass" | "warn" | "muted"
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file: None,
        };
    }

    // 6. Missing MX IPv6
    if !record.mx_ipv6_ready {
        let (badge, diag, rem) = match lang {
            ReportLang::Vi => (
                "CẢNH BÁO: THIẾU MX IPV6".to_string(),
                "Web IPv6 hoạt động ổn định (0 ms phạt), nhưng các máy chủ thư điện tử (Mail Exchange - MX) chưa hỗ trợ định tuyến AAAA IPv6.".to_string(),
                "Bổ sung bản ghi AAAA cho các hostname máy chủ MX và mở cổng SMTP/TLS qua IPv6 để nhận thư từ các hệ thống thuần IPv6.".to_string(),
            ),
            ReportLang::En => (
                "WARN: MISSING MX IPV6".to_string(),
                "Web IPv6 is healthy (0 ms penalty), but corporate Mail Exchange (MX) hosts lack IPv6 AAAA records.".to_string(),
                "Publish AAAA records for your MX mail hosts and enable dual-stack SMTP/TLS listeners.".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: false,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary: String,
            route_state: &'static str, // "pass" | "warn" | "muted"
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file: None,
        };
    }

    // 7. Transport / Type-65 HTTPS / Slow-Stagger Hygiene Warnings (`0ms` stall)
    if status.starts_with("WARN:") {
        let (badge, diag, rem) = match lang {
            ReportLang::Vi => (
                "CẢNH BÁO: TỐI ƯU H3 / DNS".to_string(),
                format!(
                    "Kết nối IPv6 thành công ({rtt_display} ms RTT, 0 ms phạt), nhưng phát hiện điểm nghẽn tối ưu HEv3 / DNS HTTPS (Type 65): {status}"
                ),
                "Công bố bản ghi DNS HTTPS (Type 65) với alpn=\"h3\" + ipv6hint đồng bộ, mở UDP/443 nếu quảng bá h3 và tối ưu định tuyến BGP nội địa (VNIX).".to_string(),
            ),
            ReportLang::En => (
                "WARN: H3 / DNS HYGIENE".to_string(),
                status.to_string(),
                "Publish an RFC 9460 DNS HTTPS (Type 65) record with alpn=\"h3\" and symmetric ipv6hint, verify UDP/443 reachability, and optimize domestic VNIX peering.".to_string(),
            ),
        };
        return TypstAuditRecord {
            domain: &record.domain,
            web_ipv6_ready: record.web_ipv6_ready,
            web_ipv6_reachable: true,
            l7_state: "pass",
            mx_ipv6_ready: record.mx_ipv6_ready,
            ns_ipv6_ready: record.ns_ipv6_ready,
            strict_glue_ready: record.strict_glue_ready,
            probe_rtt_ms: rtt_opt,
            fallback_penalty_ms: Some(0),
            hev3_verdict: record.hev3_verdict,
            route_summary: String,
            route_state: &'static str, // "pass" | "warn" | "muted"
            vulnerability_status: status,
            severity: "warn",
            badge_label: badge,
            localized_diagnosis: diag,
            localized_remediation: rem,
            latency_summary: clean_lat,
            waterfall_file: None,
        };
    }

    // 8. Fully Compliant 2030 Mandate (`OptimalQuic` or `CleanTcp` with all 5 gates green)
    let proto_vi = if matches!(record.hev3_verdict, Some(Hev3Verdict::OptimalQuic)) {
        "IPv6 HTTP/3 QUIC"
    } else {
        "IPv6 HTTPS/TLS 1.3"
    };
    let proto_en = if matches!(record.hev3_verdict, Some(Hev3Verdict::OptimalQuic)) {
        "Native IPv6 HTTP/3 QUIC"
    } else {
        "Native IPv6 HTTPS/TLS 1.3"
    };

    let (badge, diag, rem) = match lang {
        ReportLang::Vi => (
            "ĐẠT CHUẨN LỘ TRÌNH 2030".to_string(),
            format!(
                "Hạ tầng tuân thủ toàn diện lộ trình IPv6 Việt Nam 2026–2030: đầy đủ AAAA, MX, NS và Glue TLD. Bắt tay {proto_vi} hoàn tất trong {rtt_display} ms (0 ms độ trễ phạt)."
            ),
            "Duy trì giám sát định kỳ chứng chỉ TLS, quy tắc tường lửa UDP/443 (HTTP/3) và tính nhất quán bản ghi Glue tại nhà đăng ký tên miền.".to_string(),
        ),
        ReportLang::En => (
            "2030 MANDATE COMPLIANT".to_string(),
            format!(
                "Infrastructure is fully 2026–2030 IPv6 Mandate Compliant across AAAA, MX, NS, and TLD Glue. {proto_en} completed in {rtt_display} ms (0 ms penalty)."
            ),
            "Maintain continuous monitoring on TLS renewals, UDP/443 HTTP/3 firewall rules, and registrar TLD Glue records.".to_string(),
        ),
    };

    TypstAuditRecord {
        domain: &record.domain,
        web_ipv6_ready: record.web_ipv6_ready,
        web_ipv6_reachable: true,
        l7_state: "pass",
        mx_ipv6_ready: record.mx_ipv6_ready,
        ns_ipv6_ready: record.ns_ipv6_ready,
        strict_glue_ready: record.strict_glue_ready,
        probe_rtt_ms: rtt_opt,
        fallback_penalty_ms: Some(0),
        hev3_verdict: record.hev3_verdict,
        route_summary: String,
        route_state: &'static str, // "pass" | "warn" | "muted"
        vulnerability_status: status,
        severity: "pass",
        badge_label: badge,
        localized_diagnosis: diag,
        localized_remediation: rem,
        latency_summary: clean_lat,
        waterfall_file: None,
    }
}

/// Compiles the Typst dossier in memory using the default language (`ReportLang::Vi`).
pub fn render_pdf_bytes(dossier: &[AuditReport]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    render_pdf_bytes_with_lang(dossier, ReportLang::default())
}

/// Compiles the localized (`vi` or `en`) Typst template into raw PDF bytes in RAM.
pub fn render_pdf_bytes_with_lang(
    dossier: &[AuditReport],
    lang: ReportLang,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let logo_bytes = include_bytes!("../assets/logo.png");
    let mut builder =
        typst_bake::document!("audit_template.typ").add_file("logo.png", logo_bytes.to_vec())?;

    let mut typst_records = Vec::with_capacity(dossier.len());
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut crit_count = 0usize;

    for (idx, record) in dossier.iter().enumerate() {
        let waterfall_file = if has_happy_eyeballs_penalty(record) {
            let (stall_ms, rescue_ms) = waterfall_bar_durations(record);
            if let Ok(png_bytes) = generate_waterfall_chart_png(stall_ms, rescue_ms, lang) {
                let safe_stem: String = record
                    .domain
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect();
                let image_name = format!("{safe_stem}_{idx}_waterfall.png");
                builder = builder.add_file(&image_name, png_bytes)?;
                Some(image_name)
            } else {
                None
            }
        } else {
            None
        };

        let view = localize_record(record, lang, waterfall_file);
        match view.severity {
            "pass" => pass_count += 1,
            "warn" => warn_count += 1,
            _ => crit_count += 1,
        }
        typst_records.push(view);
    }

    let meta = TypstMeta {
        lang: lang.as_code(),
        total_domains: typst_records.len(),
        pass_count,
        warn_count,
        crit_count,
    };

    let meta_bytes = serde_json::to_vec(&meta)?;
    let dossier_bytes = serde_json::to_vec(&typst_records)?;

    builder = builder
        .add_file("meta.json", meta_bytes)?
        .add_file("dossier.json", dossier_bytes)?;

    let pdf_bytes = builder.to_pdf()?;
    Ok(pdf_bytes)
}

/// CLI helper: compiles the default-language PDF in memory and writes it to `output_path`.
pub fn generate_pdf(
    dossier: &[AuditReport],
    output_path: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    generate_pdf_with_lang(dossier, output_path, ReportLang::default())
}

/// CLI helper: compiles the localized (`vi` or `en`) PDF in memory and writes it to `output_path`.
pub fn generate_pdf_with_lang(
    dossier: &[AuditReport],
    output_path: &str,
    lang: ReportLang,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let pdf_bytes = render_pdf_bytes_with_lang(dossier, lang)?;
    fs::write(output_path, pdf_bytes)?;
    tracing::info!(
        lang = lang.as_code(),
        "✅ Executive PDF report saved (Zero external dependencies)."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::domain::BrowserProfile;

    use super::*;

    fn sample_portfolio() -> Vec<AuditReport> {
        // 1. Optimal domestic/Anycast QUIC win (24ms RTT, 0ms penalty)
        let mut fast_ok = AuditReport {
            domain: "google.com".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(24),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::OptimalQuic),
            ..Default::default()
        };
        fast_ok.synthesize_diagnosis();

        // 2. Clean overseas TCP server (285ms physical RTT, 0ms wasted penalty -> MUST NOT be a QUIC Trap)
        let mut overseas_clean = AuditReport {
            domain: "us-origin.example.com".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(285),
            fallback_penalty_ms: Some(0),
            hev3_verdict: Some(Hev3Verdict::CleanTcp),
            ..Default::default()
        };
        overseas_clean.synthesize_diagnosis();

        // 3. Firefox 50ms QUIC Trap (+50ms wasted stall, 58ms total rescue)
        let mut firefox_trap = AuditReport {
            domain: "quic-trap.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: true,
            mx_ipv6_ready: true,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: Some(58),
            fallback_penalty_ms: Some(50),
            hev3_verdict: Some(Hev3Verdict::QuicTrap),
            ..Default::default()
        };
        firefox_trap.synthesize_full_diagnosis(BrowserProfile::Firefox, None, None);

        // 4. Vantage-Point IPv4-Only workstation (MUST render warn + skipped, never false blackhole!)
        let mut vantage_skip = AuditReport {
            domain: "vnnic.vn".to_string(),
            web_ipv6_ready: true,
            web_ipv6_reachable: false,
            mx_ipv6_ready: false,
            ns_ipv6_ready: true,
            strict_glue_ready: true,
            probe_rtt_ms: None,
            fallback_penalty_ms: None,
            hev3_verdict: Some(Hev3Verdict::VantageIpv4Only),
            ..Default::default()
        };
        vantage_skip.synthesize_diagnosis();

        // 5. Legacy IPv4-only domain (no AAAA)
        let mut ipv4_only = AuditReport {
            domain: "dichvucong.gov.vn".to_string(),
            web_ipv6_ready: false,
            ..Default::default()
        };
        ipv4_only.synthesize_diagnosis();

        vec![
            fast_ok,
            overseas_clean,
            firefox_trap,
            vantage_skip,
            ipv4_only,
        ]
    }

    #[test]
    fn report_distinguishes_clean_overseas_rtt_quic_trap_and_vantage_ipv4_only() {
        let portfolio = sample_portfolio();

        // Overseas 285ms server has 0ms stall -> pass, no waterfall
        assert!(!has_happy_eyeballs_penalty(&portfolio[1]));
        let overseas_view = localize_record(&portfolio[1], ReportLang::En, None);
        assert_eq!(overseas_view.severity, "pass");
        assert_eq!(overseas_view.latency_summary, "285 ms RTT · 0 ms penalty");

        // Firefox 50ms QUIC Trap -> warn + waterfall
        assert!(has_happy_eyeballs_penalty(&portfolio[2]));
        let trap_view = localize_record(&portfolio[2], ReportLang::En, Some("wf.png".to_string()));
        assert_eq!(trap_view.severity, "warn");
        assert_eq!(trap_view.latency_summary, "+50 ms stall (58 ms total)");

        // Vantage IPv4-Only -> warn + l7_state "skipped", never crit blackhole
        assert!(!has_happy_eyeballs_penalty(&portfolio[3]));
        let vantage_view = localize_record(&portfolio[3], ReportLang::Vi, None);
        assert_eq!(vantage_view.severity, "warn");
        assert_eq!(vantage_view.l7_state, "skipped");
    }

    #[test]
    fn compiles_vietnamese_and_english_executive_pdfs_in_ram() {
        let portfolio = sample_portfolio();

        let vi_pdf = render_pdf_bytes_with_lang(&portfolio, ReportLang::Vi)
            .expect("Vietnamese Typst PDF should compile cleanly");
        let en_pdf = render_pdf_bytes_with_lang(&portfolio, ReportLang::En)
            .expect("English Typst PDF should compile cleanly");

        assert!(vi_pdf.starts_with(b"%PDF-"));
        assert!(en_pdf.starts_with(b"%PDF-"));
        assert!(vi_pdf.len() > 5_000);
        assert!(en_pdf.len() > 5_000);
        assert_ne!(
            vi_pdf, en_pdf,
            "Vietnamese and English PDF payloads must render distinct localized copy"
        );
    }
}
*/
