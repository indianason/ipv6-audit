// templates/audit_template.typ

// =====================================================================
// TRANSVINA IPv6-AUDIT - TYPST LAYOUT ENGINE (v0.3.6 PQC EDITION)
// =====================================================================
// Bilingual (VI / EN) Executive PDF Dossier — IPv6-Only + TCVN Post-Quantum
// Statically baked into the Rust binary via typst-bake + embedded Roboto fonts.
// Uses pure Typst vector icons for ✓ / ✕ / ⚠ because Roboto (1,326 glyphs) omits Dingbats.

#let meta = json("meta.json")
#let records = json("dossier.json")
#let is_vi = meta.lang == "vi"

#let app_ver = meta.at("app_version", default: "v0.3.6")

#let t = if is_vi {
  (
    kicker: "TRANSVINA IPV6-AUDIT · HỒ SƠ KIỂM TOÁN HẠ TẦNG " + app_ver,
    title: "Báo Cáo Đánh Giá Sẵn Sàng IPv6, HEv3 & Hậu Lượng Tử TCVN",
    subtitle: "Đối chiếu QĐ 3369/QĐ-BKHCN (Chương trình IPv6-Only 2026–2030), QĐ 125 & 1226/QĐ-TTg, Dự thảo TCVN PQC (HB-PQSign · ML-KEM · ML-DSA) & RFC 10024",
    lang_tag: "NGÔN NGỮ: TIẾNG VIỆT (VI)",
    audited_at_lbl: "Thời điểm kiểm toán:",
    kpi_total: "TỔNG TÊN MIỀN",
    kpi_pass: "ĐẠT CHUẨN 2030",
    kpi_warn: "CẢNH BÁO / TRỄ",
    kpi_crit: "NGHIÊM TRỌNG",
    matrix_heading: "1. Tổng Quan Danh Mục Kiểm Toán",
    detail_heading_multi: "2. Hồ Sơ Chẩn Đoán Kỹ Thuật Chi Tiết",
    detail_heading_single: "Hồ Sơ Chẩn Đoán Kỹ Thuật Chi Tiết",
    col_domain: "Tên miền",
    col_pqc: "TCVN PQC",
    col_latency: "RTT / Phạt HEv3",
    col_status: "Kết luận",
    diag_label: "Chẩn đoán kiến trúc:",
    rem_label: "Khuyến nghị khắc phục kỹ thuật:",
    metric_col: "Hạng mục kiểm tra hạ tầng",
    result_col: "Trạng thái xác thực",
    m_web_dns: "1. Định tuyến Web IPv6 (Bản ghi DNS AAAA)",
    m_web_l7: "2. Kết nối Lớp 7 qua IPv6 (TLS 1.3 / HTTP/3 QUIC)",
    m_mx: "3. Máy chủ Thư điện tử Doanh nghiệp (Mail Exchange - MX IPv6)",
    m_ns: "4. Máy chủ Tên miền Thẩm quyền (Authoritative NS IPv6)",
    m_glue: "5. Bản ghi Ủy quyền Glue IPv6 tại TLD Registry (.vn / gTLD)",
    m_he: "6. Đo lường Đua Giao thức HEv3 (Safari 250ms / Chrome 300ms / Firefox 50ms)",
    m_route: "7. Định tuyến Địa lý & Trạm Biên (VNIX Nội địa vs HKG/SIN Quốc tế)",
    m_pqc: "8. Mật mã Hậu lượng tử TCVN / QĐ 125 & 1226 (ML-KEM Song ngăn & TLS 1.3)",
    pqc_card_title: "MA TRẬN SẴN SÀNG HẬU LƯỢNG TỬ TCVN (QĐ 125 & 1226/QĐ-TTg · RFC 10024)",
    pqc_browsers_lbl: "Trình duyệt tại VN nhận:",
    pqc_hrr_lbl: "Ưu tiên PQ (HRR):",
    pqc_tls12_lbl: "Hạ cấp TLS 1.2:",
    pqc_cert_lbl: "Chứng chỉ X.509:",
    val_pass: "Đạt chuẩn (Có)",
    val_fail: "Thiếu / Lỗi (Không)",
    val_vantage_skip: "Bỏ qua (Máy trạm IPv4-Only)",
    wf_caption: "Biểu đồ Thác nước Độ trễ Happy Eyeballs v3: Thời gian treo IPv6/QUIC lãng phí (Đỏ) trước khi TCP/IPv4 dự phòng cứu kết nối (Xanh).",
    wf_caption_headroom: "Biểu đồ Biên an toàn Happy Eyeballs v3: Độ trễ bắt tay IPv6 thắng cuộc (Xanh lam = HTTP/3 QUIC · Xanh lá = TLS 1.3; 0 ms phạt) đối chiếu ngưỡng dự phòng Firefox (50ms), Safari (250ms, Cam) và Chrome (300ms, Đỏ).",
    empty_notice: "Không có dữ liệu tên miền nào trong phiên kiểm toán này.",
    footer_left: "Transvina IPv6-Audit Engine " + app_ver + " · Vận hành tại HostingViet (Hà Nội) · Node new.ap.vn",
    page_word: "Trang ",
  )
} else {
  (
    kicker: "TRANSVINA IPV6-AUDIT · EXECUTIVE INFRASTRUCTURE DOSSIER " + app_ver,
    title: "IPv6, Happy Eyeballs v3 & TCVN Post-Quantum Audit Dossier",
    subtitle: "Evaluated against Vietnam Decision 3369/QĐ-BKHCN (2026–2030 IPv6-Only Program), Decisions 125 & 1226/QĐ-TTg, Draft TCVN PQC & RFC 10024",
    lang_tag: "LANGUAGE: ENGLISH (EN)",
    audited_at_lbl: "Audited at:",
    kpi_total: "DOMAINS AUDITED",
    kpi_pass: "2030 COMPLIANT",
    kpi_warn: "WARNINGS / SLOW",
    kpi_crit: "CRITICAL FAILURES",
    matrix_heading: "1. Portfolio Compliance Summary Matrix",
    detail_heading_multi: "2. Detailed Domain Diagnostic Dossiers",
    detail_heading_single: "Detailed Domain Diagnostic Dossier",
    col_domain: "Target Domain",
    col_pqc: "TCVN PQC",
    col_latency: "RTT / HEv3 Stall",
    col_status: "Verdict",
    diag_label: "Architectural Diagnosis:",
    rem_label: "Engineering Remediation:",
    metric_col: "Infrastructure Verification Check",
    result_col: "Observed Telemetry",
    m_web_dns: "1. Web IPv6 Routing (DNS AAAA Record)",
    m_web_l7: "2. Layer-7 IPv6 Reachability (TLS 1.3 / HTTP/3 QUIC)",
    m_mx: "3. Corporate Mail Exchange (MX IPv6 Readiness)",
    m_ns: "4. Authoritative Nameservers (NS Dual-Stack Readiness)",
    m_glue: "5. Parent TLD Registry IPv6 Glue Delegation (.vn / gTLD)",
    m_he: "6. Happy Eyeballs v3 Race Telemetry (Safari 250ms / Chrome 300ms / Firefox 50ms)",
    m_route: "7. Geographic Routing & Edge PoP (Domestic VNIX vs HKG/SIN)",
    m_pqc: "8. Post-Quantum TCVN / Decisions 125 & 1226 (Dual-Stack ML-KEM & TLS 1.3)",
    pqc_card_title: "TCVN POST-QUANTUM READINESS MATRIX (DECISIONS 125 & 1226 · RFC 10024)",
    pqc_browsers_lbl: "What VN Browsers Negotiate:",
    pqc_hrr_lbl: "Server PQ Priority (HRR):",
    pqc_tls12_lbl: "TLS 1.2 Downgrade:",
    pqc_cert_lbl: "X.509 Certificate:",
    val_pass: "Verified (Pass)",
    val_fail: "Missing / Failed",
    val_vantage_skip: "Skipped (Host IPv4-Only)",
    wf_caption: "Happy Eyeballs v3 Latency Waterfall: Wasted IPv6/QUIC stall window (Red) prior to TCP/IPv4 rescue leg (Green).",
    wf_caption_headroom: "Happy Eyeballs v3 Headroom Waterfall: Winning native IPv6 handshake RTT (Teal = HTTP/3 QUIC · Green = TLS 1.3; 0 ms penalty) benchmarked against Firefox (50ms), Safari (250ms, Amber), and Chrome (300ms, Red) fallback gates.",
    empty_notice: "No audited domain records were supplied for this report.",
    footer_left: "Transvina IPv6-Audit Engine " + app_ver + " · Served from HostingViet (Hanoi) · Node new.ap.vn",
    page_word: "Page ",
  )
}

#let ink = rgb("#0f172a")
#let muted = rgb("#475569")
#let subtle = rgb("#64748b")
#let border = rgb("#cbd5e1")
#let row_border = rgb("#e2e8f0")
#let surface = rgb("#f8fafc")
#let accent = rgb("#0e7490")

#let pass_fg = rgb("#166534")
#let pass_bg = rgb("#dcfce7")
#let pass_bd = rgb("#86efac")

// Distinct warm amber palette so warnings never look like red critical errors
#let warn_fg = rgb("#b45309")
#let warn_bg = rgb("#fef3c7")
#let warn_bd = rgb("#fcd34d")

#let crit_fg = rgb("#991b1b")
#let crit_bg = rgb("#fee2e2")
#let crit_bd = rgb("#fca5a5")

// Pure Typst vector glyphs replacing missing ✓ (U+2713), ✕ (U+2715), ⚠ (U+26A0) in Roboto
#let icon_pass = box(width: 7.4pt, height: 7.2pt, baseline: 1.0pt, {
  place(top + left, line(start: (0.9pt, 4.0pt), end: (2.8pt, 6.0pt), stroke: (paint: pass_fg, thickness: 1.25pt, cap: "round")))
  place(top + left, line(start: (2.8pt, 6.0pt), end: (6.5pt, 1.3pt), stroke: (paint: pass_fg, thickness: 1.25pt, cap: "round")))
})

#let icon_crit = box(width: 7.2pt, height: 7.2pt, baseline: 1.0pt, {
  place(top + left, line(start: (1.4pt, 1.4pt), end: (5.8pt, 5.8pt), stroke: (paint: crit_fg, thickness: 1.25pt, cap: "round")))
  place(top + left, line(start: (5.8pt, 1.4pt), end: (1.4pt, 5.8pt), stroke: (paint: crit_fg, thickness: 1.25pt, cap: "round")))
})

#let icon_warn = box(width: 7.8pt, height: 7.2pt, baseline: 1.0pt, {
  place(top + left, polygon(
    fill: warn_bg,
    stroke: (paint: warn_fg, thickness: 0.95pt, join: "round"),
    (3.9pt, 0.7pt),
    (7.3pt, 6.6pt),
    (0.5pt, 6.6pt),
  ))
  place(top + left, line(start: (3.9pt, 2.7pt), end: (3.9pt, 4.6pt), stroke: (paint: warn_fg, thickness: 0.95pt, cap: "round")))
  place(top + left, dx: 3.4pt, dy: 5.2pt, circle(radius: 0.5pt, fill: warn_fg, stroke: none))
})

// Pure Typst vector upward arrow replacing missing ↑ (U+2191) in embedded 1,326-glyph Roboto
#let icon_up = box(width: 5.2pt, height: 6.6pt, baseline: 0.6pt, {
  place(top + left, line(start: (2.6pt, 5.9pt), end: (2.6pt, 1.0pt), stroke: (paint: muted, thickness: 1.05pt, cap: "round")))
  place(top + left, line(start: (0.8pt, 2.9pt), end: (2.6pt, 1.0pt), stroke: (paint: muted, thickness: 1.05pt, cap: "round")))
  place(top + left, line(start: (4.4pt, 2.9pt), end: (2.6pt, 1.0pt), stroke: (paint: muted, thickness: 1.05pt, cap: "round")))
})

#let severity_palette(sev) = {
  if sev == "pass" or sev == "ok" {
    (fg: pass_fg, bg: pass_bg, bd: pass_bd)
  } else if sev == "warn" {
    (fg: warn_fg, bg: warn_bg, bd: warn_bd)
  } else if sev == "muted" {
    (fg: muted, bg: surface, bd: border)
  } else {
    (fg: crit_fg, bg: crit_bg, bd: crit_bd)
  }
}

#let hev3_row_color(r) = {
  let pen = r.at("fallback_penalty_ms", default: none)
  if r.l7_state == "pass" and (pen == none or pen == 0) {
    pass_fg
  } else if r.l7_state == "skipped" {
    warn_fg
  } else if r.l7_state == "pass" and pen != none and pen > 0 {
    warn_fg
  } else {
    crit_fg
  }
}

#let status_pill(label, sev) = {
  let p = severity_palette(sev)
  box(
    fill: p.bg,
    stroke: 0.6pt + p.bd,
    inset: (x: 7pt, y: 3.5pt),
    radius: 4pt,
    text(weight: "bold", size: 7.5pt, fill: p.fg)[#label],
  )
}

#let pqc_leg_box(title, group_lbl, sev) = {
  let p = severity_palette(sev)
  block(
    width: 100%,
    fill: p.bg,
    stroke: 0.5pt + p.bd,
    inset: (x: 6pt, y: 4.5pt),
    radius: 3.5pt,
    [
      #text(size: 6.7pt, weight: "bold", fill: muted)[#title]
      #linebreak()
      #v(1pt)
      #text(size: 7.6pt, weight: "bold", fill: p.fg)[#group_lbl]
    ],
  )
}

#let full_bool(ok) = {
  if ok {
    text(weight: "bold", fill: pass_fg)[#icon_pass #t.val_pass]
  } else {
    text(weight: "bold", fill: crit_fg)[#icon_crit #t.val_fail]
  }
}

#let full_glue_status(r) = {
  let custom = r.at("glue_display", default: none)
  if custom != none {
    let col = if r.strict_glue_ready { pass_fg } else { crit_fg }
    text(weight: "bold", fill: col)[#custom]
  } else {
    full_bool(r.strict_glue_ready)
  }
}

#let full_mx_status(r) = {
  let custom = r.at("mx_display", default: none)
  if custom != none {
    text(weight: "bold", fill: muted)[#custom]
  } else {
    full_bool(r.mx_ipv6_ready)
  }
}

#let short_bool(ok) = {
  if ok {
    icon_pass
  } else {
    icon_crit
  }
}

#let full_l7_status(state) = {
  if state == "pass" {
    text(weight: "bold", fill: pass_fg)[#icon_pass #t.val_pass]
  } else if state == "skipped" {
    text(weight: "bold", fill: warn_fg)[#icon_warn #t.val_vantage_skip]
  } else {
    text(weight: "bold", fill: crit_fg)[#icon_crit #t.val_fail]
  }
}

#let short_l7_status(state) = {
  if state == "pass" {
    icon_pass
  } else if state == "skipped" {
    icon_warn
  } else {
    icon_crit
  }
}

#let short_pqc_cell(state, label) = {
  let col = if state == "pass" {
    pass_fg
  } else if state == "warn" {
    warn_fg
  } else if state == "crit" {
    crit_fg
  } else {
    subtle
  }
  text(weight: "bold", size: 7.4pt, fill: col)[#label]
}

#let kpi_box(label, count, fg_col, bg_col, bd_col) = {
  block(
    width: 100%,
    fill: bg_col,
    stroke: 0.6pt + bd_col,
    inset: (x: 10pt, y: 8pt),
    radius: 5pt,
    [
      #text(size: 7pt, weight: "bold", fill: muted)[#label]
      #linebreak()
      #v(2pt)
      #text(size: 15pt, weight: "bold", fill: fg_col)[#str(count)]
    ],
  )
}

#set page(
  paper: "a4",
  margin: (top: 18mm, bottom: 18mm, left: 16mm, right: 16mm),
  footer: context [
    #line(length: 100%, stroke: 0.5pt + border)
    #v(4pt)
    #set text(font: "Roboto", size: 7.5pt, fill: subtle)
    #grid(
      columns: (1fr, auto),
      align: (left + horizon, right + horizon),
      [#t.footer_left],
      [#t.page_word #counter(page).display("1 / 1", both: true)],
    )
  ],
)

#set text(
  font: "Roboto",
  size: 9.2pt,
  fill: ink,
  lang: if is_vi { "vi" } else { "en" },
)
#set par(leading: 0.6em, justify: false)

// Intercept every ✓ / ✕ / ⚠ / ↑ emitted inside JSON strings from src/report.rs
#show "✓": icon_pass
#show "✕": icon_crit
#show "⚠": icon_warn
#show "↑": icon_up

// ── 1. Executive Header ─────────────────────────────────────────────────────
#grid(
  columns: (auto, 1fr, auto),
  column-gutter: 12pt,
  align: (left + horizon, left + horizon, right + top),
  box(height: 30pt, image("logo.png", height: 30pt)),
  [
    #text(size: 7.5pt, weight: "bold", fill: accent)[#t.kicker]
    #linebreak()
    #text(size: 14.5pt, weight: "bold", fill: ink)[#t.title]
    #linebreak()
    #text(size: 7.9pt, fill: muted)[#t.subtitle]
    #linebreak()
    #text(size: 7.6pt, weight: "bold", fill: subtle)[#t.audited_at_lbl #meta.generated_at_ict]
  ],
  box(
    fill: surface,
    stroke: 0.6pt + border,
    inset: (x: 7pt, y: 4pt),
    radius: 4pt,
    text(size: 7.5pt, weight: "bold", fill: accent)[#t.lang_tag],
  ),
)

#v(8pt)
#line(length: 100%, stroke: 1.4pt + ink)
#v(10pt)

// ── 2. Executive KPI Summary Strip ──────────────────────────────────────────
#grid(
  columns: (1fr, 1fr, 1fr, 1fr),
  column-gutter: 8pt,
  kpi_box(t.kpi_total, meta.total_domains, ink, surface, border),
  kpi_box(t.kpi_pass, meta.pass_count, pass_fg, pass_bg, pass_bd),
  kpi_box(t.kpi_warn, meta.warn_count, warn_fg, warn_bg, warn_bd),
  kpi_box(t.kpi_crit, meta.crit_count, crit_fg, crit_bg, crit_bd),
)

#v(12pt)

#if records.len() == 0 [
  #block(
    width: 100%,
    fill: surface,
    stroke: 0.6pt + border,
    inset: 12pt,
    radius: 5pt,
    text(fill: muted)[#t.empty_notice],
  )
] else [
  // ── 3. Portfolio Overview Matrix (Bulk Audits > 1 Domain) ─────────────────
  #if records.len() > 1 [
    #text(size: 11pt, weight: "bold", fill: ink)[#t.matrix_heading]
    #v(5pt)
    #table(
      columns: (1.9fr, 0.58fr, 0.78fr, 0.55fr, 0.55fr, 1.05fr, 1.45fr, 1.55fr),
      inset: (x: 5.5pt, y: 5.5pt),
      stroke: (x: none, y: 0.5pt + row_border),
      align: (
        left + horizon,
        center + horizon,
        center + horizon,
        center + horizon,
        center + horizon,
        center + horizon,
        right + horizon,
        right + horizon,
      ),
      fill: (_, y) => if y == 0 { rgb("#f1f5f9") } else { none },
      table.header(
        repeat: true,
        text(weight: "bold", size: 7.4pt, fill: muted)[#t.col_domain],
        text(weight: "bold", size: 7.4pt, fill: muted)[AAAA],
        text(weight: "bold", size: 7.4pt, fill: muted)[L7/QUIC],
        text(weight: "bold", size: 7.4pt, fill: muted)[MX],
        text(weight: "bold", size: 7.4pt, fill: muted)[NS],
        text(weight: "bold", size: 7.4pt, fill: muted)[#t.col_pqc],
        text(weight: "bold", size: 7.4pt, fill: muted)[#t.col_latency],
        text(weight: "bold", size: 7.4pt, fill: muted)[#t.col_status],
      ),
      ..records.map(r => (
        text(weight: "bold", size: 8.3pt)[#r.domain],
        short_bool(r.web_ipv6_ready),
        short_l7_status(r.l7_state),
        // short_bool(r.mx_ipv6_ready),
        if r.at("mx_state", default: "") == "na" { text(weight: "bold", fill: muted)[—] } else { short_bool(r.mx_ipv6_ready) },
        short_bool(r.ns_ipv6_ready),
        short_pqc_cell(r.at("pqc_state", default: "muted"), r.at("pqc_short", default: "—")),
        text(size: 7.8pt, weight: "bold", fill: hev3_row_color(r))[#r.latency_summary],
        status_pill(r.badge_label, r.severity),
      )).flatten(),
    )
    #v(14pt)
    #text(size: 11pt, weight: "bold", fill: ink)[#t.detail_heading_multi]
    #v(6pt)
  ] else [
    #text(size: 11pt, weight: "bold", fill: ink)[#t.detail_heading_single]
    #v(6pt)
  ]

  // ── 4. Per-Domain Diagnostic Cards ────────────────────────────────────────
  #for r in records [
    #let pal = severity_palette(r.severity)
    #let pqc_state = r.at("pqc_state", default: "muted")
    #let pqc_summary = r.at("pqc_summary", default: none)
    #let pqc_card = r.at("pqc_card", default: none)

    #block(
      width: 100%,
      breakable: records.len() == 1,
      fill: white,
      stroke: 0.7pt + border,
      inset: 12pt,
      radius: 6pt,
      [
        #grid(
          columns: (1fr, auto),
          align: (left + horizon, right + horizon),
          text(size: 13pt, weight: "bold", fill: ink)[#r.domain],
          status_pill(r.badge_label, r.severity),
        )

        #v(6pt)

        #block(
          width: 100%,
          fill: pal.bg,
          stroke: (left: 3pt + pal.fg, top: 0.5pt + pal.bd, right: 0.5pt + pal.bd, bottom: 0.5pt + pal.bd),
          inset: (x: 9pt, y: 7pt),
          radius: 3pt,
          [
            #text(weight: "bold", size: 8.5pt, fill: pal.fg)[#t.diag_label ]
            #text(size: 8.5pt, fill: ink)[#r.localized_diagnosis]
          ],
        )

        #v(6pt)

        #table(
          columns: (2.2fr, 1.1fr),
          inset: (x: 6pt, y: 4.8pt),
          stroke: (x: none, y: 0.5pt + row_border),
          align: (left + horizon, right + horizon),
          fill: (_, y) => if y == 0 { surface } else { none },
          table.header(
            text(weight: "bold", size: 7.5pt, fill: muted)[#t.metric_col],
            text(weight: "bold", size: 7.5pt, fill: muted)[#t.result_col],
          ),
          [#t.m_web_dns], full_bool(r.web_ipv6_ready),
          [#t.m_web_l7], full_l7_status(r.l7_state),
          // [#t.m_mx], full_bool(r.mx_ipv6_ready),
          [#t.m_mx], full_mx_status(r),
          [#t.m_ns], full_bool(r.ns_ipv6_ready),
          [#t.m_glue], full_glue_status(r),
          // [#t.m_he], text(weight: "bold", fill: hev3_row_color(r))[#r.latency_summary],
          [#r.at("he_metric_label", default: t.m_he)], text(weight: "bold", fill: hev3_row_color(r))[#r.latency_summary],
          [#t.m_route], text(weight: "bold", fill: if r.route_state == "pass" { pass_fg } else if r.route_state == "warn" { warn_fg } else { muted })[#r.route_summary],
          ..if pqc_summary != none {
            (
              [#t.m_pqc],
              text(
                weight: "bold",
                fill: if pqc_state == "pass" { pass_fg } else if pqc_state == "warn" { warn_fg } else if pqc_state == "crit" { crit_fg } else { muted },
              )[#pqc_summary],
            )
          } else {
            ()
          },
        )

        #let burst_card = r.at("burst_card", default: none)
        #if burst_card != none [
          #v(6pt)
          #block(
            width: 100%,
            fill: surface,
            stroke: 0.6pt + border,
            inset: (x: 9pt, y: 7pt),
            radius: 4pt,
            [
              #grid(
                columns: (1fr, auto),
                align: (left + horizon, right + horizon),
                text(size: 7.4pt, weight: "bold", fill: accent)[#burst_card.title],
                status_pill(burst_card.status_badge, burst_card.status_sev),
              )
              #v(5pt)
              #grid(
                columns: (1fr, 1fr, 1fr, 1fr),
                column-gutter: 6pt,
                pqc_leg_box(burst_card.c1_lbl, burst_card.c1_val, burst_card.c1_sev),
                pqc_leg_box(burst_card.c2_lbl, burst_card.c2_val, burst_card.c2_sev),
                pqc_leg_box(burst_card.c3_lbl, burst_card.c3_val, burst_card.c3_sev),
                pqc_leg_box(burst_card.c4_lbl, burst_card.c4_val, burst_card.c4_sev),
              )
            ],
          )
        ]

        #if pqc_card != none [
          #v(6pt)
          #block(
            width: 100%,
            fill: surface,
            stroke: 0.6pt + border,
            inset: (x: 9pt, y: 7pt),
            radius: 4pt,
            [
              #grid(
                columns: (1fr, auto),
                align: (left + horizon, right + horizon),
                text(size: 7.4pt, weight: "bold", fill: accent)[#t.pqc_card_title],
                status_pill(pqc_card.parity_badge, pqc_card.parity_sev),
              )
              #v(5pt)
              #grid(
                columns: (1fr, 1fr, 1fr, 1fr),
                column-gutter: 6pt,
                pqc_leg_box("IPv6 TCP · TLS 1.3", pqc_card.v6_tcp_lbl, pqc_card.v6_tcp_sev),
                pqc_leg_box("IPv6 UDP · QUIC/H3", pqc_card.v6_quic_lbl, pqc_card.v6_quic_sev),
                pqc_leg_box("IPv4 TCP · TLS 1.3", pqc_card.v4_tcp_lbl, pqc_card.v4_tcp_sev),
                pqc_leg_box("IPv4 UDP · QUIC/H3", pqc_card.v4_quic_lbl, pqc_card.v4_quic_sev),
              )
              #v(5pt)
              #text(size: 7.6pt, weight: "bold", fill: ink)[#t.pqc_browsers_lbl ]
              #text(size: 7.6pt, fill: muted)[#pqc_card.browsers_line]
              #linebreak()
              #v(1.5pt)
              #text(size: 7.5pt, weight: "bold", fill: ink)[#t.pqc_hrr_lbl ]
              #text(size: 7.5pt, fill: muted)[#pqc_card.hrr_badge  ·  ]
              #text(size: 7.5pt, weight: "bold", fill: ink)[#t.pqc_tls12_lbl ]
              #text(size: 7.5pt, fill: muted)[#pqc_card.tls12_badge  ·  ]
              #text(size: 7.5pt, weight: "bold", fill: ink)[#t.pqc_cert_lbl ]
              #text(size: 7.5pt, fill: muted)[#pqc_card.cert_badge]
              #if pqc_card.at("p2_contract_badge", default: none) != none [
                #text(size: 7.5pt, fill: muted)[  ·  #pqc_card.p2_contract_badge]
              ]
            ],
          )
        ]

        #v(6pt)

        #block(
          width: 100%,
          fill: surface,
          stroke: 0.5pt + row_border,
          inset: (x: 9pt, y: 6.5pt),
          radius: 4pt,
          [
            #text(weight: "bold", size: 8.2pt, fill: accent)[#t.rem_label ]
            #text(size: 8.2pt, fill: muted)[#r.localized_remediation]
          ],
        )

        #if r.waterfall_file != none [
          #let wf_cap = if r.at("waterfall_kind", default: "penalty") == "headroom" {
            t.wf_caption_headroom
          } else {
            t.wf_caption
          }
          #v(8pt)
          #block(
            width: 100%,
            stroke: 0.5pt + row_border,
            inset: 6pt,
            radius: 4pt,
            [
              #image(r.waterfall_file, width: 100%)
              #v(2pt)
              #text(size: 7.5pt, style: "italic", fill: subtle)[#wf_cap]
            ],
          )
        ]
      ],
    )
    #v(10pt)
  ]
]
