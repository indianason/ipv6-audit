# Changelog

All notable changes to `ipv6-audit` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.7] - 2026-12-31

### Added
- **Bilingual Server-Side SEO & Crawler Discovery (`src/web/commercial.rs`, `src/web/handlers.rs`, `src/web/router.rs`, `web_templates/index1.html`):**
  - Server-side `<head>` rendering for `/` (Vietnamese, `Content-Language: vi`) and `/?lang=en` (English, `Content-Language: en`) backed by separate O(1) `OnceLock<Bytes>` RAM caches when `TRANSVINA_PUBLIC_ORIGIN` is configured.
  - Non-truncating (`< 150`-character) SERP meta descriptions, self-referential `<link rel="canonical">`, reciprocal `hreflang="vi" | "en" | "x-default"` links, localized Open Graph / Twitter cards, and localized Schema.org `@graph` (`WebApplication` + optional 12-Factor `Organization`) JSON-LD.
  - `GET /robots.txt` and `GET /sitemap.xml` endpoints with automatic `X-Robots-Tag: noindex, follow` and `Disallow: /` isolation on `ipv4.*` / `ipv6.*` single-stack racing subdomains.
  - Dynamic in-RAM `1200x630` PNG social card (`GET /og-card.png`) for Zalo, Microsoft Teams, and enterprise chat previews, plus `204 No Content` handling on `/.well-known/appspecific/com.chrome.devtools.json`.
- **RFC 9848 (`0xfe0d`) `ECHConfigList` & RFC 9460 `HTTPS`/`SVCB` Wire-Format Precision (`src/domain/primitives/svcb.rs`, `src/domain/primitives/types.rs`, `src/dto.rs`):**
  - Zero-copy, panic-free RFC 9848 §4 `ECHConfigList` validator (`parse_rfc9848_ech_config_list`) verifying HPKE `kem_id` public-key lengths (including hybrid post-quantum `0x0030` / `0x647a` `MLKEM768-X25519` `1,216 B` and pure `ML-KEM-512/768/1024`), symmetric cipher suites, ASCII LDH `public_name` syntax, duplicate extension types, `0x8000` unknown critical extensions, and legacy draft (`0xfe00..=0xfe0c`) payloads.
  - RFC 9460 §9.1 non-default origin port attrleaf QNAME synthesis (`_<port>._https.<host>`) via `https_rr_qname_for_origin` and `split_https_attrleaf_prefix`.
  - RFC 9460 §2.2 `SvcParamKey` ascending-order/duplicate checks, §2.4 `AliasMode` (`SvcPriority=0`) hygiene, and §8 `mandatory` (`SvcParamKey=0`) client-skip filtering so unsupported priority-1 mandatory keys never lock out valid fallback records.
  - End-to-end diagnostic synthesis in `AuditReport` (`src/dto.rs`) and 100% NFC Vietnamese translation in `web_templates/index1.html` for all new RFC 9460 and RFC 9848 wire defects.
- **ETRI X.509 Relying-Party Policy Engine & Full-Chain DER Inspection (`src/domain/pqc.rs`, `src/tls_pqc.rs`, `src/batch.rs`, `src/report.rs`, `src/main.rs`):**
  - Zero-copy ASN.1 X.509 chain inspector (`inspect_cert_chain_der_at`) classifying `ECDSA P-256/P-384/P-521`, `Ed25519/Ed448`, `RSA` bit sizes (with Shor logical-qubit estimates), `ML-DSA-44/65/87`, `SLH-DSA / HB-PQSign`, and `LAMPS Atomic Composite` certificates, flagging separable Chameleon hybrid silent-promotion risks, redundant bundled Root CA bytes, and `> 100-day` CA/B Forum 2027 certificate validity spans.
  - CLI `--pqc-policy <p0|p1|kem-tcvn|p2|p3>` and `--enforce-pqc-gate` CI exit gate (plus `TRANSVINA_PQC_POLICY` web policy parity defaulting to `p1`).
  - TLS 1.2 X.509 fallback extraction (`probe_tls12_with_cert_fallback`) so legacy TLS 1.2-only origins report exact RSA/ECC certificate posture (`TLS1.2_ONLY`) rather than false port-443 unreachability.
- **CISO-First 6-Gate Web Portal & 12-Factor Commercial Profile (`web_templates/index1.html`, `src/web/commercial.rs`):**
  - Reordered landing layout to lead with the `#audit` 6-Gate Enterprise Domain Scanner above the fold (with zero unsolicited auto-scan on page load), humanized gate titles (`Gate 1A..1D`, `Gates 2 & 3`, `Gate 4`, `Gate 5`, `Gate 6`), upgraded WCAG AA/AAA muted text tokens (`--mut: #a3b1c2`, `--mut2: #8b9bb0`), and a post-evidence consultative `IPv6-MaaS & PQ-Edge` perimeter CTA.
  - Vendor-neutral `TRANSVINA_*` environment configuration omitting corporate/Organization fields completely when unset.

### Changed
- **Mechanical-Sympathy Stack Compaction (`src/domain/primitives/types.rs`):** Compacted `HttpsRrTelemetry` to `<= 80` bytes on stack using `Option<NonZeroU16>` niches, `u32` DNS lookup timing, and bit-packed `rfc_wire_flags: u8` (enforced via compile-time `assert!`), keeping `AuditTarget<DnsFailed>` at `112` bytes (`< 128` bytes Clippy `result_large_err` ceiling) with zero heap boxing.
- **Gate-6 Dual-Stack TCP Socket Pacing & PMTUD Verification (`src/tls_pqc.rs`, `src/engine.rs`):**
  - Striped TLS 1.2 downgrade probes onto `pinned_v4` first on Dual-Stack targets (and staggered `15 ms` on IPv6-only targets) to avoid 3-socket simultaneous TCP `SYN` bursts on `pinned_v6`.
  - Added `read_first_tls_record` loop reassembly for split TCP `HelloRetryRequest` segments, a 1-shot confirmative PQ TCP retry after classical fallback, and cross-reconciliation against same-family `DF=1` `1,200 B` UDP QUIC `ML-KEM` legs to eliminate transient bulk-scan PMTUD false positives.
  - Added bidirectional Gate-3 ↔ Gate-6 QUIC reconciliation (`reconcile_gate3_and_gate6_quic`) preferring same-family `ipv6_tcp` before `ipv4_quic` when backfilling transient UDP timeouts.

### Security
- **Edge Anti-Oracle & Proxy-Trust Hardening (`src/web/handlers.rs`, `src/web/api_error.rs`, `src/web/commercial.rs`, `src/web/router.rs`):**
  - Blocked RFC 3986 `@` userinfo authority-confusion URLs, IPv4/IPv6 literals, numeric TLDs, and RFC 6761/6762/8375 internal special-use zones (`.localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.corp`, `.home`, `.intranet`, `.onion`, `.invalid`) at `/api/audit` with uniform `400 Bad Request` responses and zero untrusted input reflection.
  - Restricted `X-Forwarded-Proto`, `X-Forwarded-For`, `X-Real-IP`, `X-TLS-*`, and conditional `Strict-Transport-Security` trust strictly to loopback reverse-proxy peer sockets (`127.0.0.1` / `::1`).
  - Added strict structural `Host` authority validation (`is_safe_host_authority`), control-character stripping on external `PTR` records and error logs, `Content-Security-Policy`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies: none`, and `Cross-Origin-Resource-Policy` / `Cross-Origin-Opener-Policy: same-origin` on `/admin`.
  - Expanded DNS `HTTPS` `ipv4hint` / `ipv6hint` anti-SSRF guards to reject RFC 1918, CGNAT, loopback, link-local/IMDS, `6to4` (`2002::/16`), Teredo (`2001:0000::/32`), ORCHID (`2001:10::/28`, `2001:20::/28`), and RFC 9637 (`3fff::/20`) prefixes.

## [0.3.6] - 2026-12-20

### Added
- **Gate 6 — 4-Leg Dual-Stack TCVN Post-Quantum Readiness (`IPv6/IPv4` × `TCP/QUIC`):**
  - Independent `X25519MLKEM768` (`RFC 10024`, `0x11EC`) and TCVN `ML-KEM` verification across IPv6 TCP, IPv6 QUIC, IPv4 TCP, and IPv4 QUIC using `rustls` + `aws-lc-rs`, stateless `HelloRetryRequest` PQ-priority probing, TLS 1.2 downgrade detection, 7 new CSV telemetry columns, and bilingual Typst PDF PQC cards.
- **NOC & PDPL Admin Console (`/admin`):**
  - Argon2id passphrase authentication (NIST SP 800-63B policy), `HttpOnly; SameSite=Strict` session cookies, `X-Requested-With` CSRF enforcement, and `/24` & `/48` subnet lockout protection.

## [0.3.5] - 2026-11-30

### Added
- **Circular `48/2025/TT-BKHCN` `.vn` SLD Coverage:** Zone-apex delegation and parent-TLD glue tracing across all 18 functional `.vn` SLDs (`.ap.vn`, `.ad.vn`, `.on.vn`, `.io.vn`, `.ai.vn`, `.id.vn`, etc.) and 64 provincial/municipal SLDs.
- **Calibrated PQC-Aware QUIC Racing & 3-ASN Self-Test Canary Ring:** `85 ms` `quinn` `initial_rtt`, 6-permit `QUIC_BULKHEAD`, fresh-socket confirmative QUIC trap verification, PDPL `/24` & `/48` RAM-anonymized visitor telemetry (`Asia/Ho_Chi_Minh`), and 3-ASN `--self-test` canary ring.

## [0.3.0] - 2026-10-15

### Added
- **5-Gate Continuous Intelligence Engine & Bilingual Web Portal:** Gate-4 5-probe micro-burst jitter/loss/upward-spread metrics, Gate-5 VNIX vs. overseas BGP/PTR route locality, Domain-Driven `AuditDossierRepository` traits (`MemoryAuditRepository` & `PgAuditRepository`), Axum HTTP server (`serve`), and in-RAM bilingual (`vi` / `en`) Typst + Plotters Executive PDF generation.

## [0.2.0] - 2026-08-20

### Added
- **Typestate Happy Eyeballs v3 State Machine:** Compile-time `Pending` -> `InfrastructureResolved` / `DnsFailed` typestate DNS + Layer-7 `quinn` HTTP/3 QUIC vs. delayed TCP+TLS 1.3 racing engine and bulk CSV CLI scanner.
