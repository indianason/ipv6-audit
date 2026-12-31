# Transvina `ipv6-audit` (`v0.3.7`)

**6-Gate Enterprise IPv6-Only, Happy Eyeballs v3 (`HTTP/3 QUIC`) & TCVN Post-Quantum (`ML-KEM` / `X.509`) Readiness Engine**

[![Version](https://img.shields.io/badge/version-v0.3.7-22d3ee.svg)](CHANGELOG.md)
[![Unsafe Forbidden](https://img.shields.io/badge/unsafe-forbidden-34d399.svg)](src/lib.rs)
[![PQC](https://img.shields.io/badge/PQC-RFC%2010024%20X25519MLKEM768-818cf8.svg)](https://www.rfc-editor.org/rfc/rfc10024)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`ipv6-audit` is a pure-Rust (`#![forbid(unsafe_code)]`), single-binary enterprise network and cryptographic readiness auditor engineered for Vietnam's **2026–2030 IPv6-Only Transition** and **National Post-Quantum Cryptography Roadmap**. It runs both as a high-concurrency CLI batch scanner (emitting CSV + board-ready bilingual **Typst PDF** dossiers completely in RAM) and as a zero-CDN Axum web portal deployed at **[`https://new.ap.vn`](https://new.ap.vn)** ([English UI: `/?lang=en`](https://new.ap.vn/?lang=en)).

---

## Regulatory & Standards Alignment (2026–2030)

- **Vietnam IPv6-Only Program:** Decision **3369/QĐ-BKHCN** (2026–2030 IPv6-Only transition mandate) and Circular **48/2025/TT-BKHCN** (all 18 functional `.vn` SLDs including `.ap.vn`, `.ad.vn`, `.on.vn`, `.io.vn`, `.ai.vn`, `.id.vn` and 64 provincial/municipal `.vn` SLDs).
- **Vietnam Post-Quantum Cryptography Mandate:** Prime Minister Decisions **125/QĐ-TTg** (July 6, 2026) and **1226/QĐ-TTg** (July 7, 2026), draft **TCVN PQC** standards (`ML-KEM`, `ML-DSA`, `HB-PQSign`), IETF **RFC 10024** (`X25519MLKEM768`), and ETRI `P0..P3` X.509 relying-party transition policies.
- **IETF Happy Eyeballs v3, SVCB & ECH:** `draft-ietf-happy-happyeyeballs-v3-06` (`25 ms` Resolution Delay, browser stagger profiles), **RFC 8305**, **RFC 9460** (`HTTPS` Type 65, `AliasMode`, `mandatory`, `no-default-alpn`, `_<port>._https.<host>` attrleaf synthesis), and **RFC 9848** (`0xfe0d` `ECHConfigList` wire & PQ-HPKE validation).
- **Personal Data Protection (PDPL):** Compliant with Vietnam's Personal Data Protection Law & Decree 13/2023/NĐ-CP — zero advertising cookies, zero third-party browser trackers, and automatic in-RAM visitor IP masking to **`/24` (IPv4)** and **`/48` (IPv6)** prefixes (`Asia/Ho_Chi_Minh`, `UTC+07:00`).

---

## The 6-Gate Diagnostic Architecture

| Gate | Diagnostic Scope | Key Defect Classes Caught |
| :--- | :--- | :--- |
| **Gate 1 (`1A`–`1D`)** | **360° DNS Infrastructure** (`Web AAAA`, `Mail MX`, `Auth NS`, parent-TLD `AAAA Glue`) | IPv4-only outages, DNS64/NAT64 `64:ff9b::/96` illusions, lame out-of-bailiwick or missing `.vn` / gTLD glue |
| **Gate 2** | **DNS `HTTPS` (Type 65 / RFC 9460) & ECH (RFC 9848)** | `H3 no-default-alpn` hard lockouts, partial/legacy-draft/malformed `0xfe0d` ECH, invalid `mandatory` keys, `> 25 ms` `AAAA`/`HTTPS` skew, stale `ipv6hint`s |
| **Gate 3** | **Happy Eyeballs v3 Layer-7 Race** (`HTTP/3 QUIC` vs. delayed `TCP + TLS 1.3`) | Silent `UDP/443` firewall **QUIC Traps** (`+50 ms` Firefox / `+250 ms` Safari / `+300 ms` Chrome), `Alt-Svc` traps, wasted Visit-#1 H3 RTT |
| **Gate 4** | **5-Probe Server-Side L7 Micro-Burst** | Intermittent packet loss (`>= 5%`), RFC 3550 jitter (`>= 30 ms`), and post-min bufferbloat climbs (`>= 75 ms`) |
| **Gate 5** | **Route Locality & Data Sovereignty** (`VNIX` vs. Overseas BGP/PTR) | Asymmetric IPv6 hairpinning (`IPv4` domestic VN while `IPv6` detours via `HKG`/`SIN`) and off-shore `.vn` hosting |
| **Gate 6** | **4-Leg Dual-Stack TCVN Post-Quantum & X.509 Hygiene** (`IPv6/IPv4` × `TCP/QUIC`) | Split-stack `ML-KEM` drift, 2-packet `X25519MLKEM768` PMTUD blackholes, classical-only HNDL exposure, TLS 1.2 downgrades, separable Chameleon X.509 certs, `> 100d` CA/B 2027 lifespans |

---

## Quick Start

### 1. Build & Run Self-Test Canary
Requires **Rust 1.88+** (built with `aws-lc-rs`; `ring` is purged across the dependency graph for full post-quantum `ML-KEM` support):

```bash
cargo build --release --locked
./target/release/ipv6-audit --self-test
```

### 2. CLI Single-Target & Bulk Enterprise Audits
Every CLI audit produces both an 18-column `<stem>_audit.csv` dataset and an executive bilingual `<stem>_audit.pdf` dossier compiled directly in RAM via `typst-bake` + `plotters` (zero external Typst, LaTeX, or headless Chrome binaries required):

```bash
# Single domain with deep parent-TLD glue tracing & Safari (250ms) HEv3 profile
ipv6-audit -d dichvucong.gov.vn --strict-compliance --profile safari --lang vi

# Bulk 16-way concurrent scan evaluating practical 2026-2030 TCVN ML-KEM transport readiness
ipv6-audit -i targets.txt --concurrency 16 --pqc-policy kem-tcvn --lang en

# Strict CI/CD gate: exit non-zero if any target fails ETRI P2 Hybrid X.509 + ML-KEM policy
ipv6-audit -i targets.txt --pqc-policy p2 --enforce-pqc-gate
```

**Supported `--pqc-policy` modes:**
- `p0` (`P0Legacy`): Baseline X.509 validity and transport reachability check.
- `p1` (`P1Opportunistic`, default): Accepts valid classical ECC/RSA X.509 chains while auditing 4-leg `ML-KEM` transport negotiation.
- `kem-tcvn`: Enforces Dual-Stack TCVN `ML-KEM` (`X25519MLKEM768`) transport confidentiality parity for 2026–2030 anti-HNDL readiness.
- `p2` (`P2HybridRequired`) / `p3` (`P3Continuity`): Strict ETRI relying-party policies requiring CA-issued PQC or LAMPS Atomic Composite X.509 certificates without silent classical promotion.

### 3. Launch the Bilingual Web Portal & REST API
```bash
ipv6-audit serve --bind 127.0.0.1:8080
```

---

## HTTP Endpoints (`ipv6-audit serve`)

### Public Portal, SEO & Diagnostic APIs
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/` · `/?lang=en` | Bilingual Vietnamese / English CISO web portal with localized SSR SEO `<head>` & JSON-LD |
| `GET` | `/robots.txt` · `/sitemap.xml` | Crawler directives (`noindex` on `ipv4.*`/`ipv6.*` probe hosts) & reciprocal `hreflang` XML sitemap |
| `GET` | `/og-card.png` | Cached `1200x630` 6-Gate Waterfall PNG social preview card |
| `GET` | `/api/ping` · `/api/wan-ping` | Sub-millisecond Dual-Stack browser race & local workstation WAN RTT probes (`Timing-Allow-Origin: *`) |
| `GET` | `/api/whoami` | Client IP family, canonical IP, live Team Cymru BGP ASN/Prefix (`DNS TXT` + `TCP/43` failover), sanitized `PTR`, and TLS/ALPN metadata |
| `POST` | `/api/audit` | Execute a live 6-Gate + 4-leg TCVN `ML-KEM` domain audit (`{"domain":"viettel.vn","profile":"safari","strict_compliance":true}`) |
| `GET` | `/api/audit/{domain}/pdf?lang=vi\|en` | Stream the localized Executive Typst PDF dossier from RAM |

### Protected Same-Origin NOC & PDPL Admin Console
- `GET /admin`: Static NOC & PDPL Telemetry Console (`X-Robots-Tag: noindex, nofollow, noarchive`, `CORP`/`COOP: same-origin`, strict CSP, zero wildcard CORS).
- `GET /api/admin/session` · `POST /api/admin/session` · `POST /api/admin/logout`: Argon2id / token authentication minting `HttpOnly; SameSite=Strict; Secure` session cookies with `X-Requested-With` CSRF protection and `/24` & `/48` brute-force lockouts.
- `GET /api/admin/visitors?limit=50` · `GET /api/admin/dossiers?limit=50`: PDPL-anonymized (`/24` & `/48`) visitor IPv6 adoption telemetry and recent 6-Gate audit dossiers.

---

## 12-Factor Environment Configuration

All corporate and deployment settings are optional; when `TRANSVINA_*` identity variables are unset, `ipv6-audit` runs in **100% vendor-neutral open-source mode**.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | *(in-memory)* | Optional PostgreSQL DSN (`PgAuditRepository` + PDPL-masked `PgVisitorRepository`) |
| `EDGE_POP` | `HostingViet · HAN` | Edge PoP label displayed in `/api/whoami` and NOC telemetry |
| `TRANSVINA_PQC_POLICY` | `p1` | Default relying-party X.509/PQC policy (`p0`, `p1`, `p2`, `p3`) stamped on web audits |
| `TRANSVINA_PUBLIC_ORIGIN` | *(dynamic validated `Host`)* | Canonical HTTPS origin (e.g., `https://new.ap.vn`), enabling O(1) `OnceLock<Bytes>` SSR HTML caching |
| `TRANSVINA_BRAND_NAME` | `ipv6-audit` | Portal brand name, `<title>`, Open Graph `og:site_name`, and `/og-card.png` headline |
| `TRANSVINA_LEGAL_NAME` | *(unset)* | Legal entity name for footer authority column & Schema.org `Organization` JSON-LD |
| `TRANSVINA_TAX_ID` | *(unset)* | Enterprise tax ID (`taxID` in `Organization` JSON-LD; omitted when unset) |
| `TRANSVINA_ADDRESS_VI` / `_EN` | *(unset)* | Localized office / PoP address for Vietnamese and English views |
| `TRANSVINA_HOTLINE` | *(unset)* | Consulting / NOC phone number (sanitized to canonical `tel:` URI) |
| `TRANSVINA_ZALO_URL` | *(unset)* | HTTPS Zalo NOC advisory link for post-audit `IPv6-MaaS & PQ-Edge` CTA |
| `TRANSVINA_NOC_EMAIL` | *(unset)* | NOC architect email address for remediation plans & drift alerts |
| `SELF_TEST_CANARY_HOSTS` | *(3-ASN ring)* | Optional override for `--self-test` Dual-Stack canary hosts |

---

## Production Deployment & Verification

On **HostingViet (Hanoi)** Dual-Stack Ubuntu 24.04 VPS nodes (`new.ap.vn`), terminate TLS 1.3 and HTTP/3 QUIC with **Caddy v2.10+ (Go 1.24+)** forwarding to `127.0.0.1:8080`, leaving `tls` curves unpinned so Caddy negotiates hybrid **`X25519MLKEM768` (`RFC 10024`)** natively on both the apex dual-stack host (`new.ap.vn`) and single-stack racing subdomains (`ipv4.new.ap.vn` A-only, `ipv6.new.ap.vn` AAAA-only).

### Verification Gate (3-Tier Testing Doctrine)
```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -j 1
```

---

## License

Copyright © 2026 **Transvina**. Licensed under the [Apache License, Version 2.0](LICENSE).
