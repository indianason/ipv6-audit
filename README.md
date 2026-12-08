# Transvina IPv6-Audit (`ipv6-audit`)

[![Rust](https://img.shields.io/badge/rust-1.85%2B-blue.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![CI](https://github.com/indianason/ipv6-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/indianason/ipv6-audit/actions/workflows/ci.yml)
[![Release](https://github.com/indianason/ipv6-audit/actions/workflows/release.yml/badge.svg)](https://github.com/indianason/ipv6-audit/actions/workflows/release.yml)
[![Latest Version](https://img.shields.io/github/v/release/indianason/ipv6-audit)](https://github.com/indianason/ipv6-audit/releases/latest)

Enterprise IPv6, HTTP/3 QUIC, and Happy Eyeballs v3 readiness analyzer engineered for Vietnam's **2026–2030 IPv6 transition mandate (Decision 3369/QĐ-BKHCN)** and modern Dual-Stack networks.

## 10-Second Quickstart (`v0.3.2` Single Static Binary)

Zero external runtime dependencies — bilingual fonts, `plotters` waterfall renderer, and Typst PDF engine embedded in-memory; post-quantum `X25519MLKEM768` TLS 1.3 powered by `aws-lc-rs`.

**Linux (`x86_64` static MUSL — SHA-256 verify, self-test & Chrome HEv3 audit):**
```bash
curl -fsSLO [https://github.com/indianason/ipv6-audit/releases/download/v0.3.2/SHA256SUMS.txt](https://github.com/indianason/ipv6-audit/releases/download/v0.3.2/SHA256SUMS.txt) && \
curl -fsSLO [https://github.com/indianason/ipv6-audit/releases/download/v0.3.2/ipv6-audit-linux-amd64.tar.gz](https://github.com/indianason/ipv6-audit/releases/download/v0.3.2/ipv6-audit-linux-amd64.tar.gz) && \
sha256sum -c --ignore-missing SHA256SUMS.txt && \
tar -xzf ipv6-audit-linux-amd64.tar.gz && chmod +x ipv6-audit-linux-amd64 && \
./ipv6-audit-linux-amd64 --self-test && \
./ipv6-audit-linux-amd64 --domain viettel.vn --hev3-audit --emulate chrome
```

**Windows (`cmd.exe` `x86_64` — verified SHA-256 `a8e10619...`):**
```bat
curl.exe -fLO [https://github.com/indianason/ipv6-audit/releases/download/v0.3.2/ipv6-audit-windows-amd64.exe](https://github.com/indianason/ipv6-audit/releases/download/v0.3.2/ipv6-audit-windows-amd64.exe)
certutil -hashfile ipv6-audit-windows-amd64.exe SHA256
ipv6-audit-windows-amd64.exe --self-test
ipv6-audit-windows-amd64.exe --domain viettel.vn --hev3-audit --emulate chrome
```

| HEv3 & QUIC Trap Latency Waterfall | Executive Bilingual Typst PDF Dossier |
| :---: | :---: |
| ![Sample Happy Eyeballs v3 Latency Waterfall](docs/assets/typst-waterfall-preview.png) | ![Sample Executive Typst PDF Audit Dossier](docs/assets/typst-pdf-preview.png) |

> **Help Stress-Test `v0.3.2`:** Running NAT64/DNS64, split-horizon `Type-65 HTTPS`/ECH records, strict TLS 1.3 middleboxes, or enterprise WAFs filtering `UDP/443`? Drop odd packet traces or edge-case verdicts in our **[Pinned Edge-Case Issue](https://github.com/indianason/ipv6-audit/issues)**.

---

## Features

- **5-Gate Protocol Introspection:** Evaluates DNS `AAAA`/`MX`/`NS` parity, RFC 9460 `Type-65 HTTPS`/`SVCB` & Encrypted Client Hello (`ECH`) hints, parent-zone TLD `AAAA` glue records, Layer-7 post-quantum TLS 1.3 (`X25519MLKEM768`), and HTTP/3 QUIC reachability.
- **Happy Eyeballs v3 (HEv3) Protocol Racing:** Probes HTTP/3 QUIC (`quinn` + `rustls` + `aws-lc-rs`) and simulates Apple Safari (`250ms`) and Google Chrome (`300ms`) race timers, exposing silent **QUIC Trap** fallback stalls when `Type-65 HTTPS` advertises `h3` while `UDP/443` is filtered.
- **Mechanical Sympathy & Typestate Safety:** Powered by `tokio` async I/O, bounded concurrency semaphores, and compile-time typestate transitions (`Pending` → `InfrastructureResolved` → `Hev3State`) that prevent invalid state handling on broken Dual-Stack rollouts.
- **NAT64 & Routing Locality Awareness:** Detects DNS64 synthesis (`ipv4only.arpa`) and distinguishes domestic routing from high-latency offshore BGP hairpins.
- **Smart Edge Sanitization:** Strips raw CRM inputs (`https://`, query strings, ports, paths, and bracketed IPv6 literals) prior to DNS and socket execution.
- **Zero-Dependency Typst PDF & Charting:** Embeds the Typst typesetting engine (`typst-bake`), `Roboto` fonts, and pure-Rust `plotters` (`ab_glyph`) waterfall charts directly into the binary — no LaTeX, Chromium, or OS `fontconfig` libraries required.
- **Unified CLI & Self-Hosted Web Portal:** Ships both the batch CLI scanner and an optional Axum/PostgreSQL 16 continuous intelligence server (`serve` / `init-admin`) featuring in-RAM `/24` IPv4 and `/48` IPv6 subnet anonymization aligned with Vietnam PDPL.

---

## Installation & Supply-Chain Verification

### Option 1: Pre-Compiled SLSA-Attested Binaries (Recommended)

Download standalone binaries from **[Releases](https://github.com/indianason/ipv6-audit/releases/tag/v0.3.2)**:

- **Windows (`x86_64` MSVC):** `ipv6-audit-windows-amd64.exe`
- **Linux (`x86_64` Static MUSL):** `ipv6-audit-linux-amd64.tar.gz`

Verify cryptographic Sigstore SLSA build provenance via GitHub CLI before deploying to production servers:

```bash
gh attestation verify ipv6-audit-linux-amd64.tar.gz \
  --repo indianason/ipv6-audit \
  --signer-workflow indianason/ipv6-audit/.github/workflows/release.yml \
  --source-ref refs/tags/v0.3.2
```

### Option 2: Build from Source (`--locked`)

Ensure [Rust](https://rustup.rs/) (1.85+) is installed, then compile using the audited lockfile:

```bash
git clone [https://github.com/indianason/ipv6-audit.git](https://github.com/indianason/ipv6-audit.git)
cd ipv6-audit
cargo install --path . --locked
```

---

## Usage

### Single-Target Audit

Run an audit against a domain with strict parent-TLD `AAAA` glue compliance checks:

```bash
./ipv6-audit-linux-amd64 --domain [https://viettel.vn](https://viettel.vn) --strict-compliance
```
*(On Windows `cmd.exe`, replace `./ipv6-audit-linux-amd64` with `ipv6-audit-windows-amd64.exe`, or `ipv6-audit` if installed via Cargo.)*

Simulate Google Chrome's `300ms` Happy Eyeballs v3 fallback timer to measure QUIC Trap penalties and generate in-memory CSV + Typst PDF reports:

```bash
ipv6-audit --domain [https://aws.amazon.com/](https://aws.amazon.com/) --hev3-audit --emulate chrome
```

### Batch Infrastructure Audit

Provide a newline-delimited list of domains (`targets.txt`) to audit an enterprise portfolio concurrently:

```bash
./ipv6-audit-linux-amd64 --input targets.txt --strict-compliance
```

*(On Windows `cmd.exe`, run from any directory using an explicit path to your target list:)*

```bat
ipv6-audit-windows-amd64.exe --input "%USERPROFILE%\Downloads\targets.txt" --strict-compliance
ipv6-audit-windows-amd64.exe --input "%USERPROFILE%\Downloads\targets.txt" --hev3-audit --emulate safari
```

---

## Audit Report Metrics

Generated PDF and CSV dossiers include the following telemetry fields per target:

| Field Name | Description |
| :--- | :--- |
| `web_ipv6_ready` | Root domain publishes a valid `AAAA` routing record. |
| `web_ipv6_reachable` | Layer-7 HTTPS/TLS 1.3 handshake succeeded over native IPv6. |
| `mx_ipv6_ready` | Mail Exchange (`MX`) hosts support IPv6 routing. |
| `ns_ipv6_ready` | Authoritative Nameservers (`NS`) support Dual-Stack IPv6 queries. |
| `strict_glue_ready` | Parent TLD registry (e.g., `.vn`) serves matching IPv6 `AAAA` glue delegation. |
| `fallback_penalty_ms` | Measured Happy Eyeballs v3 fallback penalty (`ms`) waited on IPv6 QUIC before falling back to IPv4 (rendered in the PDF waterfall chart). |
| `vulnerability_status` | Synthesized architectural diagnosis (e.g., `Critical Web Down`, `QUIC Trap Latency`). |

---

## Architecture & Quality Doctrine

Engineered under a **3-Tier Testing Doctrine** enforced on every pull request (`cargo audit --deny warnings`, `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`):

- **Tier 1 (Domain Invariants):** Property-based testing (`proptest`) covering input sanitization, bracketed IPv6 parsing, HEv3 QUIC fallback state machines, PDPL `/24` & `/48` subnet bit-masking, and diagnosis synthesis.
- **Tier 2 (Unit & Doc Verification):** Deterministic evaluation of DNS/SVCB primitives, timers, public API doc-tests, and DTO mappings.
- **Tier 3 (Black-Box Integration):** Network fault simulation (`wiremock`), PostgreSQL 16 repository integration, and end-to-end embedded Typst PDF/CSV rendering checks.

---

## License

Licensed under the **Apache License, Version 2.0**. Copyright © 2026 **Transvina**.
