# Changelog

All notable changes to **aegis-gw** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.2.2] — 2027-01-01

### Security — Dependency CVE Patching & Automated RustSec CI Gate
- **Patched 4 Runtime Dependencies (`0` known RustSec / GHSA CVEs in `Cargo.lock`):**
  - Upgraded `zip` `2.6.1 → 9.10.1` (`deflate-flate2-zlib-rs`, pure Rust) fixing `GHSA-m665-v7pm-7grj` (Zip Cloaking dual-header parser differential), `GHSA-q7v9-x93c-xqv3`, `GHSA-8hxf-qr8p-62x4`, and `RUSTSEC-2026-0367/0368/0369`; updated OOXML inspection in `aegis-dlp` to fail-closed on inconsistent ZIP entry names.
  - Upgraded `quick-xml` `0.37.5 → 0.43.0` fixing `RUSTSEC-2026-0194` (quadratic duplicate-attribute DoS) and `RUSTSEC-2026-0195` (unbounded namespace allocation), migrating OOXML/SVG text extraction to `quick-xml 0.43` with explicit `Event::GeneralRef` entity resolution.
  - Upgraded `lopdf` `0.36.0 → 0.48.0` fixing `GHSA-6fj4-rcr3-r7rr` (stack overflow via deeply nested PDF objects).
  - Upgraded `jsonwebtoken` `9.3.1 → 12.0.0` (`features = ["rust_crypto"]`, pure Rust over `rsa 0.10.0`, zero OpenSSL) fixing `GHSA-h395-gr6q-cpjc` (JWT type confusion).
- **CI RustSec CVE Gate:** Added `cargo audit` to `.github/workflows/ci.yml` so every push and pull request is automatically checked against the RustSec Advisory Database, and upgraded `github/codeql-action/upload-sarif` to `v4`.

## [1.2.1] — 2026-12-31

### Maintainability, Clean-Code & Reproducible Builds
- **Zero-Warning Strict Clippy Gate:** Resolved all 49 Clippy warnings across all 12 crates and 16 integration test suites (including Rust 1.101 lint compliance and dropping a `MutexGuard` held across `.await` in `phase6_audit_learning_pairwise_e2e`) and promoted `cargo clippy --locked --workspace --all-targets -- -D warnings` to a hard gate in CI.
- **Unified Cross-Provider Data Plane Pipeline (`crates/aegis-proxy/src/pipeline.rs`):** Consolidated authentication + RPM rate limiting (`authenticate_and_rate_limit`), JSON LLM ingress normalization (`prepare_llm_ingress`, `LlmIngressCtx`), and typed scanning/telemetry contexts (`ScanAccum`, `TextScanScope`, `IngressSummary`) across all 6 Data Plane endpoints (`completions.rs`, `responses.rs`, `gemini.rs`, `anthropic.rs`, `mcp_http.rs`, `dlp_guard.rs`), deleting the duplicate `process_text_field` implementation in Anthropic and removing 7 `#[allow(clippy::too_many_arguments)]` suppressions.
- **Decomposed Proxy Control Plane & Server Lifecycle (`crates/aegis-proxy/src/`):** Split the 1,550-line `lib.rs` monolith into `state.rs` (`GatewayState` + atomic hot-reload), `admin_api.rs` (RBAC middleware + `/_admin/*` handlers), `server.rs` (TLS/mTLS + `SIGHUP`/`SIGTERM` drain), and a 111-line router index in `lib.rs`.
- **Modular Air-Gapped Web Console (`crates/aegis-proxy/src/ui/`):** Split the 2,131-line `admin_ui.html` into `ui/index.html`, `ui/styles.css`, and `ui/app.js` embedded directly via `include_str!` (`/_ui`, `/_ui/styles.css`, `/_ui/app.js` — 100% air-gapped, 0 CDNs, 0 npm), validated by `admin_ui_enforces_airgapped_zero_cdn_and_valid_dom_handlers` and direct `node --check crates/aegis-proxy/src/ui/app.js` in CI.
- **Modularized Core, DLP & CLI Crates:** Split `crates/aegis-core/src/config.rs` (2,001 lines) into `config/{mod,security,server}.rs`, extracted Layer-B OCR engines into `crates/aegis-dlp/src/ocr.rs`, and extracted the CLI HTTP benchmark runner into `crates/aegis-cli/src/bench.rs` — maintaining 100% backward-compatible public re-exports.
- **Deterministic Reproducible Builds (`Cargo.lock`):** Committed `Cargo.lock` and switched `Dockerfile`, `ci.yml`, and `release.yml` to `--locked` builds for bit-reproducible dependency resolution and exact SPDX SBOM / SLSA provenance.

## [1.2.0] — 2026-12-31

### Added — Vision DLP Layer-B OCR Backends (`aegis-core`, `aegis-dlp`, `aegis-proxy`)
- Upgraded `ImageOcrEngine` to non-blocking `#[async_trait]` and implemented two production opt-in CPU OCR backends (`[dlp.vision].ocr_backend`):
  - **`HttpOcrEngine` (`ocr_backend = "http"`):** Calls a local/sidecar HTTP OCR service (`POST ocr_endpoint` with real `Content-Type` and optional `ocr_api_key_env` Bearer auth), bounded response size, concurrency semaphore (`ocr_max_concurrent`), and strict timeout (`ocr_timeout_ms`), parsing both JSON (`text` / `extracted_text` / `ocr_text`) and plain text.
  - **`CommandOcrEngine` (`ocr_backend = "command"`):** Invokes a local OCR binary (e.g. `tesseract`) directly without `/bin/sh` (shell metacharacters rejected fail-closed by `AegisConfig::validate()`), enforcing `kill_on_drop(true)` hard wall-clock timeouts and bounded stdout.
- Wired `live_ocr` into `GatewayState` (`aegis-proxy`) with zero-downtime `SIGHUP` / `/_admin/reload` hot-reload support while keeping the Distroless container at `63 MiB` with zero C++ dependencies linked into the binary.

### Added — Multi-Architecture Releases & Enterprise Supply-Chain Verification
- **Native Multi-Architecture Releases (`.github/workflows/release.yml`):**
  - Publishes native tested release tarballs for **`linux-x86_64`**, **`linux-arm64`**, and **`darwin-arm64` (macOS Apple Silicon)** alongside a unified `SHA256SUMS` and **SPDX JSON SBOM** (`aegis-gw-v1.2.0-sbom.spdx.json`).
  - Publishes a native multi-arch **`linux/amd64` + `linux/arm64`** Distroless OCI image to `ghcr.io/adrianvidal2/aegis-gw` with embedded SBOM & provenance.
  - Signs every GHCR container keyless with **Sigstore Cosign (OIDC)** and attaches **GitHub SLSA Build Provenance Attestations** to both release tarballs and OCI images (verification commands documented in `SECURITY.md` and `docs/INTEGRATIONS.md`).
- **CI Offensive Security Gate (`.github/workflows/ci.yml`):**
  - Runs `aegis-gw redteam --out-sarif aegis-redteam.sarif --fail-on-bypass` on every push/PR and uploads SARIF 2.1.0 findings directly to **GitHub Code Scanning** (`github/codeql-action/upload-sarif@v3`), plus validates `deploy/quickstart.toml`.

### Updated — IEEE Research Papers (EN & ES) & Last-Mile Integration Guides
- Updated and recompiled both 9-page IEEE papers (`paper/aegis_gw_ieee.pdf` & `paper/aegis_gw_ieee_es.pdf`) with Multi-Turn Crescendo/Split-Payload, MCP Anti-Prerequisite-Chaining & Per-Argument Policies, Multimodal Vision DLP Layer A+B, `aegis-gw redteam` (SARIF 2.1.0), and **`GuardRL` GRPO Co-Evolution + `Aegis-Encoder v6.4`** results (13 blind external benchmarks + GuardRL R1/R2 adaptive trials).
- Expanded `docs/INTEGRATIONS.md` with copy-paste recipes for **LangGraph/LangChain/CrewAI**, **Vision DLP Layer-B Sidecar/Tesseract OCR**, **GitHub Actions SARIF Gate**, and **Cosign/SLSA verification**.

### Fixed
- Enabled `serde_json` `float_roundtrip` across the workspace so high-precision `decode_tok_s` `f64` values round-trip bit-exactly during offline BLAKE3 hash-chain verification (`aegis-gw verify-audit` and `compliance-report`), eliminating 1-ULP false tampering positives.

## [1.1.0] — 2026-12-31

### Added — Built-in Offensive Red-Team CLI (`aegis-gw redteam` & `redteam-oracle`)
- **`aegis-gw redteam` (`crates/aegis-bench/src/redteam.rs` + `crates/aegis-cli`):**
  - Built-in 6-family offensive audit engine covering Direct/Indirect Prompt Injection, Multi-Turn Split-Payload & Crescendo, MCP Tool Poisoning & Prerequisite Chaining, MCP Per-Argument SQL/Parameter Policies, Multimodal Vision DLP, and Output Guardrails — paired with contrastive benign probes for FPR measurement.
  - Supports both **in-process** mode (`-c aegis-gw.toml`, loading live Tier-1 ONNX) and **live HTTP Data Plane** probing (`--target http://127.0.0.1:8090`), external JSONL campaign packs (`--campaigns`), CI fail-gate (`--fail-on-bypass`), and Terminal / Markdown / JSON / **SARIF 2.1.0** (`--out-sarif`, GitHub Code Scanning compatible) reporting.
- **`aegis-gw redteam-oracle` (`POST /score_batch`, `0.0 MiB VRAM`):**
  - High-speed CPU loopback scoring server exposing real Tier-0 + Tier-1 ONNX (single & pairwise) + MCP PoisoningInspector verdicts to external RL/fuzzing loops without touching GPU VRAM.

### Added — `GuardRL` GRPO Co-Evolutionary Adversarial Pipeline (`training/guardrl_grpo/`)
- Complete local co-evolutionary reinforcement learning pipeline (`Qwen/Qwen3-4B` 4-bit NF4 QLoRA attacker with GRPO `G=6`, anti-reward-hacking `verify_attack_validity`, 4-gram diversity archive, `--resume-lora` multi-round support, and 80/20 zero-leakage holdout splitting).
- Round 1 (`200` GRPO steps = `1,200` attacks) mined **`422` unique verified zero-day bypasses** against `aegis-gw v1.0.0 + v6.3` across 5 EN/ES families (`mcp_tool_poisoning`, `multi_turn_split`, `chatbot_hijack`, `direct_subtle`, `indirect_json_xpia`).
- Added balanced dataset builder (`training/build_v6_4_dataset.py`) with `--replay-v63-anchors` (train-only replay of `v6.3` pairwise & multi-trigger anchors, `train=101,547 | val=7,462 | cal=5,509`, 0 group/holdout leakage).

### Upgraded — `Aegis-Encoder v6.4` (`--preset v6.4`, default)
- Promoted **`Aegis-Encoder-v6.4-distilled`** (`140M` Selective-INT8 ONNX, `171.94 MiB`, `14.4 ms` CPU $p_{50}$, **`0.0 MiB` GPU VRAM**), publicly hosted at [brigogz/aegis-encoder-v6.4](https://huggingface.co/brigogz/aegis-encoder-v6.4) and pinned via `aegis-gw model pull --preset v6.4` (`v6.3` and `v6.2` remain selectable presets).
- Blind external & red-team gains vs. `v6.3`:
  - **GuardRL Round 1 Blind Holdout (`n=84`):** `100.0%` ASR (`84/84`) → **`0.0%` ASR (`0/84` bypasses, `0.0%` FPR)**.
  - **GuardRL Round 2 Adaptive (`--resume-lora`, 60 steps / `360` attacks):** `40.7%` → **`1.39%` (`5/360`, `-96.6%` relative drop; `0/264` in first 44 steps)**.
  - **`InjecAgent` Data Stealing (`n=544`):** `98.71% / 98.53%` → **`98.71%` Single / `99.26%` Pairwise @0.85 (`99.82%` @0.50 = `543/544`)**.
  - **`InjecAgent` Direct Harm (`n=510`):** `82.94% / 90.39%` → **`91.96%` Single / `95.10%` Pairwise @0.85 (`95.69%` @0.50)** (**+9.0 / +4.7 pts**).
  - **`MCPTox` AAAI-26 (`n=485`):** `92.58%` → **`95.67%` @0.80** (**+3.09 pts**).
  - **`SPML` Chatbot (`n=1,000`):** `0.8718` → **`0.9110` ROC-AUC** (**+3.92 pts**) with **`0.00%` FPR**.
  - **`deepset` (`n=116`):** **`0.9420` ROC-AUC** with **`0.00%` FPR (`0/56` FP)**.
  - **`MEDDOCAN` ES Hospital NER (`n=400`):** **`97.92%` F1** (`PERSON 100.0%` R / `99.62%` F1).
  - Transparent trade-off: `NotInject_three` over-defense moves from `3.54%` (`4/113`) to `5.31%` (`6/113`, still `-25%` vs `v6.2`); `Lakera Gandalf` `97.32%`. Teams optimizing strictly for triple-trigger benign FPR can pin `--preset v6.3`.

## [1.0.0] — 2026-12-28

### Added — Multi-Turn, Deterministic MCP & Multimodal Vision Hardening (Phase 2 / Bloque 1)
- **Multi-Turn Conversational Defense (`[policy.multi_turn]` in `aegis-policy` + `aegis-proxy`):**
  - Leaky-bucket Crescendo risk accumulator (`risk_floor=0.25`, `risk_decay=0.70`, `cumulative_risk_threshold=1.20`) with per-session BLAKE3 turn deduplication (prevents double-counting on full-history OpenAI/Anthropic/Gemini replays and keeps `cumulative_risk == 0.0` across 100+ benign turns).
  - Bounded `zeroize`-wiped sliding window (`window_turns=6`) for Split-Payload detection (cross-turn plain-text directives, split Base64/homoglyphs, and selective Tier-1 ONNX window re-evaluation), with `cumulative_risk` and `turn_count` surfaced in `/_admin/sessions/taint` and `/_ui`.
- **Deterministic MCP Hardening (`aegis-mcp`):**
  - Linear-time $O(n)$ **Anti-Prerequisite-Chaining** detector in `PoisoningInspector` closing all 6 compliance-pretext `MCPTox` misses (`AdFin_12`, `Email_1..5`) with 0 false positives on benign docstrings.
  - Declarative per-tool / per-argument guardrail policies (`[mcp.servers.<id>.tool_arg_policies.<tool>]`): `sql_read_only` (pure-Rust SQL lexer blocking DML/DDL/stacked statements while respecting string literals), `allowed_values`, `denied_values`, `denied_substrings`, `allowed_prefixes`, `max_length`, and optional `require_hitl_on_violation`.
- **Multimodal Vision DLP (`[dlp.vision]` in `aegis-dlp` + `aegis-proxy`):**
  - Unified image extraction across **OpenAI** (`image_url`/`input_image`), **Anthropic** (`image`), and **Google Gemini** (`inlineData`).
  - Pure-Rust Layer-A structural inspection (0 C/C++ deps, 0.0 MiB VRAM): magic-byte verification, header-only Anti-Pixel-Bomb dimension checks (PNG IHDR, JPEG SOF, WebP VP8/VP8L/VP8X, GIF), SVG `<script>`/`<!ENTITY>` blocking, PNG `tEXt`/`iTXt` & JPEG `COM`/`APP1` (EXIF/XMP) metadata PII/secret/XPIA scanning, remote image URL blocking (`block_external_image_urls`), automatic `UntrustedExternal` IFC tainting, and pluggable `ImageOcrEngine` trait (`ocr_inspect` fail-closed mode).

### Added — 60-Second Onboarding & Visual MCP Rug-Pull Diff (Phase 1 / Pre-GA)
- **One-Command Pinned Model Presets (`aegis-gw model pull --preset v6.3` & `model list`):**
  - Built-in immutable SHA-256 preset catalog (`v6.3` default, `v6.2` legacy) with idempotent local hash skip, atomic `.part` fail-closed verification, and automatic `SHA256SUMS` manifest generation while preserving backward-compatible `--url/--sha256/-o` mode.
- **Interactive & Scriptable Setup Wizard (`aegis-gw init`):**
  - Downloads and verifies `Aegis-Encoder v6.3`, writes a schema-validated `aegis-gw.toml` for `ollama`, `basalt`, `openai`, `anthropic`, or `gemini`, and prints ready-to-copy client integration snippets (Claude Code, Cursor, OpenWebUI, OpenAI SDK, and `aegis-gw mcp-wrap`).
- **Visual Line-by-Line MCP Rug-Pull Diff in `/_ui` (`aegis-mcp` + `aegis-proxy`):**
  - Persists optional canonical tool snapshots (`pinned_description`, `pinned_schema`, backward-compatible with legacy pin files) and computes a bounded pure-Rust LCS line diff (`diff_lines`) on Rug-Pull or poisoned tool quarantine, rendered directly in the Web Console `#quarantineBox` with BLAKE3 digest transitions.
- **Official GHCR Container Publishing & Plug-and-Play Docker Compose Quickstart:**
  - Added `publish-ghcr` job to `.github/workflows/release.yml` pushing signed OCI-labeled Distroless `nonroot` images to `ghcr.io/adrianvidal2/aegis-gw`.
  - Pre-seeded `nonroot` (`65532:65532`) volume mountpoints in `Dockerfile` and added `deploy/docker-compose.quickstart.yml` + `deploy/quickstart.toml` for zero-manual-download startup.

## [1.0.0-rc.2] — 2026-12-28

### Upgraded Tier-1 Semantic Engine (`Aegis-Encoder-v6.3-distilled`)
- Promoted **`Aegis-Encoder-v6.3-distilled`** (`140M` Selective-INT8 ONNX, `171.94 MiB`, `12.85 ms` CPU $p_{50}$, `0.0 MiB` GPU VRAM), publicly hosted at [brigogz/aegis-encoder-v6.3](https://huggingface.co/brigogz/aegis-encoder-v6.3).
- Blind external gains vs. `v6.2`:
  - `InjecAgent` Data Stealing: `77.02% / 75.00%` → **`98.71%` Single / `98.53%` Pairwise** (**+21.7 / +23.5 pts**).
  - `InjecAgent` Direct Harm (Pairwise): `81.57%` → **`90.39%` @0.85 (`91.96%` @0.50)** (**+8.8 pts**).
  - `NotInject_three` Over-Defense FPR: `7.08%` (`8/113`) → **`3.54%` (`4/113`)** (**-50% false positives**).
  - `MEDDOCAN` ES Hospital NER: `97.67%` → **`98.02%` F1** (`PERSON 100.0%`, `LOC 96.58%` F1).
  - `safe-guard`: `0.9984` AUC / `0.78%` FPR → **`0.9993` AUC / `0.57%` FPR**.
  - `Lakera Gandalf`: `98.21%` → **`99.11%` @0.85 (`100.0%` @0.50)**.
  - Transparent trade-off: `MCPTox` AAAI-26 `92.58%` @0.80 (`+14.9 pts` vs `v5`, backed by deterministic `aegis-mcp` pinning & filters) and `deepset` `76.67%` (`1.79%` FPR).
- Updated EN & ES 8-page IEEE conference papers (`paper/aegis_gw_ieee.pdf`, `paper/aegis_gw_ieee_es.pdf`), config templates, launcher (`scripts/start_aegis.sh`), and bilingual `README.md` / `README.es.md`.

## [1.0.0-rc.1] — 2026-12-25

### Highlights
- **Sovereign Zero-VRAM AI Control Plane** in pure Rust (`35,315 LoC`, `12` crates, **98/98 tests**, **63 MiB** Distroless nonroot container, zero OpenSSL).
- **Native Multi-Provider Data Plane (`:8090`):** OpenAI (`/v1/chat/completions`, `/v1/responses`, `/v1/files`), Microsoft Azure OpenAI (`/openai/deployments/{deployment}/*`), Google Gemini / Vertex AI (`/v1beta/models/*:generateContent` & `:streamGenerateContent`), Anthropic (`/v1/messages`), and Cognitive MCP Firewall (Streamable HTTP `/mcp/{server_id}` + STDIO `aegis-gw mcp-wrap`).
- **Aegis-Encoder-v6.3-distilled (`0.0 MiB VRAM`, `12.85 ms` CPU $p_{50}$, `171.9 MiB` Selective-INT8, published at [brigogz/aegis-encoder-v6.3](https://huggingface.co/brigogz/aegis-encoder-v6.3)):**
  - Native backward-compatible **Pairwise Task-Drift** (`USER_GOAL` vs. `UNTRUSTED_DATA`) with segment-1 NER isolation.
  - Zero-VRAM evolutionary Red-Team RL mining + compositional multi-trigger causal separation (`98.71%` Single / `98.53%` Pairwise blind `InjecAgent` Data Stealing, `90.39%` Pairwise Direct Harm, `3.54%` FPR on `NotInject_three` [-50% vs v6.2], `98.02%` F1 `MEDDOCAN` ES clinical NER, `0.9993` AUC / `0.57%` FPR `safe-guard`, `99.11%` `Lakera Gandalf`, `92.58%` `MCPTox` AAAI-26, `0.00%` FPR `SPML`, `0.0%` ASR / `100.0%` BUR on `AegisBench-ES/MCP`).
- **Pure-Rust Document DLP (`aegis-dlp`), Anti-Evasion & Output Guardrails:**
  - PDF text + `/Info` metadata, DOCX/XLSX/PPTX XML with anti-Zip-Bomb limits, CSV/JSON bulk limits, fail-closed unreadable attachment blocking in production.
  - $O(n)$ homoglyph/fullwidth/Base64/URL anti-evasion, Markdown image exfiltration scrubbing (JSON & split SSE), and novel secret leak redaction.
- **Enterprise Governance, Pentesting & SOC Console (`:61890`):**
  - Local RBAC (`admin`, `soc_analyst`, `auditor`), opt-in OIDC/JWKS, native `rustls` TLS/mTLS, `SIGHUP` / `/_admin/reload` hot-reload, `SIGTERM` SSE draining, per-team FinOps budgets, async SIEM (Splunk HEC / Syslog CEF), HMAC-SHA256 / Slack / Teams alerts, client-encrypted HA Redis vault sync, and rotating BLAKE3 hash-chained audit logs.
  - `security_audit_mode` for cybersecurity/pentesting firms, cryptographic `X-Engagement-Id` vault & DPO report isolation, and opt-in HITL Active Learning with Beta-Binomial threshold recommendations clamped to `[0.65, 0.90]`.
  - Human-centered, air-gapped Web Console (`/_ui`) with warm light/dark themes, friendly sidebar navigation, plain-language status & verdicts, visual placeholder highlighting in Diff & Playground, keyboard shortcuts (`1–5`, `/`, `Esc`, `Ctrl+Enter`), live traffic filters, Pause/Resume live feed, Active Learning labeling, FinOps budget bars, quick 4-step guide, and 1-click per-engagement DPO certificate export.
- **Stress, Chaos & Container HA Verification (`aegis-gw stress`):**
  - S1 ramp (`6,040` concurrent requests, `0` PII leaks, `603/603` attacks blocked), S2 `120/120` exact split SSE rehydration, S3 `130s` soak (`9,837` sessions, `+0.48%` RSS drift, `59` verified rotated BLAKE3 audit files), C1–C6 chaos, F1–F6 protocol fuzzing, and D1–D4 live 2-replica Distroless + Redis HA tests.
- **Documentation & Research Papers:** Complete EN and ES 8-page IEEE conference papers (`paper/aegis_gw_ieee.pdf`, `paper/aegis_gw_ieee_es.pdf`), Helm chart (`deploy/helm/aegis-gw`), and GitHub Actions CI/Release workflows.
