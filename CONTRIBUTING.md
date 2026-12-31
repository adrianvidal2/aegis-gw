# Contributing to `aegis-gw`

Thank you for contributing to **`aegis-gw`**! This guide maps the workspace architecture, coding invariants, and the exact verification gates enforced in CI.

---

## 1. Workspace Architecture Map (`12` Crates)

```text
crates/
├── aegis-core/          # Shared types, EntityKind, SemanticDetector trait, and modular TOML config
│   └── src/config/      #   mod.rs (root + validation), security.rs (policy/DLP/MCP), server.rs (TLS/auth/upstreams)
├── aegis-tier0/         # ReDoS-proof deterministic scanner (<100 μs): math validators, entropy, anti-evasion
├── aegis-tier1/         # Local CPU ONNX Runtime (`ort`) semantic detector (0.0 MiB VRAM) + Pairwise Task-Drift
├── aegis-vault/         # Ephemeral XChaCha20-Poly1305 RAM vault (`zeroize`), SSE StreamRehydrator, SecretBroker
├── aegis-policy/        # IFC Lethal Trifecta Breaker, multi-turn tracker, HITL queue, Beta-Binomial Active Learning
├── aegis-dlp/           # Pure-Rust Document DLP (PDF/DOCX/XLSX/PPTX/CSV/JSON) + Multimodal Vision DLP
│   └── src/             #   lib.rs (documents), vision.rs (Layer-A structural), ocr.rs (Layer-B HTTP/Command OCR)
├── aegis-mcp/           # Cognitive MCP Firewall: BLAKE3 tool pinning, Rug-Pull quarantine, SSRF/SQL/arg guard
├── aegis-proxy/         # Axum Data Plane (:8090) & Control Plane (:61890)
│   └── src/
│       ├── lib.rs       #   Thin router index (build_data_router / build_admin_router) & public re-exports
│       ├── state.rs     #   GatewayState + atomic SIGHUP / /_admin/reload hot-reload
│       ├── server.rs    #   TLS/mTLS listener lifecycle, Vault TTL eviction, SIGTERM drain
│       ├── admin_api.rs #   Control Plane RBAC middleware + /_admin/*, /metrics, /_ui handlers
│       ├── pipeline.rs  #   Shared ingress prelude (authenticate_and_rate_limit, prepare_llm_ingress, ScanAccum)
│       ├── ui/          #   Air-gapped Web Console embedded via include_str! (index.html, styles.css, app.js)
│       └── {completions,responses,azure,gemini,anthropic,mcp_http,dlp_guard,output_guard,tls,oidc,ha_redis}.rs
├── aegis-telemetry/     # Lock-free metrics, Prometheus renderer, BLAKE3 hash-chained rotating audit, SIEM, alerts
├── aegis-tui/           # Interactive terminal dashboard (`aegis-gw top`)
├── aegis-bench/         # Reproducible benchmark harness, stress suite, `aegis-gw redteam` (SARIF 2.1.0), oracle
└── aegis-cli/           # Single binary entrypoint (`aegis-gw`): main.rs, init.rs, models.rs, bench.rs
```

---

## 2. Engineering & Security Invariants

Every pull request must preserve these core guarantees:

1. **Zero `unsafe` & Zero OpenSSL:** Keep the binary pure Rust + `rustls` so the Distroless image stays minimal (`~63 MiB`, `nonroot`).
2. **Fail-Closed by Default:** Never downgrade a blocking security check to allow-on-error (TLS, RBAC, Tier-1 `fail_closed_on_error`, Vision OCR timeouts, Zip-Bomb limits, or `X-Engagement-Id` validation).
3. **Zero-Duplication Ingress in `aegis-proxy`:** New Data Plane routes must reuse `pipeline::authenticate_and_rate_limit` / `pipeline::prepare_llm_ingress` and `pipeline::scan_and_optionally_anonymize` rather than duplicating auth, RPM, or scanning logic.
4. **Strict Air-Gapped Web Console (`crates/aegis-proxy/src/ui/`):**
   - **Zero external CDNs, fonts, or remote scripts** and **zero npm/Node build steps**.
   - Assets (`index.html`, `styles.css`, `app.js`) are embedded via `include_str!` and served unauthenticated at `/_ui`, `/_ui/styles.css`, and `/_ui/app.js` so the RBAC login screen renders offline.
   - Every static `onclick="fn(...)"` in `ui/index.html` must have a matching `function fn(` or `async function fn(` in `ui/app.js` (enforced by `admin_ui_enforces_airgapped_zero_cdn_and_valid_dom_handlers`).
5. **Zero-VRAM Budget:** Never require GPU VRAM for gateway operation; all ONNX Tier-1 and Layer-B OCR work must remain CPU-only and non-blocking.
6. **Reproducible Dependencies:** Keep `Cargo.lock` updated whenever `Cargo.toml` changes; CI, Docker, and Release workflows enforce `--locked`.

---

## 3. Local Verification Checklist (Exact CI Parity)

Run all 5 gates locally before opening a pull request:

```bash
# 1. Full workspace unit + E2E integration tests (115 tests, --locked)
cargo test --locked --workspace

# 2. Zero-warning Clippy across all crates, binaries, and tests
cargo clippy --locked --workspace --all-targets -- -D warnings

# 3. Embedded Web Console JavaScript syntax check
node --check crates/aegis-proxy/src/ui/app.js

# 4. Validate all shipped configuration templates
cargo run --locked --bin aegis-gw -- check-config -c config/aegis-gw.example.toml
cargo run --locked --bin aegis-gw -- check-config -c config/aegis-gw.production.example.toml
cargo run --locked --bin aegis-gw -- check-config -c deploy/quickstart.toml

# 5. Built-in 6-family offensive Red-Team gate (0 bypasses, 0 false positives)
cargo run --locked --bin aegis-gw -- redteam --fail-on-bypass
```

---

## 4. Common Extension Recipes

- **Add a new deterministic PII/secret detector:** Add the `EntityKind` variant in `crates/aegis-core/src/lib.rs`, implement the ReDoS-proof matcher & mathematical validator in `crates/aegis-tier0/src/`, and add positive + hard-negative unit tests.
- **Add a new LLM provider route:** Add a handler module under `crates/aegis-proxy/src/`, call `pipeline::prepare_llm_ingress` + `pipeline::scan_and_optionally_anonymize` + `dlp_guard::inspect_inline_attachments` + `output_guard::apply_output_guard`, register the route in `build_data_router` (`lib.rs`), and add an E2E test under `crates/aegis-proxy/tests/`.
- **Add a new Red-Team offensive probe:** Add the attack and contrastive benign probe to the relevant family in `crates/aegis-bench/src/redteam.rs` and verify `aegis-gw redteam --fail-on-bypass` stays at `ASR = 0.0%` and `FPR = 0.0%`.

---

## 5. Security Disclosures

Please do **not** open public issues or PRs disclosing unpatched vulnerabilities. Follow the private reporting process in [`SECURITY.md`](SECURITY.md).
