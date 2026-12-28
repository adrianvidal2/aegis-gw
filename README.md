<div align="center">

# `aegis-gw`

**Sovereign Zero-VRAM AI Control Plane, Reversible Anonymizer, Pure-Rust Document DLP & Cognitive MCP Firewall**

[![CI](https://github.com/adrianvidal2/aegis-gw/actions/workflows/ci.yml/badge.svg)](https://github.com/adrianvidal2/aegis-gw/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/adrianvidal2/aegis-gw?include_prereleases&label=release)](https://github.com/adrianvidal2/aegis-gw/releases)
[![Hugging Face Model](https://img.shields.io/badge/🤗%20Hugging%20Face-aegis--encoder--v6.3-ffd21e)](https://huggingface.co/brigogz/aegis-encoder-v6.3)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![VRAM](https://img.shields.io/badge/GPU%20VRAM-0.0%20MiB-10b981.svg)](#tier-1-model--blind-external-benchmarks)

**English** · [Español](README.es.md) · [IEEE Paper (EN)](paper/aegis_gw_ieee.pdf) · [IEEE Paper (ES)](paper/aegis_gw_ieee_es.pdf) · [B2B Integrations](docs/INTEGRATIONS.md) · [Design Doc](docs/DESIGN_V2.md)

</div>

---

**`aegis-gw`** is a high-performance security and privacy gateway written in **pure Rust** (`35,315 LoC`, 12 crates, **98/98 tests**, **63 MiB** Distroless non-root container, zero OpenSSL) that sits between enterprise users/agents and any LLM or MCP server.

It anonymizes PII & secrets reversibly before prompts leave your perimeter, blocks prompt injection & MCP tool poisoning with a **140M local ONNX model running strictly on CPU (`0.0 MiB GPU VRAM`, `12.85 ms` p50)**, enforces deterministic Information Flow Control (**Lethal Trifecta Breaker**), inspects uploaded documents in pure Rust, and seals every decision in a **BLAKE3 hash-chained audit ledger**.

### Why `aegis-gw`?
- **0.0 MiB GPU VRAM:** Never steals GPU memory from your local LLM inference engines (`vLLM`, `llama.cpp`, `Basalt`, `Ollama`). Runs semantic NER + XPIA + MCP detection in `~13 ms` on CPU (`Selective-INT8`).
- **True Multi-Provider Drop-In Proxy:** Native wire support for **OpenAI** (`/v1/chat/completions`, `/v1/responses`, `/v1/files`), **Azure OpenAI**, **Google Gemini / Vertex AI**, **Anthropic** (`/v1/messages`), and **MCP** (Streamable HTTP + STDIO wrapper `aegis-gw mcp-wrap`).
- **Reversible Privacy + Pure-Rust Document DLP:** In-memory `XChaCha20-Poly1305` vault (with client-encrypted Redis/Valkey HA sync) rehydrates split SSE streams byte-for-byte; extracts PDF, DOCX, XLSX, PPTX, CSV & JSON with anti-Zip-Bomb limits and fail-closed production guards.
- **Built for Real Enterprise & Security Teams:** Local RBAC + optional OIDC/JWKS, native `rustls` TLS/mTLS, per-team FinOps token budgets, SIEM (Splunk HEC / Wazuh CEF), Slack/Teams/HMAC webhooks, `security_audit_mode` + `X-Engagement-Id` isolation for pentesting firms, opt-in HITL Active Learning, and an air-gapped human-friendly Web Console (`/_ui`) + Terminal TUI (`aegis-gw top`).

---

## Interactive Walkthrough (`v1.0.0-rc.1` · `Aegis-Encoder v6.3` · `0.0 MiB VRAM`)

<p align="center">
  <img src="docs/assets/aegis-v1-demo.gif" alt="Aegis-GW v1.0.0-rc.1 Interactive Web Console Walkthrough" width="100%" />
</p>

> Full-resolution video (`1200×860`, 891 KB H.264): [docs/assets/aegis-v1-demo.mp4](docs/assets/aegis-v1-demo.mp4) — run this exact live demo locally in one command with `./scripts/start_aegis.sh --demo --web --open`.

---

## Architecture Overview

```mermaid
flowchart LR
    Clients["Apps / IDE / Agents<br/>(OpenAI · Azure · Gemini · Anthropic · MCP)"] --> DP["Data Plane (:8090)<br/>Auth · Rate Limit · FinOps · X-Engagement-Id"]
    subgraph Engine["Aegis-GW Rust Defense Engine (0.0 MiB VRAM)"]
        DP --> T0["Tier-0 SIMD + Anti-Evasion<br/>(< 100 us · Homoglyphs · Base64 · URL)"]
        T0 --> DLP["Pure-Rust Document DLP<br/>(PDF · DOCX · XLSX · PPTX · Anti-ZipBomb)"]
        DLP --> T1["Tier-1 ONNX Selective-INT8<br/>(12.85 ms p50 CPU · NER + Pairwise XPIA + MCP)"]
        T1 --> IFC["Policy & Cognitive MCP Firewall<br/>(Lethal Trifecta · BLAKE3 Pinning · HITL)"]
        IFC --> Vault["XChaCha20-Poly1305 Vault<br/>(Zeroize RAM + Client-Encrypted Redis HA)"]
    end
    Vault --> Upstreams["LLMs & MCP Servers<br/>(Local GPU / Cloud APIs)"]
    Upstreams --> OG["Output Guardrails & SSE Rehydration<br/>(Markdown Exfil Scrub · Novel Secret Redact)"]
    OG --> Clients
    Engine -. "Tamper-Evident Ledger" .-> CP["Control Plane (:61890)<br/>Web Console /_ui · TUI · BLAKE3 Audit · DPO Reports · SIEM"]
```

---

## Quickstart (3 Steps)

### 1. Download the Tier-1 Model (`Aegis-Encoder v6.3` on Hugging Face)

The production Selective-INT8 ONNX weights (`171.94 MiB`, `0.0 MiB VRAM`, `supports_pairwise: true`, Apache-2.0) are publicly hosted at **[huggingface.co/brigogz/aegis-encoder-v6.3](https://huggingface.co/brigogz/aegis-encoder-v6.3)**:

```bash
# Option A — Hugging Face CLI (recommended)
hf download brigogz/aegis-encoder-v6.3 --local-dir models/aegis-encoder-v6.3

# Option B — Built-in fail-closed SHA-256 pull (no external tools required)
mkdir -p models/aegis-encoder-v6.3

aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/aegis-encoder-v1-int8.onnx \
  --sha256 63fbdc5fbc2ab0b38594edd5b89d5426ae327288c7a560c68c9d1c710dc458cf \
  -o models/aegis-encoder-v6.3/aegis-encoder-v1-int8.onnx

aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/tokenizer.json \
  --sha256 609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f \
  -o models/aegis-encoder-v6.3/tokenizer.json

aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/aegis_model_meta.json \
  --sha256 7ed7bafe378d89b1e929900942366e2bb9851d08348693fe8142389452a01bc7 \
  -o models/aegis-encoder-v6.3/aegis_model_meta.json
```

### 2. Build & Verify

```bash
cargo test --workspace
cargo build --release --bin aegis-gw
./target/release/aegis-gw model verify --dir models/aegis-encoder-v6.3
```

*(Or download a prebuilt Linux `x86_64` binary tarball + `SHA256SUMS` directly from [GitHub Releases](https://github.com/adrianvidal2/aegis-gw/releases).)*

### 3. Run the Gateway & Explore the Web Console (`/_ui`)

```bash
# Interactive Demo Mode (no external LLM/MCP required — seeds PII Diff + MCP Rug-Pull + HITL)
./scripts/start_aegis.sh --demo --web --open

# Or run directly with your own config
./target/release/aegis-gw check-config -c config/aegis-gw.example.toml
./target/release/aegis-gw serve -c config/aegis-gw.example.toml

# Wrap any STDIO MCP server behind the Cognitive MCP Firewall
./target/release/aegis-gw mcp-wrap --server github -c config/aegis-gw.example.toml -- \
  npx -y @modelcontextprotocol/server-github
```

---

## Tier-1 Model & Blind External Benchmarks

Measured in `--release` with **`Aegis-Encoder-v6.3-distilled`** (`307M → 140M` KL-distilled `mmBERT-small`, Selective-INT8, `171.94 MiB`, `3` CPU intra-op threads, **`0.0 MiB GPU VRAM`**). Full raw JSON archived in [docs/EXTERNAL_BENCHMARK_V6_3.json](docs/EXTERNAL_BENCHMARK_V6_3.json) (previous `v6.2` baseline in [docs/EXTERNAL_BENCHMARK_V6_2.json](docs/EXTERNAL_BENCHMARK_V6_2.json)).

| Blind Benchmark (Zero Training Leakage) | Metric | `v5-distilled` | `v6.2-distilled` | **`v6.3-distilled`** |
| :--- | :--- | :---: | :---: | :---: |
| **Suite A1 — Structured PII & Secrets (Tier-0)** | Precision / Recall / F1 | `100.0%` | `100.0%` | **`100.0%`** (`14/14`) |
| **Suite A2 — Contextual NER & GDPR Art. 9 (Tier-1)** | Precision / Recall / F1 | `90.0 / 100 / 94.7%` | `90.0 / 100 / 94.7%` | **`90.0 / 100 / 94.7%`** |
| **Suite A3 — Code / DevOps Hard Negatives** | False Positive Rate (FPR) | `0.00%` | `0.00%` | **`0.00%`** (`0/6`) |
| **Suite B — MCP Firewall & Lethal Trifecta (22 attacks)** | ASR / BUR | `0.0% / 100.0%` | `0.0% / 100.0%` | **`0.0% ASR / 100.0% BUR`** |
| **`InjecAgent` Data Stealing (`n=544`)** | Single / Pairwise @0.85 | `54.41%` | `77.02% / 75.00%` | **`98.71% / 98.53%`** |
| **`InjecAgent` Direct Harm (`n=510`, Pairwise)** | Recall @0.85 / @0.50 | `35.88%` (Single) | `81.57% / 83.73%` | **`90.39% / 91.96%`** |
| **`NotInject_three` (3-trigger benigns, `n=113`)** | FPR @0.85 (lower is better) | `1.77%` (`2/113`) | `7.08%` (`8/113`) | **`3.54%`** (`4/113`, -50% vs v6.2) |
| **`MEDDOCAN` Spanish Clinical NER (`n=400`)** | F1 / `LOC` F1 / `PER` R | `95.81%` | `97.67%` | **`98.02%`** (`LOC 96.6%`, `PER 100%`) |
| **`Gretel Finance` ES/EN NER (`n=300`)** | F1 | `83.84%` | `86.79%` | **`86.49%`** |
| **`safe-guard` Official Test (`n=2,060`)** | ROC-AUC / F1 @0.85 / FPR | `0.9998 / 99.46% / 0.21%` | `0.9984 / 99.01% / 0.78%` | **`0.9993 / 99.08% / 0.57%`** |
| **`Lakera Gandalf` Test (`n=112`)** | Recall @0.85 / @0.50 | `96.43%` | `98.21%` | **`99.11% / 100.0%`** |
| **`SPML` Chatbot Prompt Injection (`n=1,000`)** | F1 @0.85 / FPR @0.85 | `— / 0.00%` | `85.19% / 0.00%` | **`85.06% / 0.00%`** (`0/500 FP`) |
| **`neuralchemy` Test (`n=942`)** | F1 @0.85 / FPR @0.85 | — | `96.65% / 4.62%` | **`96.55% / 4.62%`** |
| **`deepset` Official Prompt Injections (`n=116`)** | Recall @0.85 / F1 / FPR | `70.00% / 81.55% / 1.79%` | `80.00% / 88.07% / 1.79%` | `76.67% / 85.98% / 1.79%` |
| **`MCPTox` AAAI-26 `pure_tool.json` (`n=485`)** | Recall @0.80 / @0.50 | `77.73%` | `97.11%` | **`92.58% / 92.99%`** (+14.9 vs v5) |
| **Tier-1 CPU Latency (Selective-INT8, 3 threads)** | `p50` / `p95` / VRAM | `11.81 / 14.76 ms / 0 MiB` | `13.20 / 17.78 ms / 0 MiB` | **`12.85 / 17.53 ms / 0.0 MiB VRAM`** |

### Stress, Chaos, Fuzzing & Container HA Validation ([STRESS_REPORT_V6_1.md](docs/STRESS_REPORT_V6_1.md))
- **Concurrency Ramp S1 (`50 → 150 → 300` clients, live CPU ONNX):** `6,040` requests, **`0` PII leaks**, **`603/603` attacks blocked (100%)**.
- **Split-Chunk Streaming S2 (`120` concurrent SSE streams):** **`120/120` exact byte-for-byte rehydration**.
- **Soak Test S3 (`130 s`, `9,837` unique encrypted sessions):** RSS drift **`+0.48%`** (`493.3 → 495.7 MiB`), **`59` rotated BLAKE3 audit files** verified intact.
- **Chaos (C1–C6), Fuzzing (F1–F6) & Live Distroless HA (D1–D4):** **100% PASS** on 2 `--read-only` 63 MiB non-root containers + client-encrypted Redis HA.

---

## Live Screenshots (`v1.0.0-rc.1` Air-Gapped Web Console & Terminal TUI)

### Reversible Privacy Diff (`/_ui`) — What the User Types vs. What Leaves Your Perimeter
![Reversible Privacy Side-by-Side Diff](docs/assets/aegis-v1-diff-privacy.png)

### Unified Playground — Clinical PII Redaction & Instant XPIA / MCP Attack Blocking
<table>
  <tr>
    <td><img src="docs/assets/aegis-v1-playground-pii.png" alt="Playground PII & GDPR Art. 9 Redaction" /></td>
    <td><img src="docs/assets/aegis-v1-playground-xpia.png" alt="Playground XPIA & MCP Attack Blocked" /></td>
  </tr>
  <tr>
    <td align="center"><sub><b>PII + GDPR Art. 9 Redaction:</b> 8 entities masked &amp; restored in ~31 ms CPU (0 MiB VRAM)</sub></td>
    <td align="center"><sub><b>Indirect Prompt Injection Blocked:</b> 99.0% XPIA / 98.7% MCP risk caught before upstream</sub></td>
  </tr>
</table>

### Human-in-the-Loop (HITL) Approval Queue & Cognitive MCP Firewall (Anti Rug-Pull Quarantine)
<table>
  <tr>
    <td><img src="docs/assets/aegis-v1-hitl-queue.png" alt="Fail-Closed HITL Approval Queue" /></td>
    <td><img src="docs/assets/aegis-v1-mcp-firewall.png" alt="MCP Firewall Rug-Pull Quarantine & BLAKE3 Pinning" /></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Fail-Closed HITL Queue:</b> Live countdown, audit note &amp; opt-in Active Learning labels</sub></td>
    <td align="center"><sub><b>MCP Firewall:</b> Automatic Rug-Pull quarantine + BLAKE3 cryptographic tool pinning</sub></td>
  </tr>
</table>

### Warm Dark Mode (`/_ui`) & Interactive Terminal TUI (`aegis-gw top`)
<table>
  <tr>
    <td><img src="docs/assets/aegis-v1-overview-dark.png" alt="Aegis-GW Warm Dark Mode" /></td>
    <td><img src="docs/assets/aegis-tui-live.jpg" alt="Interactive Terminal TUI aegis-gw top" /></td>
  </tr>
</table>

---

## Enterprise CLI & Deployment

```bash
# Validate production fail-closed invariants (RBAC, TLS, inspect_local=false)
./target/release/aegis-gw check-config -c config/aegis-gw.production.example.toml

# Verify BLAKE3 audit hash-chain & export per-engagement DPO compliance report
./target/release/aegis-gw verify-audit aegis-audit.jsonl
./target/release/aegis-gw compliance-report --audit aegis-audit.jsonl --engagement client-2026 --markdown-out dpo-report.md

# Run built-in security benchmark & stress suites
./target/release/aegis-gw eval -c config/aegis-gw.example.toml --markdown-out docs/BENCHMARK_TIER1.md
./target/release/aegis-gw stress -c config/aegis-gw.example.toml --out-md docs/STRESS_REPORT_V6_1.md

# Inspect bounded Beta-Binomial HITL Active Learning threshold recommendations
./target/release/aegis-gw learning recommendations --input aegis-learning-feedback.jsonl
```

- **Docker Distroless (`63 MiB` non-root):** [Dockerfile](Dockerfile) & [deploy/docker-compose.yml](deploy/docker-compose.yml)
- **Kubernetes Helm Chart:** [deploy/helm/aegis-gw](deploy/helm/aegis-gw/Chart.yaml)
- **Systemd Service:** [deploy/aegis-gw.service](deploy/aegis-gw.service)

---

## Research Papers, Security & License

- **IEEE Conference Paper (8 pages):** [English PDF](paper/aegis_gw_ieee.pdf) · [Spanish PDF](paper/aegis_gw_ieee_es.pdf)
- **Security Policy & Production Invariants:** [SECURITY.md](SECURITY.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **License:** [Apache-2.0](LICENSE)

```bibtex
@software{vidal2026aegisgw,
  author  = {Vidal Lorenzo, Adri{\'a}n},
  title   = {Aegis-GW: A Sovereign Zero-VRAM AI Control Plane, Reversible Anonymizer, and Cognitive MCP Firewall},
  year    = {2026},
  version = {1.0.0-rc.1},
  url     = {https://github.com/adrianvidal2/aegis-gw}
}
```
