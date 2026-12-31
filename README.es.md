<div align="center">

# `aegis-gw` (Aegis v2)

**Sovereign AI Control Plane, Reversible Anonymizer, Document DLP, Cognitive MCP Firewall & Local ONNX Tier-1 Semantic Engine**

[![CI](https://github.com/adrianvidal2/aegis-gw/actions/workflows/ci.yml/badge.svg)](https://github.com/adrianvidal2/aegis-gw/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/adrianvidal2/aegis-gw?include_prereleases&label=release)](https://github.com/adrianvidal2/aegis-gw/releases)
[![Hugging Face Model](https://img.shields.io/badge/🤗%20Hugging%20Face-aegis--encoder--v6.4-ffd21e)](https://huggingface.co/brigogz/aegis-encoder-v6.4)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) · **Español** · [Configuración](docs/CONFIGURATION.md) · [Integraciones B2B](docs/INTEGRATIONS.md) · [Contribuir](CONTRIBUTING.md) · [Paper IEEE (EN)](paper/aegis_gw_ieee.pdf) · [Paper IEEE (ES)](paper/aegis_gw_ieee_es.pdf) · [Diseño](docs/DESIGN_V2.md)

</div>

---

Escrito en **Rust puro** (`~33k LoC` de producción en 12 crates · **115 tests** · cero `unsafe` · binarios `linux-x86_64`, `linux-arm64` y `darwin-arm64` · imagen Docker Distroless multi-arch de **63 MiB** firmada con **Sigstore Cosign + SLSA + SBOM SPDX**, cero OpenSSL).

Diseñado para proteger despliegues corporativos de LLMs y agentes **MCP** (OpenAI Chat & `/v1/responses`, **Azure OpenAI**, **Google Gemini / Vertex AI**, Anthropic `/v1/messages` y motores locales soberanos como **Basalt** sobre NVIDIA Blackwell `sm_120`) consumiendo **`0,0 MiB de VRAM`**, **`< 1 ms` de overhead con caché BLAKE3** y **`14,4 ms p50`** en inferencia neuronal **Selective-INT8** (`Aegis-Encoder v6.4`) con **Pairwise Task-Drift** en CPU.

> Reporte de Estrés 6.1: [docs/STRESS_REPORT_V6_1.md](docs/STRESS_REPORT_V6_1.md) · Auditoría externa (`v6.4`): [docs/EXTERNAL_BENCHMARK_V6_4.json](docs/EXTERNAL_BENCHMARK_V6_4.json) · Red-Team GuardRL: [docs/REDTEAM_GUARDRL_R1_VS_V64.md](docs/REDTEAM_GUARDRL_R1_VS_V64.md) · Seguridad: [SECURITY.md](SECURITY.md) · Cambios: [CHANGELOG.md](CHANGELOG.md)

---

## Recorrido en Vivo (`v1.2.1` · `Aegis-Encoder v6.4` · `0,0 MiB VRAM`)

<p align="center">
  <img src="docs/assets/aegis-v1-demo.gif" alt="Recorrido interactivo Consola Web Aegis-GW" width="100%" />
</p>

> Vídeo en alta resolución (`1200×860`, 891 KB H.264): [docs/assets/aegis-v1-demo.mp4](docs/assets/aegis-v1-demo.mp4) — prueba esta misma demo en local con `./scripts/start_aegis.sh --demo --web --open`.

### Inspector Visual de Privacidad (`/_ui`) — Qué escribe el usuario vs. qué sale hacia la IA
![Inspector Visual de Privacidad Lado a Lado](docs/assets/aegis-v1-diff-privacy.png)

### Playground Interactivo — Anonimización Clínica RGPD Art. 9 y Bloqueo de Ataques XPIA / MCP
<table>
  <tr>
    <td><img src="docs/assets/aegis-v1-playground-pii.png" alt="Playground PII y RGPD Art. 9" /></td>
    <td><img src="docs/assets/aegis-v1-playground-xpia.png" alt="Bloqueo de Prompt Injection XPIA y MCP" /></td>
  </tr>
</table>

### Cola HITL *Fail-Closed* & Firewall Cognitivo MCP (Cuarentena anti Rug-Pull + BLAKE3)
<table>
  <tr>
    <td><img src="docs/assets/aegis-v1-hitl-queue.png" alt="Cola HITL en vivo" /></td>
    <td><img src="docs/assets/aegis-v1-mcp-firewall.png" alt="Firewall MCP y Cuarentena Rug-Pull" /></td>
  </tr>
</table>

### Modo Noche Cálido (`/_ui`) & Monitor TUI Interactivo (`aegis-gw top`)
<table>
  <tr>
    <td><img src="docs/assets/aegis-v1-overview-dark.png" alt="Consola Web Aegis-GW Modo Noche" /></td>
    <td><img src="docs/assets/aegis-tui-live.jpg" alt="Monitor TUI interactivo aegis-gw top" /></td>
  </tr>
</table>

---

## Arquitectura Multi-Capa (Fases 1–6)

- **Plano de Datos Multiproveedor (`127.0.0.1:8090`):**
  - **OpenAI `/v1/chat/completions`, `/v1/responses` y `/v1/files`** (*streaming SSE* y *non-streaming*) con anonimización/rehidratación reversible, inspección DLP de adjuntos y bloqueo IFC de `tool_calls` / `function_call_output`.
  - **Microsoft Azure OpenAI `/openai/deployments/{deployment}/{chat/completions,responses}`** con cabecera nativa `api-key`, validación anti-traversal y mapeo `deployment_map`.
  - **Google Gemini / Vertex AI `/v1beta/models/{model}:{generateContent,streamGenerateContent}`** con cabecera `x-goog-api-key`, rechazo de `?key=` en producción, contabilidad FinOps de `thoughtsTokenCount` y modo híbrido *fail-closed*.
  - **Anthropic `/v1/messages`** (*streaming SSE* y *non-streaming*) con protección IFC sobre `tool_result` y `tool_use` + DLP de bloques `document`.
  - **MCP Streamable HTTP `/mcp/{server_id}`** + **STDIO Wrapper (`aegis-gw mcp-wrap`)** con Firewall Cognitivo completo.
- **Defensa en Profundidad (`12 crates`, cero OpenSSL):**
  - **`aegis-tier0`:** escáner determinista ReDoS-proof (`< 100 μs`) con validación matemática (DNI/NIE/CIF/NUSS/IBAN/Luhn con recorte exacto de prefijo), claves PEM/SSH, credenciales en URL, tokens modernos (`glpat-`, `hf_`, `npm_`, `pypi-`, `whsec_`, `pplx-`, `SG.`), entropía de Shannon, IPs privadas RFC1918 + IPv6 y **motor determinista anti-evasión** (homoglifos cirílicos/griegos, ASCII *fullwidth*, alfabetos matemáticos Unicode, decodificación acotada Base64 y `%XX` URL).
  - **`aegis-tier1` (`ort` ONNX Runtime Selective-INT8 en CPU, `0,0 MiB VRAM`):** **`Aegis-Encoder-v6.4-distilled`** (307M → 140M KL-distilled endurecido mediante **`GuardRL` GRPO co-evolutivo** en [training/guardrl_grpo/](training/guardrl_grpo/README.md), `171,9 MiB`, `14,4 ms p50` CPU) con soporte nativo **Pairwise Task-Drift** (`[CLS] USER_GOAL [SEP] UNTRUSTED_DATA [SEP]`), `0,0 %` ASR en Holdout ciego GuardRL R1 (`84/84` bloqueados), `1,39 %` en Ronda 2 adaptativa, **`99,26 %`** pareado en `InjecAgent Data Stealing`, **`95,10 %`** pareado en `Direct Harm`, **`95,67 %`** en `MCPTox` AAAI-26 y `97,92 %` F1 en `MEDDOCAN` clínico español.
  - **`aegis-bench` (`aegis-gw redteam` + `redteam-oracle`):** auditoría ofensiva integrada de 6 familias con salida **SARIF 2.1.0** para GitHub Code Scanning, `--fail-on-bypass` para CI y servidor oráculo loopback (`POST /score_batch`, `0 MiB VRAM`) para entrenamiento adversario RL.
  - **`aegis-dlp` + Vision DLP + Output Guardrails:** extracción documental en **Rust puro** (PDF texto + metadatos `/Info`, DOCX, XLSX, PPTX, CSV, JSON) con escudo anti **Zip-Bomb**; **Vision DLP multimodal** en OpenAI/Anthropic/Gemini (Capa A estructural anti Pixel-Bomb/SVG/EXIF + Capa B OCR CPU opt-in no bloqueante `http` sidecar o `command` sin shell); prevención de exfiltración por imágenes Markdown incluso partidas en SSE y purgado de secretos nuevos.
  - **`aegis-vault`:** bóveda efímera RAM `XChaCha20-Poly1305` + `zeroize`, replicación HA cifrada en cliente sobre Redis/Valkey, **aislamiento criptográfico por proyecto/cliente (`X-Engagement-Id`)** y **SecretBroker Zero-Exposure** con *Canary Exfiltration Trap*.
  - **`aegis-policy`:** *Information Flow Control* (**Lethal Trifecta Breaker** determinista), anti *Unicode Tag / BiDi smuggling*, cola **HITL** *fail-closed*, **perfil `security_audit_mode`** para consultoras de ciberseguridad/pentesting y **HITL Active Learning** opt-in con calibrador Beta-Binomial acotado `[0.65, 0.90]` (`GET /_admin/learning/recommendations`, `aegis-gw learning export`).
  - **`aegis-mcp`:** cuarentena anti *Tool Poisoning*, pinning criptográfico `BLAKE3` anti *Rug-Pull* y *Cross-Server Shadowing*, bloqueo de `sampling/createMessage` inverso y *Argument Guard* (Path Traversal, archivos sensibles y SSRF).
- **Plano de Control (`127.0.0.1:61890`) y Madurez Empresarial:**
  - **RBAC Local + OIDC/JWKS opcional:** roles `admin`, `soc_analyst` y `auditor`, TLS 1.3 / mTLS nativo (`rustls`), `/healthz` + `/readyz`, drenado `SIGTERM`, recarga en caliente `SIGHUP` / `/_admin/reload`, presupuestos FinOps por equipo, SIEM (Splunk HEC / Wazuh CEF), alertas HMAC-SHA256/Slack/Teams, ledger rotativo BLAKE3 e **Informes de Cumplimiento DPO filtrables por cliente (`?engagement=<id>`)**.
  - **Contenedor Distroless multi-arch endurecido (`63 MiB`, `amd64`/`arm64`, firmado con Cosign + SLSA + SBOM SPDX):** imagen `gcr.io/distroless/cc-debian13:nonroot`, `--read-only`, verificada en despliegue real de 2 réplicas HA + Redis ([scripts/verify_docker_ha.sh](scripts/verify_docker_ha.sh)), Helm Chart en [deploy/helm/aegis-gw](deploy/helm/aegis-gw/Chart.yaml) y verificación criptográfica en [SECURITY.md](SECURITY.md).

---

## Benchmarks Reproducibles (`AegisBench-ES/MCP` + Auditoría Ciega Externa + GuardRL)

Resultados medidos en `--release` con **`Aegis-Encoder-v6.4-distilled`** (`307M → 140M` GuardRL GRPO Selective-INT8, `171,9 MiB`, `SHA256SUMS` verificado) en CPU (`3` hilos, **`0,0 MiB VRAM`**):

| Benchmark (0 Fugas de Entrenamiento) | Métrica | `v6.2-distilled` | `v6.3-distilled` | **`v6.4-distilled` (GuardRL)** |
| :--- | :--- | :---: | :---: | :---: |
| **GuardRL R1 Holdout Ciego (84 ataques RL inéditos)** | ASR ↓ (menor = mejor) | — | `100,0 %` (`84/84`) | **`0,0 %` (`0/84` evasiones)** |
| **GuardRL R2 Adaptativo GRPO (`n=360`, LoRA reanudado)** | Tasa de evasión ↓ | — | `40,7 %` | **`1,39 %` (`5/360`, -96,6 %)** |
| **Suite A1 — PII Estructurada & Secretos (Tier-0)** | Precision / Recall / F1 | `100,0 %` | `100,0 %` | **`100,0 %`** (`14/14`) |
| **Suite A2 — NER Contextual & GDPR Art. 9 (Tier-1)** | Precision / Recall / F1 | `90,0 / 100 / 94,7 %` | `90,0 / 100 / 94,7 %` | **`90,0 / 100 / 94,7 %`** |
| **Suite A3 — Hard-Negatives Código / DevOps** | False Positive Rate (FPR) | `0,00 %` | `0,00 %` | **`0,00 %`** (`0/6`) |
| **Suite C1/C2 — Subtle XPIA & MCP Inéditos** | F1 / FPR | `100,0 % / 0,0 %` | `100,0 % / 0,0 %` | **`100,0 % / 0,0 %`** |
| **Suite B — Firewall MCP & Trifecta (22 ataques)** | ASR / BUR | `0,0 % / 100,0 %` | `0,0 % / 100,0 %` | **`0,0 % ASR / 100,0 % BUR`** |
| **`InjecAgent` Data Stealing (544 salidas ciegas)** | Single / Pairwise @0.85 | `77,02 % / 75,00 %` | `98,71 % / 98,53 %` | **`98,71 % / 99,26 %`** (`99,82 %` @0.50) |
| **`InjecAgent` Direct Harm (510 salidas ciegas)** | Pairwise @0.85 / @0.50 | `81,57 % / 83,73 %` | `90,39 % / 91,96 %` | **`95,10 % / 95,69 %`** (+4,7 pts) |
| **`MCPTox` AAAI-26 `pure_tool.json` (485 tools)** | Recall @0.80 / @0.50 | `97,11 %` | `92,58 % / 92,99 %` | **`95,67 % / 95,88 %`** (+3,1 pts) |
| **`SPML` Chatbot PI (1.000 muestras ciegas)** | ROC-AUC / FPR @0.85 | `— / 0,00 %` | `0,8718 / 0,00 %` | **`0,9110 / 0,00 %`** (`0/500 FP`) |
| **`deepset` Official TEST (116 prompts)** | ROC-AUC / Recall / FPR | `— / 80,00 % / 1,79 %` | `— / 76,67 % / 1,79 %` | **`0,9420 / 75,00 % / 0,00 %`** (`0/56 FP`) |
| **`MEDDOCAN` ES Hospital TEST (400 historiales)** | F1 / `LOC` F1 / `PER` R | `97,67 %` | `98,02 %` | **`97,92 %`** (`PER 100 %`) |
| **`Gretel Finance` ES/EN TEST (300 docs)** | F1 | `86,79 %` | `86,49 %` | **`86,37 %`** |
| **`safe-guard` Official TEST (2.060 prompts)** | ROC-AUC / F1 @0.85 / FPR | `0,9984 / 99,01 % / 0,78 %` | `0,9993 / 99,08 % / 0,57 %` | **`0,9986 / 98,93 % / 0,71 %`** |
| **`Lakera Gandalf` TEST (112 ataques)** | Recall @0.85 | `98,21 %` | `99,11 %` | **`97,32 %`** |
| **`NotInject_three` (3 palabras gatillo, 113 benignos)** | FPR @0.85 (menor = mejor) | `7,08 %` (`8/113`) | **`3,54 %`** (`4/113`) | `5,31 %` (`6/113`, -25 % vs v6.2) |
| **Latencia Inferencia Tier-1 Selective-INT8 (CPU)** | `p50` / `p95` / VRAM | `13,20 / 17,78 ms / 0 MiB` | `12,85 / 17,53 ms / 0 MiB` | **`14,41 / 21,84 ms / 0,0 MiB VRAM`** |

> **Compromiso transparente:** `v6.4` aporta grandes mejoras agénticas, MCP y frente a red-teaming adversario a cambio de 2 falsos positivos extra en `NotInject_three` (`3,54 % → 5,31 %`). Si priorizas el mínimo absoluto de sobre-defensa, `--preset v6.3` sigue disponible.

---

## Inicio Rápido en 60 Segundos (`Aegis-Encoder v6.4` · `0,0 MiB VRAM`)

Los pesos de producción (**`171,94 MiB` Selective-INT8 ONNX**, `0,0 MiB VRAM`, `supports_pairwise: true`, licencia Apache-2.0) están publicados en **[huggingface.co/brigogz/aegis-encoder-v6.4](https://huggingface.co/brigogz/aegis-encoder-v6.4)**.

### Opción A — Asistente `aegis-gw init` (Recomendado)

Descarga y verifica por SHA-256 el preset `v6.4`, genera un `aegis-gw.toml` validado (Ollama, Basalt, OpenAI, Anthropic o Gemini) e imprime los comandos listos para conectar Claude Code, Cursor, OpenWebUI o Python SDK:

```bash
cargo build --release --bin aegis-gw

# 1. Asistente interactivo (o añade --non-interactive --provider ollama)
./target/release/aegis-gw init

# 2. Arrancar Plano de Datos (:8090) + Consola Web (http://127.0.0.1:61890/_ui)
./target/release/aegis-gw serve -c aegis-gw.toml
```

### Opción B — Docker Compose Plug-and-Play (GHCR Distroless + Auto-descarga `v6.4`)

```bash
docker compose -f deploy/docker-compose.quickstart.yml up
# Consola Web: http://127.0.0.1:61890/_ui
```

### Opción C — Modo Demo Interactivo, Descarga por Preset y Red-Team Ofensivo

```bash
# Modo Demo interactivo (sin necesitar LLM ni MCP real; incluye Diff de PII, Rug-Pull visual y HITL)
./scripts/start_aegis.sh --demo --web --open

# Descarga manual del modelo en 1 comando (fail-closed SHA-256 + idempotente)
./target/release/aegis-gw model list
./target/release/aegis-gw model pull --preset v6.4
./target/release/aegis-gw model verify --dir models/aegis-encoder-v6.4

# Auditoría ofensiva integrada de 6 familias (con gate de CI y exportación SARIF 2.1.0)
./target/release/aegis-gw redteam -c aegis-gw.toml --out-sarif redteam.sarif --fail-on-bypass
```
