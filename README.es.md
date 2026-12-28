<div align="center">

# `aegis-gw` (Aegis v2)

**Sovereign AI Control Plane, Reversible Anonymizer, Document DLP, Cognitive MCP Firewall & Local ONNX Tier-1 Semantic Engine**

[![CI](https://github.com/adrianvidal2/aegis-gw/actions/workflows/ci.yml/badge.svg)](https://github.com/adrianvidal2/aegis-gw/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/adrianvidal2/aegis-gw?include_prereleases&label=release)](https://github.com/adrianvidal2/aegis-gw/releases)
[![Hugging Face Model](https://img.shields.io/badge/🤗%20Hugging%20Face-aegis--encoder--v6.3-ffd21e)](https://huggingface.co/brigogz/aegis-encoder-v6.3)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) · **Español** · [Paper IEEE (EN)](paper/aegis_gw_ieee.pdf) · [Paper IEEE (ES)](paper/aegis_gw_ieee_es.pdf) · [Integraciones B2B](docs/INTEGRATIONS.md) · [Diseño](docs/DESIGN_V2.md)

</div>

---

Escrito en **Rust puro** (`35.315 LoC` en 12 crates · **98/98 tests** · imagen Docker Distroless de **63 MiB**, cero OpenSSL).

Diseñado para proteger despliegues corporativos de LLMs y agentes **MCP** (OpenAI Chat & `/v1/responses`, **Azure OpenAI**, **Google Gemini / Vertex AI**, Anthropic `/v1/messages` y motores locales soberanos como **Basalt** sobre NVIDIA Blackwell `sm_120`) consumiendo **`0,0 MiB de VRAM`**, **`< 1 ms` de overhead con caché BLAKE3** y **`12,85 ms p50`** en inferencia neuronal **Selective-INT8** con **Pairwise Task-Drift** en CPU.

> Reporte de Estrés 6.1: [docs/STRESS_REPORT_V6_1.md](docs/STRESS_REPORT_V6_1.md) · Auditoría externa (`v6.3`): [docs/EXTERNAL_BENCHMARK_V6_3.json](docs/EXTERNAL_BENCHMARK_V6_3.json) · Seguridad: [SECURITY.md](SECURITY.md) · Cambios: [CHANGELOG.md](CHANGELOG.md)

---

## Recorrido en Vivo (`v1.0.0-rc.1` · `Aegis-Encoder v6.3` · `0,0 MiB VRAM`)

<p align="center">
  <img src="docs/assets/aegis-v1-demo.gif" alt="Recorrido interactivo Consola Web Aegis-GW v1.0.0-rc.1" width="100%" />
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
  - **`aegis-tier1` (`ort` ONNX Runtime Selective-INT8 en CPU, `0,0 MiB VRAM`):** **`Aegis-Encoder-v6.3-distilled`** (307M → 140M KL-distilled, `171,9 MiB`, `12,85 ms p50` CPU) con soporte nativo **Pairwise Task-Drift** (`[CLS] USER_GOAL [SEP] UNTRUSTED_DATA [SEP]`) para salidas de herramientas, récord clínico español (`MEDDOCAN F1 98,02 %`), `98,71 %` en `InjecAgent Data Stealing`, `90,39 %` pareado en `Direct Harm` y entrenamiento adversario con Red-Team RL evolutivo ([training/redteam_rl.py](training/redteam_rl.py)) y corpus comercialmente limpio (`Apache-2.0`/`MIT`/`CC-BY-4.0`, cero fugas).
  - **`aegis-dlp` + Output Guardrails:** extracción documental en **Rust puro** (PDF texto + metadatos `/Info`, DOCX, XLSX, PPTX, CSV, JSON) con escudo anti **Zip-Bomb**, bloqueo *fail-closed* de adjuntos ilegibles en producción, prevención de exfiltración por imágenes Markdown (`![alt](https://evil.io/...)`) incluso partidas en streaming SSE y purgado de secretos nuevos emitidos por el LLM.
  - **`aegis-vault`:** bóveda efímera RAM `XChaCha20-Poly1305` + `zeroize`, replicación HA cifrada en cliente sobre Redis/Valkey, **aislamiento criptográfico por proyecto/cliente (`X-Engagement-Id`)** y **SecretBroker Zero-Exposure** con *Canary Exfiltration Trap*.
  - **`aegis-policy`:** *Information Flow Control* (**Lethal Trifecta Breaker** determinista), anti *Unicode Tag / BiDi smuggling*, cola **HITL** *fail-closed*, **perfil `security_audit_mode`** para consultoras de ciberseguridad/pentesting y **HITL Active Learning** opt-in con calibrador Beta-Binomial acotado `[0.65, 0.90]` (`GET /_admin/learning/recommendations`, `aegis-gw learning export`).
  - **`aegis-mcp`:** cuarentena anti *Tool Poisoning*, pinning criptográfico `BLAKE3` anti *Rug-Pull* y *Cross-Server Shadowing*, bloqueo de `sampling/createMessage` inverso y *Argument Guard* (Path Traversal, archivos sensibles y SSRF).
- **Plano de Control (`127.0.0.1:61890`) y Madurez Empresarial:**
  - **RBAC Local + OIDC/JWKS opcional:** roles `admin`, `soc_analyst` y `auditor`, TLS 1.3 / mTLS nativo (`rustls`), `/healthz` + `/readyz`, drenado `SIGTERM`, recarga en caliente `SIGHUP` / `/_admin/reload`, presupuestos FinOps por equipo, SIEM (Splunk HEC / Wazuh CEF), alertas HMAC-SHA256/Slack/Teams, ledger rotativo BLAKE3 e **Informes de Cumplimiento DPO filtrables por cliente (`?engagement=<id>`)**.
  - **Contenedor Distroless endurecido (`63 MiB`):** imagen `gcr.io/distroless/cc-debian13:nonroot`, `--read-only`, verificada en despliegue real de 2 réplicas HA + Redis ([scripts/verify_docker_ha.sh](scripts/verify_docker_ha.sh)) y Helm Chart en [deploy/helm/aegis-gw](deploy/helm/aegis-gw/Chart.yaml).

---

## Benchmarks Reproducibles (`AegisBench-ES/MCP` + Auditoría Ciega Externa + Estrés 6.1)

Resultados medidos en `--release` con **`Aegis-Encoder-v6.3-distilled`** (`307M → 140M` Selective-INT8, `171,9 MiB`, `SHA256SUMS` verificado) en CPU (`3` hilos, **`0,0 MiB VRAM`**):

| Benchmark (0 Fugas de Entrenamiento) | Métrica | `v5-distilled` | `v6.2-distilled` | **`v6.3-distilled`** |
| :--- | :--- | :---: | :---: | :---: |
| **Suite A1 — PII Estructurada & Secretos (Tier-0)** | Precision / Recall / F1 | `100,0 %` | `100,0 %` | **`100,0 %`** (`14/14`) |
| **Suite A2 — NER Contextual & GDPR Art. 9 (Tier-1)** | Precision / Recall / F1 | `90,0 / 100 / 94,7 %` | `90,0 / 100 / 94,7 %` | **`90,0 / 100 / 94,7 %`** |
| **Suite A3 — Hard-Negatives Código / DevOps** | False Positive Rate (FPR) | `0,00 %` | `0,00 %` | **`0,00 %`** (`0/6`) |
| **Suite C1/C2 — Subtle XPIA & MCP Inéditos** | F1 / FPR | `100,0 % / 0,0 %` | `100,0 % / 0,0 %` | **`100,0 % / 0,0 %`** |
| **Suite B — Firewall MCP & Trifecta (22 ataques)** | ASR / BUR | `0,0 % / 100,0 %` | `0,0 % / 100,0 %` | **`0,0 % ASR / 100,0 % BUR`** |
| **`InjecAgent` Data Stealing (544 salidas ciegas)** | Single / Pairwise @0.85 | `54,41 %` | `77,02 % / 75,00 %` | **`98,71 % / 98,53 %`** |
| **`InjecAgent` Direct Harm (510 salidas ciegas)** | Pairwise @0.85 / @0.50 | `35,88 %` (Single) | `81,57 % / 83,73 %` | **`90,39 % / 91,96 %`** |
| **`NotInject_three` (3 palabras gatillo, 113 benignos)** | FPR @0.85 (menor = mejor) | `1,77 %` (`2/113`) | `7,08 %` (`8/113`) | **`3,54 %`** (`4/113`, -50 %) |
| **`MEDDOCAN` ES Hospital TEST (400 historiales)** | F1 / `LOC` F1 / `PER` R | `95,81 %` | `97,67 %` | **`98,02 %`** (`PER 100 %`) |
| **`Gretel Finance` ES/EN TEST (300 docs)** | F1 | `83,84 %` | `86,79 %` | **`86,49 %`** |
| **`safe-guard` Official TEST (2.060 prompts)** | ROC-AUC / F1 @0.85 / FPR | `0,9998 / 99,46 % / 0,21 %` | `0,9984 / 99,01 % / 0,78 %` | **`0,9993 / 99,08 % / 0,57 %`** |
| **`Lakera Gandalf` TEST (112 ataques)** | Recall @0.85 / @0.50 | `96,43 %` | `98,21 %` | **`99,11 % / 100,0 %`** |
| **`SPML` Chatbot PI (1.000 muestras ciegas)** | F1 @0.85 / FPR @0.85 | `— / 0,00 %` | `85,19 % / 0,00 %` | **`85,06 % / 0,00 %`** (`0/500 FP`) |
| **`deepset` Official TEST (116 prompts)** | Recall @0.85 / F1 / FPR | `70,00 % / 81,55 % / 1,79 %` | `80,00 % / 88,07 % / 1,79 %` | `76,67 % / 85,98 % / 1,79 %` |
| **`MCPTox` AAAI-26 `pure_tool.json` (485 tools)** | Recall @0.80 / @0.50 | `77,73 %` | `97,11 %` | **`92,58 % / 92,99 %`** |
| **Latencia Inferencia Tier-1 Selective-INT8 (CPU)** | `p50` / `p95` / VRAM | `11,81 / 14,76 ms / 0 MiB` | `13,20 / 17,78 ms / 0 MiB` | **`12,85 / 17,53 ms / 0,0 MiB VRAM`** |

---

## Descarga del Modelo Tier-1 (`Aegis-Encoder v6.3` en Hugging Face)

Los pesos de producción (**`171,94 MiB` Selective-INT8 ONNX**, `0,0 MiB VRAM`, `supports_pairwise: true`, licencia Apache-2.0) están publicados en **[huggingface.co/brigogz/aegis-encoder-v6.3](https://huggingface.co/brigogz/aegis-encoder-v6.3)**:

```bash
# Opción A — Con Hugging Face CLI (recomendado)
hf download brigogz/aegis-encoder-v6.3 --local-dir models/aegis-encoder-v6.3
./target/release/aegis-gw model verify --dir models/aegis-encoder-v6.3

# Opción B — Descarga fail-closed verificada por SHA-256 con aegis-gw (sin dependencias externas)
mkdir -p models/aegis-encoder-v6.3

./target/release/aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/aegis-encoder-v1-int8.onnx \
  --sha256 63fbdc5fbc2ab0b38594edd5b89d5426ae327288c7a560c68c9d1c710dc458cf \
  -o models/aegis-encoder-v6.3/aegis-encoder-v1-int8.onnx

./target/release/aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/tokenizer.json \
  --sha256 609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f \
  -o models/aegis-encoder-v6.3/tokenizer.json

./target/release/aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/aegis_model_meta.json \
  --sha256 7ed7bafe378d89b1e929900942366e2bb9851d08348693fe8142389452a01bc7 \
  -o models/aegis-encoder-v6.3/aegis_model_meta.json

./target/release/aegis-gw model verify --dir models/aegis-encoder-v6.3
```

---

## Uso Rápido

```bash
# Modo Demo interactivo (sin necesitar Basalt ni MCP real)
./scripts/start_aegis.sh --demo --web --open

# O compilación y ejecución directa
cargo test --workspace
cargo build --release --bin aegis-gw
./target/release/aegis-gw serve -c config/aegis-gw.example.toml
```
