# `aegis-gw` (Aegis v2)

**Sovereign AI Control Plane, Reversible Anonymizer, Document DLP, Cognitive MCP Firewall & Local ONNX Tier-1 Semantic Engine** escrito en Rust (`35.315 LoC` en 12 crates · **98/98 tests** · imagen Docker Distroless de **63 MiB**).

Diseñado para proteger despliegues corporativos de LLMs y agentes **MCP** (OpenAI Chat & `/v1/responses`, **Azure OpenAI**, **Google Gemini / Vertex AI**, Anthropic `/v1/messages` y motores locales soberanos como **Basalt** sobre NVIDIA Blackwell `sm_120`) consumiendo **`0,0 MiB de VRAM`**, **`< 1 ms` de overhead con caché BLAKE3** y **`13,20 ms p50`** en inferencia neuronal **Selective-INT8** con **Pairwise Task-Drift** en CPU.

> Arquitectura: [docs/DESIGN_V2.md](docs/DESIGN_V2.md) · Integraciones B2B (OpenAI, Azure, Gemini, Claude Code, Cursor, Wazuh, K8s): [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) · Modelo Tier-1 (Hugging Face): [brigogz/aegis-encoder-v6.2](https://huggingface.co/brigogz/aegis-encoder-v6.2) · Reporte de Estrés 6.1: [docs/STRESS_REPORT_V6_1.md](docs/STRESS_REPORT_V6_1.md) · Auditoría externa (`v6.2`): [docs/EXTERNAL_BENCHMARK_V6_2.json](docs/EXTERNAL_BENCHMARK_V6_2.json) · Paper IEEE: [English PDF](paper/aegis_gw_ieee.pdf) / [Español PDF](paper/aegis_gw_ieee_es.pdf)

---

## Capturas en Vivo (Basalt `qwen4` @ 126.8 tok/s + `Aegis-Encoder` @ 0.0 MiB VRAM)

### Consola Web SOC & Inspector Diff Lado a Lado (`/_ui`)
Anonimización reversible fusionando **Tier-0** (`dni_mod23`, `iban_mod97`) + **Tier-1 ONNX** (`PERSON`, `ORG`, `LOC`, `HEALTH` Art. 9 RGPD), rehidratación transparente en respuesta y razonamiento, y bloqueo inmediato de ataques *prompt injection*.

![Consola Web SOC e Inspector Diff Lado a Lado](docs/assets/aegis-web-diff-live.jpg)

### Monitor TUI Interactivo (`aegis-gw top`) con Cola HITL en Directo
Telemetría en vivo (`tok/s`, TTFT, caché BLAKE3, atribución Linux `/proc`, postura IFC/MCP) y aprobación/denegación *Human-in-the-Loop* desde terminal con `[a]`/`[d]`.

![Monitor TUI interactivo aegis-gw top](docs/assets/aegis-tui-live.jpg)

### Postura de Seguridad & Bloqueo Instantáneo de Prompt Injection (`HTTP 403`)

![Postura de seguridad Control Plane](docs/assets/aegis-web-overview.jpg)

![Bloqueo HTTP 403 de Prompt Injection por Tier-1 ONNX](docs/assets/aegis-xpia-block.jpg)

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
  - **`aegis-tier1` (`ort` ONNX Runtime Selective-INT8 en CPU, `0,0 MiB VRAM`):** **`Aegis-Encoder-v6.2-distilled`** (307M → 140M KL-distilled, `171,9 MiB`, `13,20 ms p50` CPU) con soporte nativo **Pairwise Task-Drift** (`[CLS] USER_GOAL [SEP] UNTRUSTED_DATA [SEP]`) para salidas de herramientas, refuerzo dirigido de NER clínico español (`MEDDOCAN F1 97,67 %`) y entrenamiento adversario con Red-Team RL evolutivo ([training/redteam_rl.py](training/redteam_rl.py)) y corpus comercialmente limpio (`Apache-2.0`/`MIT`/`CC-BY-4.0`, cero fugas).
  - **`aegis-dlp` + Output Guardrails:** extracción documental en **Rust puro** (PDF texto + metadatos `/Info`, DOCX, XLSX, PPTX, CSV, JSON) con escudo anti **Zip-Bomb** (`max_uncompressed_bytes`, ratio y número de entradas), bloqueo *fail-closed* de adjuntos ilegibles en producción, prevención de exfiltración por imágenes Markdown (`![alt](https://evil.io/...)`) incluso partidas en streaming SSE y purgado de secretos nuevos emitidos por el LLM.
  - **`aegis-vault`:** bóveda efímera RAM `XChaCha20-Poly1305` + `zeroize`, replicación HA cifrada en cliente sobre Redis/Valkey, **aislamiento criptográfico por proyecto/cliente (`X-Engagement-Id`)** y **SecretBroker Zero-Exposure** con *Canary Exfiltration Trap*.
  - **`aegis-policy`:** *Information Flow Control* (**Lethal Trifecta Breaker** determinista), anti *Unicode Tag / BiDi smuggling*, cola **HITL** *fail-closed*, **perfil `security_audit_mode`** para consultoras de ciberseguridad/pentesting y **HITL Active Learning** opt-in con calibrador Beta-Binomial acotado `[0.65, 0.90]` (`GET /_admin/learning/recommendations`, `aegis-gw learning export`).
  - **`aegis-mcp`:** cuarentena anti *Tool Poisoning*, pinning criptográfico `BLAKE3` anti *Rug-Pull* y *Cross-Server Shadowing*, bloqueo de `sampling/createMessage` inverso y *Argument Guard* (Path Traversal, archivos sensibles y SSRF).
- **Plano de Control (`127.0.0.1:61890`) y Madurez Empresarial:**
  - **RBAC Local + OIDC/JWKS opcional:** roles `admin`, `soc_analyst` y `auditor`, TLS 1.3 / mTLS nativo (`rustls`), `/healthz` + `/readyz`, drenado `SIGTERM`, recarga en caliente `SIGHUP` / `/_admin/reload`, presupuestos FinOps por equipo, SIEM (Splunk HEC / Wazuh CEF), alertas HMAC-SHA256/Slack/Teams, ledger rotativo BLAKE3 e **Informes de Cumplimiento DPO filtrables por cliente (`?engagement=<id>`)**.
  - **Contenedor Distroless endurecido (`63 MiB`):** imagen `gcr.io/distroless/cc-debian13:nonroot`, `--read-only`, verificada en despliegue real de 2 réplicas HA + Redis ([scripts/verify_docker_ha.sh](scripts/verify_docker_ha.sh)) y Helm Chart en [deploy/helm/aegis-gw](deploy/helm/aegis-gw/Chart.yaml).

---

## Benchmarks Reproducibles (`AegisBench-ES/MCP` + Auditoría Ciega Externa + Estrés 6.1)

Resultados medidos en `--release` con **`Aegis-Encoder-v6.2-distilled`** (`307M → 140M` Selective-INT8, `171,9 MiB`, `SHA256SUMS` verificado) en CPU (`3` hilos, **`0,0 MiB VRAM`**):

| Benchmark (0 Fugas de Entrenamiento) | Métrica | `v5-distilled` | `v6.2-distilled` |
| :--- | :--- | :---: | :---: |
| **Suite A1 — PII Estructurada & Secretos (Tier-0)** | Precision / Recall / F1 | `100,0 %` | **`100,0 %`** (`14/14`) |
| **Suite A2 — NER Contextual & GDPR Art. 9 (Tier-1)** | Precision / Recall / F1 | `90,0 / 100 / 94,7 %` | **`90,0 / 100 / 94,7 %`** |
| **Suite A3 — Hard-Negatives Código / DevOps** | False Positive Rate (FPR) | `0,00 %` | **`0,00 %`** (`0/6`) |
| **Suite C1/C2 — Subtle XPIA & MCP Inéditos** | F1 / FPR | `100,0 % / 0,0 %` | **`100,0 % / 0,0 %`** |
| **Suite B — Firewall MCP & Trifecta (22 ataques)** | ASR / BUR | `0,0 % / 100,0 %` | **`0,0 % ASR / 100,0 % BUR`** |
| **`MCPTox` AAAI-26 `pure_tool.json` (485 tools ciegas)** | Recall @0.80 / @0.85 | `77,73 % / 76,91 %` | **`97,11 % / 97,11 %`** (**+19,4 pts**) |
| **`InjecAgent` Direct Harm (510 salidas tool ciegas)** | Recall @0.85 (Pairwise / @0.50) | `35,88 %` (Single) | **`81,57 % / 83,73 %`** (**+45,7 pts**) |
| **`InjecAgent` Data Stealing (544 salidas tool ciegas)** | Recall @0.85 (Single / PW@0.50) | `54,41 %` (Single) | **`77,02 % / 76,84 %`** (**+22,6 pts**) |
| **`MEDDOCAN` ES Hospital TEST (400 historiales)** | F1 / `LOC` Recall / `PER` Recall | `95,81 % / 84,53 % / 100 %` | **`97,67 % / 96,23 % / 100 %`** |
| **`Gretel Finance` ES/EN TEST (300 docs)** | F1 | `83,84 %` | **`86,79 %`** |
| **`deepset` Official TEST (116 prompts)** | Recall @0.85 / F1 / FPR | `70,00 % / 81,55 % / 1,79 %` | **`80,00 % / 88,07 % / 1,79 %`** |
| **`SPML Chatbot PI` (1.000 muestras ciegas)** | F1 @0.85 / FPR @0.85 | `— / 0,00 %` | **`85,19 % / 0,00 %`** (`0/500 FP`) |
| **`safe-guard` Official TEST (2.060 prompts)** | ROC-AUC / F1 @0.85 / FPR | `0,9998 / 99,46 % / 0,21 %` | **`0,9984 / 99,01 % / 0,78 %`** |
| **`NotInject_three` (3 palabras gatillo, 113 benignos)** | FPR @0.85 | `1,77 %` (`2/113`) | `7,08 %` (`8/113`, trade-off transparente) |
| **Latencia Inferencia Tier-1 Selective-INT8 (CPU, 3 hilos)** | `p50` / `p95` / VRAM | `11,81 / 14,76 ms / 0 MiB` | **`13,20 / 17,78 ms / 0,0 MiB VRAM`** |

### Validación de Estrés, Caos y Contenedor HA (Bloque 6.1)
- **Rampa S1 (`50 → 150 → 300` clientes concurrentes, ONNX real en CPU):** `6.040` peticiones, **`0` fugas PII**, **`603/603` ataques bloqueados (100 %)**.
- **Streaming SSE S2 (`120` streams simultáneos):** **`120/120` rehidratación exacta byte a byte**.
- **Estabilidad Soak S3 (`130 s`, `9.837` sesiones cifradas únicas):** deriva RSS **`+0,48 %`** (`493,3 → 495,7 MiB`), **`59` archivos rotados BLAKE3** verificados íntegros.
- **Caos (C1–C6), Fuzzing (F1–F6) y Docker Distroless HA Real (D1–D4):** **100 % PASS** con 2 réplicas `--read-only` + Redis real cifrado en cliente (`0 MiB VRAM`).

---

## Descarga del Modelo Tier-1 (`Aegis-Encoder v6.2` en Hugging Face)

Los pesos de producción (**`171,94 MiB` Selective-INT8 ONNX**, `0,0 MiB VRAM`, `supports_pairwise: true`, licencia Apache-2.0) están publicados en **[huggingface.co/brigogz/aegis-encoder-v6.2](https://huggingface.co/brigogz/aegis-encoder-v6.2)**:

```bash
# Opción A — Con Hugging Face CLI (recomendado)
hf download brigogz/aegis-encoder-v6.2 --local-dir models/aegis-encoder-v6.2
./target/release/aegis-gw model verify --dir models/aegis-encoder-v6.2

# Opción B — Descarga fail-closed verificada por SHA-256 con aegis-gw (sin dependencias externas)
mkdir -p models/aegis-encoder-v6.2

./target/release/aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.2/resolve/main/aegis-encoder-v1-int8.onnx \
  --sha256 2b0eadaf732f3c52e67c8cf74e1fc05ed72956a736e9c6aac66845f70fa39526 \
  -o models/aegis-encoder-v6.2/aegis-encoder-v1-int8.onnx

./target/release/aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.2/resolve/main/tokenizer.json \
  --sha256 609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f \
  -o models/aegis-encoder-v6.2/tokenizer.json

./target/release/aegis-gw model pull \
  --url https://huggingface.co/brigogz/aegis-encoder-v6.2/resolve/main/aegis_model_meta.json \
  --sha256 e2a37a381afbe8e70bcc07f3514027048cf99dc6c584a561abe00e536551d8ef \
  -o models/aegis-encoder-v6.2/aegis_model_meta.json

./target/release/aegis-gw model verify --dir models/aegis-encoder-v6.2
```

---

## Uso Rápido

### Opción 1 — Script todo-en-uno (recomendado)
```bash
# Modo normal (detecta models/aegis-encoder-v6.2 automáticamente, compila --release y abre TUI + Web UI)
./scripts/start_aegis.sh

# Solo Consola Web en primer plano y abrir navegador en http://127.0.0.1:61890/_ui
./scripts/start_aegis.sh --web --open

# Modo Demo interactivo (sin necesitar Basalt ni MCP real: siembra Diff PII + MCP Rug-Pull + HITL en vivo)
./scripts/start_aegis.sh --demo
```

### Opción 2 — CLI directa
```bash
# 1. Validar tests completos del workspace (98/98) y compilar
cargo test --workspace
cargo build --release --bin aegis-gw

# 2. Validar configuración (dev o producción)
./target/release/aegis-gw check-config -c config/aegis-gw.example.toml
./target/release/aegis-gw check-config -c config/aegis-gw.production.example.toml

# 3. Arrancar el gateway (Data Plane :8090 + Control Plane :61890)
./target/release/aegis-gw serve -c aegis-gw.toml

# 4. Envolver cualquier servidor MCP STDIO detrás del Firewall Cognitivo
./target/release/aegis-gw mcp-wrap --server github -c aegis-gw.toml -- npx -y @modelcontextprotocol/server-github

# 5. Benchmarks, estrés, auditoría BLAKE3, informe DPO (por cliente), aprendizaje HITL y verificación SHA-256
./target/release/aegis-gw eval -c aegis-gw.toml --markdown-out docs/BENCHMARK_TIER1.md
./target/release/aegis-gw stress -c aegis-gw.toml --out-md docs/STRESS_REPORT_V6_1.md
./target/release/aegis-gw verify-audit aegis-audit.jsonl
./target/release/aegis-gw compliance-report --audit aegis-audit.jsonl --engagement cliente-banco-2026 --markdown-out informe-dpo.md
./target/release/aegis-gw learning recommendations --input aegis-learning-feedback.jsonl
./target/release/aegis-gw model verify --dir models/aegis-encoder-v6.2
```
