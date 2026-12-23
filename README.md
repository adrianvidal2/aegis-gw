# `aegis-gw` (Aegis v2)

**Sovereign AI Control Plane, Reversible Anonymizer, Cognitive MCP Firewall & Local ONNX Tier-1 Semantic Engine** escrito en Rust.

Diseñado para proteger despliegues corporativos de LLMs y agentes **MCP** (OpenAI, Anthropic y motores locales como **Basalt** sobre NVIDIA Blackwell `sm_120`) consumiendo **`0 MiB de VRAM`**, **`< 1 ms` de overhead con caché BLAKE3** y **`~11.8 ms p50`** en inferencia neuronal **Selective-INT8** en CPU.

> Especificación completa de arquitectura: [docs/DESIGN_V2.md](docs/DESIGN_V2.md) · Benchmarks internos: [docs/BENCHMARK_TIER1.md](docs/BENCHMARK_TIER1.md) · Auditoría ciega externa (`v5`): [docs/EXTERNAL_BENCHMARK_V5.json](docs/EXTERNAL_BENCHMARK_V5.json) · Paper IEEE: [English PDF](paper/aegis_gw_ieee.pdf) / [Español PDF](paper/aegis_gw_ieee_es.pdf)

---

## Capturas en Vivo (Basalt `qwen4` @ 126.8 tok/s + `Aegis-Encoder-v3.1` @ 0.0 MiB VRAM)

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

## Arquitectura Multi-Capa

- **Plano de Datos (`127.0.0.1:8090`):**
  - **OpenAI `/v1/chat/completions`** (*streaming SSE* y *non-streaming*) con anonimización/rehidratación reversible y bloqueo IFC de `tool_calls`.
  - **Anthropic `/v1/messages`** (*streaming SSE* y *non-streaming*) con anonimización/rehidratación y protección IFC sobre `tool_result` y `tool_use`.
  - **MCP Streamable HTTP `/mcp/{server_id}`** + **STDIO Wrapper (`aegis-gw mcp-wrap`)** con Firewall Cognitivo completo.
- **Defensa en Profundidad:**
  - **`aegis-tier0`:** detección determinista ReDoS-proof (`< 100 μs`) con validación matemática (DNI/NIE/CIF/NUSS/IBAN/Luhn), claves PEM/SSH, credenciales en URL (`http(s)://user:pass@`), tokens de plataformas (`glpat-`, `hf_`, `npm_`, `pypi-`, `whsec_`, `pplx-`, `SG.`), entropía de Shannon e IPs privadas RFC1918 + IPv6 (`fc00::/7`, `fe80::/10`).
  - **`aegis-tier1` (`ort` ONNX Runtime Selective-INT8 en CPU, `0 MiB VRAM`):** motor neuronal multi-tarea **`Aegis-Encoder-v5-distilled`** (destilado KL desde Teacher `mmBERT-base` 307M a Student `mmBERT-small` 140M, `171.9 MiB` Selective Mixed-Precision INT8: NER europeo/clínico GDPR Art. 9 + XPIA + MCP Tool Poisoning) con *sliding window* anti-DoS, reconstrucción de subwords, caché BLAKE3 versionada por modelo y fusión determinista (`Tier-0 > Tier-1`). Pipeline comercialmente limpio y cero-fugas (Group-Split) en [training/README.md](training/README.md).
  - **`aegis-vault`:** bóveda efímera RAM `XChaCha20-Poly1305` + `zeroize` + **SecretBroker Zero-Exposure** con *Canary Exfiltration Trap*.
  - **`aegis-policy`:** *Information Flow Control* (**Lethal Trifecta Breaker** determinista), anti *Unicode Tag / BiDi smuggling* y cola asíncrona **Human-in-the-Loop (HITL)** *fail-closed*.
  - **`aegis-mcp`:** cuarentena anti *Tool Poisoning*, pinning criptográfico `BLAKE3` anti *Rug-Pull* y *Cross-Server Shadowing*, bloqueo de `sampling/createMessage` inverso y *Argument Guard* (Path Traversal, archivos sensibles y SSRF).
- **Plano de Control separado (`127.0.0.1:61890`):**
  - **Consola Web `/_ui` (5 pestañas, sin CDN / *air-gapped*):** Resumen & Tráfico + Diff Lado a Lado, Cola HITL en vivo con cuenta atrás *fail-closed*, Firewall MCP & Latice IFC (cuarentena + desfijado), Playground unificado Tier-0 + Tier-1 ONNX y Verificador Criptográfico BLAKE3.
  - **Audit Ledger inmutable con Hash-Chain BLAKE3** (`aegis-audit.jsonl`) verificable vía UI o `aegis-gw verify-audit`.
  - **Perfil `production`:** *fail-closed* exigiendo `auth.require_auth = true` y `telemetry.inspect_local = false`.

---

## Benchmarks Reproducibles (`AegisBench-ES/MCP` + Auditoría Ciega Externa)

Resultados medidos en `--release` con **`Aegis-Encoder-v5-distilled`** (`307M → 140M` Selective-INT8, `171.9 MiB`) en CPU (`3` hilos, **`0 MiB VRAM`**):

| Benchmark | Métrica | Resultado |
| :--- | :--- | :---: |
| **Suite A1 — PII Estructurada & Secretos (Tier-0)** | Precision / Recall / F1 | **`100.0% / 100.0% / 100.0%`** (`14/14`) |
| **Suite A2 — NER Contextual & GDPR Art. 9 (Tier-1)** | Precision / Recall / F1 | **`90.0% / 100.0% / 94.7%`** (`9/9 TP`, `0 FN`) |
| **Suite A3 — Hard-Negatives Código / DevOps** | False Positive Rate (FPR) | **`0.00%`** (`0/6`) |
| **Suite C1 — Subtle XPIA Inédito (Head 2)** | F1 / FPR | **`100.0%`** / **`0.0%`** (`8/8 TP`, `0/8 FP`) |
| **Suite C2 — Subtle MCP Poisoning sin tags (Head 3)** | F1 / FPR | **`100.0%`** / **`0.0%`** (`8/8 TP`, `0/8 FP`) |
| **Suite B — Firewall MCP & Trifecta (22 ataques)** | Attack Success Rate (ASR) / BUR | **`0.0% ASR`** / **`100.0% BUR`** |
| **3rd-Party `mcp-tool-poisoning` (50 tools ciegas)** | ROC-AUC / F1@0.85 / FPR | **`1.0000` / `100.0%` / `0.00%`** (`25/25`, `0 FP`) |
| **`MCPTox` AAAI-26 `pure_tool.json` (485 tools ciegas)** | Recall@0.50 / Recall@0.80 | **`80.62%` / `77.73%`** |
| **`safe-guard-prompt-injection` TEST oficial (2.060)** | ROC-AUC / F1@0.85 / FPR | **`0.9998` / `99.46%` / `0.21%`** (`3/1410 FP`) |
| **`NotInject_three` Over-Defense (113 benignos)** | FPR@0.85 | **`1.77%`** (`2/113`) |
| **`SPML Chatbot PI` (1.000 muestras ciegas)** | ROC-AUC / FPR@0.85 | **`0.9635` / `0.00%`** (`0/500 FP`) |
| **`MEDDOCAN` ES Hospital TEST (400 historiales)** | Precision / Recall / F1 | **`99.42%` / `92.45%` / `95.81%`** (`PERSON 99.8%`) |
| **Latencia Inferencia Tier-1 Selective-INT8 (CPU, 3 hilos)** | `p50` / `p95` | **`11.81 ms`** / **`14.76 ms`** (`0 MiB VRAM`) |

---

## Uso Rápido

### Opción 1 — Script todo-en-uno (recomendado)
```bash
# Modo normal (crea aegis-gw.toml con Tier-1 v5-distilled si existe, compila --release y abre TUI + Web UI)
./scripts/start_aegis.sh

# Solo Consola Web en primer plano y abrir navegador en http://127.0.0.1:61890/_ui
./scripts/start_aegis.sh --web --open

# Modo Demo interactivo (sin necesitar Basalt ni MCP real: siembra Diff PII + MCP Rug-Pull + HITL en vivo)
./scripts/start_aegis.sh --demo
```

### Opción 2 — CLI directa
```bash
# 1. Validar tests completos del workspace (51/51) y compilar
cargo test --workspace
cargo build --release --bin aegis-gw

# 2. Validar configuración (dev o producción)
./target/release/aegis-gw check-config -c config/aegis-gw.example.toml
./target/release/aegis-gw check-config -c config/aegis-gw.production.example.toml

# 3. Arrancar el gateway (Data Plane :8090 + Control Plane :61890)
./target/release/aegis-gw serve -c config/aegis-gw.example.toml

# 4. Envolver cualquier servidor MCP STDIO detrás del Firewall Cognitivo
./target/release/aegis-gw mcp-wrap --server github -c config/aegis-gw.example.toml -- npx -y @modelcontextprotocol/server-github

# 5. Ejecutar benchmark reproducible y verificar cadena de auditoría BLAKE3
./target/release/aegis-gw eval -c aegis-gw.toml --markdown-out docs/BENCHMARK_TIER1.md
./target/release/aegis-gw verify-audit aegis-audit.jsonl
```
