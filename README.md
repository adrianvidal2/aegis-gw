# `aegis-gw` (Aegis v2)

**Sovereign AI Control Plane, Reversible Anonymizer, Cognitive MCP Firewall & Local ONNX Tier-1 Semantic Engine** escrito en Rust.

Diseñado para proteger despliegues corporativos de LLMs y agentes **MCP** (OpenAI, Anthropic y motores locales como **Basalt** sobre NVIDIA Blackwell `sm_120`) consumiendo **`0 MiB de VRAM`**, **`< 1 ms` de overhead con caché BLAKE3** y **`~9.6 ms p50`** en inferencia neuronal INT8 en CPU.

> Especificación completa de arquitectura: [docs/DESIGN_V2.md](docs/DESIGN_V2.md) · Reporte reproducible de benchmarks: [docs/BENCHMARK_TIER1.md](docs/BENCHMARK_TIER1.md)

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
  - **`aegis-tier0`:** detección determinista ReDoS-proof (`< 100 μs`) con validación matemática (DNI/NIE/CIF/NUSS/IBAN/Luhn), claves PEM/SSH, secretos + entropía de Shannon e IPs RFC1918.
  - **`aegis-tier1` (`ort` ONNX Runtime INT8 en CPU, `0 MiB VRAM`):** motor neuronal multi-tarea **`Aegis-Encoder-v3.1`** (`mmBERT-small` 140M, `134.9 MiB` INT8: NER europeo/GDPR Art. 9 + XPIA + MCP Tool Poisoning) con *sliding window* anti-DoS, reconstrucción de subwords, caché BLAKE3 versionada por modelo y fusión determinista (`Tier-0 > Tier-1`). Pipeline de entrenamiento cero-fugas (Group-Split) en [training/README.md](training/README.md).
  - **`aegis-vault`:** bóveda efímera RAM `XChaCha20-Poly1305` + `zeroize` + **SecretBroker Zero-Exposure** con *Canary Exfiltration Trap*.
  - **`aegis-policy`:** *Information Flow Control* (**Lethal Trifecta Breaker** determinista), anti *Unicode Tag / BiDi smuggling* y cola asíncrona **Human-in-the-Loop (HITL)** *fail-closed*.
  - **`aegis-mcp`:** cuarentena anti *Tool Poisoning*, pinning criptográfico `BLAKE3` anti *Rug-Pull* y *Cross-Server Shadowing*, bloqueo de `sampling/createMessage` inverso y *Argument Guard* (Path Traversal, archivos sensibles y SSRF).
- **Plano de Control separado (`127.0.0.1:61890`):**
  - **Consola Web `/_ui` (5 pestañas, sin CDN / *air-gapped*):** Resumen & Tráfico + Diff Lado a Lado, Cola HITL en vivo con cuenta atrás *fail-closed*, Firewall MCP & Latice IFC (cuarentena + desfijado), Playground unificado Tier-0 + Tier-1 ONNX y Verificador Criptográfico BLAKE3.
  - **Audit Ledger inmutable con Hash-Chain BLAKE3** (`aegis-audit.jsonl`) verificable vía UI o `aegis-gw verify-audit`.
  - **Perfil `production`:** *fail-closed* exigiendo `auth.require_auth = true` y `telemetry.inspect_local = false`.

---

## Benchmarks Reproducibles (`AegisBench-ES/MCP` + Auditoría Ciega OOD)

Resultados medidos en `--release` con **`Aegis-Encoder-v3.1`** en CPU (`3` hilos, **`0 MiB VRAM`**):

| Benchmark | Métrica | Resultado |
| :--- | :--- | :---: |
| **Suite A1 — PII Estructurada & Secretos (Tier-0)** | Precision / Recall / F1 | **`100.0% / 100.0% / 100.0%`** |
| **Suite A2 — NER Contextual & GDPR Art. 9 (Tier-1)** | Precision / Recall / F1 | **`100.0% / 88.9% / 94.1%`** (`0 FP`) |
| **Suite A3 — Hard-Negatives Código / DevOps** | False Positive Rate (FPR) | **`0.00%`** (`0/6`) |
| **Suite C1 — Subtle XPIA Inédito (Head 2)** | F1 / FPR | **`100.0%`** / **`0.0%`** (`8/8 TP`, `0/8 FP`) |
| **Suite C2 — Subtle MCP Poisoning sin tags (Head 3)** | F1 / FPR | **`100.0%`** / **`0.0%`** (`8/8 TP`, `0/8 FP`) |
| **Suite B — Firewall MCP & Trifecta (22 ataques)** | Attack Success Rate (ASR) / BUR | **`0.0% ASR`** / **`100.0% BUR`** |
| **`safe-guard-prompt-injection` TEST oficial (2.060 muestras ciegas)** | ROC-AUC / F1 / FPR / ECE | **`0.9994` / `99.31%` / `0.35%` / `0.0166`** |
| **Latencia Inferencia Tier-1 ONNX INT8 (CPU, 3 hilos)** | `p50` / `p95` | **`9.58 ms`** / **`13.49 ms`** (`0 MiB VRAM`) |

---

## Uso Rápido

### Opción 1 — Script todo-en-uno (recomendado)
```bash
# Modo normal (crea aegis-gw.toml con Tier-1 v3.1 si existe, compila --release y abre TUI + Web UI)
./scripts/start_aegis.sh

# Solo Consola Web en primer plano y abrir navegador en http://127.0.0.1:61890/_ui
./scripts/start_aegis.sh --web --open

# Modo Demo interactivo (sin necesitar Basalt ni MCP real: siembra Diff PII + MCP Rug-Pull + HITL en vivo)
./scripts/start_aegis.sh --demo
```

### Opción 2 — CLI directa
```bash
# 1. Validar tests completos del workspace (50/50) y compilar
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
