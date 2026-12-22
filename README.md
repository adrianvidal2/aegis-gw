# `aegis-gw` (Aegis v2)

**Sovereign AI Control Plane, Reversible Anonymizer, Cognitive MCP Firewall & Local ONNX Tier-1 Engine** escrito en Rust para convivir con motores de inferencia locales de alto rendimiento (como **Basalt** en NVIDIA Blackwell `sm_120`) con **0 MiB de VRAM** y **< 1 ms de overhead en Tier-0**.

Ver especificación completa en [docs/DESIGN_V2.md](docs/DESIGN_V2.md).

## Arquitectura Implementada (Fases 1, 2 y 3)

- **Plano de Datos (`127.0.0.1:8090`):**
  - **OpenAI `/v1/chat/completions`** (*streaming SSE* y *non-streaming*) con anonimización/rehidratación reversible y bloqueo IFC de `tool_calls`.
  - **Anthropic `/v1/messages`** (*streaming SSE* y *non-streaming*) con anonimización/rehidratación y protección IFC sobre `tool_result` y `tool_use`.
  - **MCP Streamable HTTP `/mcp/{server_id}`** + **STDIO Wrapper (`aegis-gw mcp-wrap`)** con Firewall Cognitivo completo.
- **Defensa Multi-Capa:**
  - **`aegis-tier0`:** detección determinista ReDoS-proof (`< 100 μs`) con validación matemática (DNI/NIE/CIF/NUSS/IBAN/Luhn), claves PEM/SSH, secretos + entropía de Shannon e IPs RFC1918.
  - **`aegis-tier1` (`ort` ONNX Runtime INT8 en CPU, 0 MiB VRAM):** motor neuronal multi-tarea (`aegis-encoder-v1` ABI: NER europeo/GDPR Art. 9 + XPIA + Tool Poisoning) con *sliding window* anti-DoS, caché BLAKE3 versionada por modelo y fusión determinista (`Tier-0 > Tier-1`). Pipeline de entrenamiento para Blackwell en [training/README.md](training/README.md).
  - **`aegis-vault`:** bóveda efímera RAM `XChaCha20-Poly1305` + `zeroize` + **SecretBroker Zero-Exposure** con *Canary Exfiltration Trap*.
  - **`aegis-policy`:** *Information Flow Control* (Lethal Trifecta Breaker determinista), anti *Unicode Tag / BiDi smuggling* y cola asíncrona **Human-in-the-Loop (HITL)** *fail-closed*.
  - **`aegis-mcp`:** cuarentena anti *Tool Poisoning*, pinning criptográfico `BLAKE3` anti *Rug-Pull* y *Cross-Server Shadowing*, bloqueo de `sampling/createMessage` inverso y *Argument Guard* (Path Traversal, archivos sensibles y SSRF).
- **Plano de Control separado (`127.0.0.1:61890`):**
  - Web UI `/_ui` (Inspector Diff + Playground), `/_admin/snapshot`, `/_admin/events`, `/_admin/sessions/{id}/taint`, `/_admin/hitl/pending`, `/_admin/hitl/{id}/decide`, `/_admin/mcp/pins`, `/metrics` (Prometheus).
  - **Audit Ledger inmutable con Hash-Chain BLAKE3** (`aegis-audit.jsonl`) verificable con `aegis-gw verify-audit`.
  - **Perfil `production`:** exige `auth.require_auth = true` y `telemetry.inspect_local = false` (*fail-closed*).

## Uso rápido

```bash
# 1. Compilar y validar tests (47/47)
cargo test --workspace
cargo build --release

# 2. Validar configuración
./target/release/aegis-gw check-config -c config/aegis-gw.example.toml

# 3. Arrancar el gateway (Data Plane :8090 + Control Plane :61890)
./target/release/aegis-gw serve --config config/aegis-gw.example.toml

# 4. Envolver cualquier servidor MCP STDIO detrás del Firewall Cognitivo
./target/release/aegis-gw mcp-wrap --server github -c config/aegis-gw.example.toml -- npx -y @modelcontextprotocol/server-github

# 5. Verificar integridad criptográfica del ledger de auditoría
./target/release/aegis-gw verify-audit aegis-audit.jsonl

# 6. Monitor TUI en vivo o consola Web http://127.0.0.1:61890/_ui
./target/release/aegis-gw top
```
