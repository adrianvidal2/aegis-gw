# `aegis-gw`

**AI Control Plane, Reversible Anonymizer & Security Gateway** escrito en Rust para convivir con motores de inferencia locales de alto rendimiento (como **Basalt** en Blackwell `sm_120`) con **0 MiB de VRAM** y **< 1 ms de overhead**.

## Arquitectura (Fase 1 implementada)

- **Plano de Datos (`127.0.0.1:8090`):** Proxy `/v1/chat/completions` (*streaming SSE* y *non-streaming*), `/v1/models` y `/healthz` hacia **Basalt** (`127.0.0.1:8080`) o upstreams configurados.
- **Plano de Control separado (`127.0.0.1:61890`, puerto alto fuera del rango efímero Linux):**
  - Consola Web en tiempo real embebida: `http://127.0.0.1:61890/_ui`
  - Feed SSE en vivo: `http://127.0.0.1:61890/_admin/events`
  - Snapshot JSON: `http://127.0.0.1:61890/_admin/snapshot`
  - Métricas Prometheus: `http://127.0.0.1:61890/metrics`
- **TUI interactivo en terminal (`aegis-gw top`):** monitorización estilo `htop`/`nvtop` con `tok/s`, `TTFT`, `<think>%`, slots de Basalt, cola y atribución de origen.
- **Atribución automática de origen y usuario:**
  - Dirección IP y puerto origen (`ConnectInfo<SocketAddr>` + `X-Forwarded-For` solo desde *trusted proxies*).
  - Identidad por API Key (`Authorization: Bearer ...`) o cabeceras SSO confiables.
  - **En Linux local (`127.0.0.1`):** resolución automática vía `/proc/net/tcp` + `/etc/passwd` + `/proc/<pid>/fd` del **UID, nombre de usuario, PID y proceso** (p. ej. `adrianvidallorenzo [curl:18422]`) sin necesidad de cabeceras.
- **Scheduler con cola por prioridades (`high`, `normal`, `low`):** alineado con `--max-running 2` de Basalt para evitar saturación de concurrencia.
- **Audit Ledger JSONL (`aegis-audit.jsonl`):** telemetría auditable sin PII en claro lista para Wazuh/OpenSearch.

## Uso rápido

```bash
# 1. Compilar en release
cargo build --release

# 2. Arrancar el gateway (apunta por defecto a Basalt en http://127.0.0.1:8080)
./target/release/aegis-gw serve --config config/aegis-gw.example.toml

# 3. En otra terminal: abrir el monitor TUI en vivo
./target/release/aegis-gw top

# 4. O abrir la consola Web en el navegador:
#    http://127.0.0.1:61890/_ui

# 5. Lanzar un benchmark comparando Basalt directo vs aegis-gw:
./target/release/aegis-gw bench \
  --target http://127.0.0.1:8090 \
  --direct http://127.0.0.1:8080 \
  --model qwen4 -n 4 -c 2 --max-tokens 128
```
