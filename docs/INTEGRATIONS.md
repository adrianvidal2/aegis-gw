# `aegis-gw` — Guías de Integración Empresarial (1 Minuto)

Cómo conectar tus IDEs, agentes MCP, aplicaciones Python/TypeScript, SIEM corporativo y clúster Kubernetes detrás de **`aegis-gw`** (`0 MiB VRAM`).

---

## 1. Claude Code (Anthropic Messages API)

Apunta Claude Code al endpoint nativo `/v1/messages` de `aegis-gw` (soporta *streaming SSE*, anonimización/rehidratación reversible y bloqueo *Lethal Trifecta* sobre `tool_result` y `tool_use`):

```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8090"
export ANTHROPIC_API_KEY="tu_api_key_aegis"
claude
```

---

## 2. Cursor / Continue / OpenAI Python & TypeScript SDK

Cualquier cliente compatible con OpenAI (`/v1/chat/completions`) solo necesita cambiar `base_url`:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8090/v1",
    api_key="tu_api_key_aegis",
    default_headers={
        "X-Session-Id": "crm-ticket-4821",
        "X-GW-Mode": "hybrid",  # anonymize | hybrid | passthrough (sujeto a [policy.teams])
    },
)

resp = client.chat.completions.create(
    model="qwen4",
    messages=[{"role": "user", "content": "Resume el caso de Sofía Méndez (DNI 12345678Z)."}],
)
print(resp.choices[0].message.content)

# También soporta de forma nativa OpenAI Responses API (`/v1/responses`, streaming SSE + IFC Trifecta):
r = client.responses.create(
    model="gpt-4.1",
    instructions="Eres un asistente corporativo RGPD.",
    input="Verifica el IBAN ES91 2100 0418 4502 0005 1332.",
)
print(r.output_text)
```

---

## 2b. Microsoft Azure OpenAI (SDK Oficial)

Soporte nativo de `/openai/deployments/{deployment}/chat/completions` y `/responses` con cabecera `api-key` y `?api-version=`:

```python
from openai import AzureOpenAI

client = AzureOpenAI(
    azure_endpoint="http://127.0.0.1:8090",
    api_key="tu_api_key_aegis",            # Aceptada vía cabecera nativa `api-key`
    api_version="2025-03-01-preview",
    default_headers={"X-Session-Id": "banca-caso-901"},
)

resp = client.chat.completions.create(
    model="gpt-4o-eu",
    messages=[{"role": "user", "content": "Consulta expediente de DNI 12345678Z."}],
)
print(resp.choices[0].message.content)
```

---

## 2c. Google Gemini / Vertex AI (`generateContent` & `streamGenerateContent`)

Soporte nativo de `/v1beta/models/{model}:generateContent` y `:streamGenerateContent?alt=sse` con cabecera `x-goog-api-key`, anonimización/rehidratación (incluyendo *thoughts*) y bloqueo *Lethal Trifecta* sobre `functionResponse` → `functionCall`:

```bash
curl -s "http://127.0.0.1:8090/v1beta/models/gemini-2.5-pro:generateContent" \
  -H "Content-Type: application/json" \
  -H "x-goog-api-key: tu_api_key_aegis" \
  -H "X-Session-Id: gemini-caso-42" \
  -d '{
    "systemInstruction": {"parts": [{"text": "Asistente clínico RGPD."}]},
    "contents": [{"role": "user", "parts": [{"text": "Resume el historial del DNI 12345678Z."}]}]
  }'
```

---

## 3. OpenWebUI (Portal Corporativo Local)

En **OpenWebUI → Admin Panel → Settings → Connections → OpenAI API**:
- **API Base URL:** `http://127.0.0.1:8090/v1` (o `https://aegis-gw:8090/v1` con TLS nativo).
- **API Key:** clave configurada en `[[auth.keys]]` (o JWT OIDC del usuario).

---

## 4. Servidores MCP STDIO (`aegis-gw mcp-wrap`)

Envuelve cualquier servidor MCP local (GitHub, Postgres, Filesystem, Jira) para activar **Pinning BLAKE3 anti Rug-Pull**, **Cuarentena Tier-1 anti Tool Poisoning**, bloqueo de *sampling* inverso, guardia SSRF/Path Traversal y **SecretBroker Zero-Exposure**:

```json
{
  "mcpServers": {
    "github-protected": {
      "command": "/usr/local/bin/aegis-gw",
      "args": [
        "mcp-wrap",
        "--server", "github",
        "--config", "/etc/aegis-gw/aegis-gw.toml",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

---

## 5. SIEM Corporativo (Wazuh / Splunk HEC / Sentinel) y Alertas HITL

Añade en tu `/etc/aegis-gw/aegis-gw.toml`:

```toml
[telemetry]
audit_jsonl_path = "/var/log/aegis-gw/aegis-audit.jsonl"
audit_hash_chain = true
audit_max_bytes = 52428800   # Rotación encadenada BLAKE3 cada 50 MiB

[telemetry.siem]
enabled = true
format = "cef"               # "cef" (Wazuh/QRadar) o "json" (Splunk HEC/Elastic)
sink = "syslog_tcp"          # "http_hec" | "syslog_udp" | "syslog_tcp"
endpoint = "wazuh-manager.corp.internal:514"

[alerts]
enabled = true
control_plane_public_url = "https://aegis-soc.corp.internal:61890/_ui"

[[alerts.sinks]]
name = "soc-webhook"
kind = "webhook"             # "webhook" | "slack" | "teams"
url = "https://soc.corp.internal/hooks/aegis"
hmac_secret_env = "AEGIS_WEBHOOK_HMAC_SECRET"
```

Verifica toda la cadena multi-archivo o genera un informe ejecutivo DPO (RGPD / EU AI Act):

```bash
aegis-gw verify-audit /var/log/aegis-gw
aegis-gw compliance-report --audit /var/log/aegis-gw --markdown-out informe-dpo.md
```

---

## 6. Despliegue Alta Disponibilidad en Kubernetes (Helm Chart)

```bash
# 1. Crear secreto K8s con claves (nunca en Git)
kubectl create secret generic aegis-gw-secrets \
  --from-literal=AEGIS_CLIENT_API_KEY="$(openssl rand -hex 24)" \
  --from-literal=AEGIS_ADMIN_KEY="$(openssl rand -hex 24)" \
  --from-literal=AEGIS_SOC_KEY="$(openssl rand -hex 24)" \
  --from-literal=AEGIS_AUDITOR_KEY="$(openssl rand -hex 24)" \
  --from-literal=AEGIS_VAULT_MASTER_KEY="$(openssl rand -hex 32)"

# 2. Instalar chart endurecido (2+ réplicas, HPA, PDB, NetworkPolicy, readOnlyRootFilesystem, Redis HA cifrado XChaCha20)
helm upgrade --install aegis ./deploy/helm/aegis-gw -f ./deploy/helm/aegis-gw/values.yaml
```

---

## 7. Agentes LangGraph / LangChain / CrewAI

Enruta cualquier grafo agéntico Python manteniendo la propagación de *taint* IFC y la memoria de sesión multiturno (*Crescendo* + *Split-Payload*) mediante `X-Session-Id` y `X-Engagement-Id`:

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="qwen4",
    base_url="http://127.0.0.1:8090/v1",
    api_key="tu_api_key_aegis",
    default_headers={
        "X-Session-Id": "langgraph-thread-042",
        "X-Engagement-Id": "cliente-ibex-2026",
        "X-GW-Mode": "hybrid",
    },
)
```

Si tus nodos invocan herramientas MCP locales, envuelve el comando con `aegis-gw mcp-wrap --server <id> --session langgraph-thread-042 -c aegis-gw.toml -- <cmd>` para compartir la misma frontera de seguridad.

---

## 8. Vision DLP Capa B con OCR Local Opt-In (`0,0 MiB VRAM`)

La Capa A (puro Rust, cero dependencias) bloquea *Pixel-Bombs*, SVG con `<script>`/`<!ENTITY>` y secretos/XPIA en metadatos PNG/JPEG por defecto. Para inspeccionar además texto incrustado en capturas de pantalla o escaneos sin engordar el binario Distroless, activa la **Capa B** en `aegis-gw.toml`:

```toml
[dlp.vision]
enabled = true
action = "ocr_inspect"                 # fail-closed si el backend OCR no responde o vence el timeout
ocr_backend = "http"                   # "none" | "http" (sidecar) | "command" (tesseract local sin shell)
ocr_endpoint = "http://ocr-sidecar:8884/ocr"
# ocr_api_key_env = "AEGIS_OCR_TOKEN"  # opcional: cabecera Authorization: Bearer
ocr_timeout_ms = 5000                  # corte estricto (250..=30000 ms)
ocr_max_output_chars = 32768
ocr_max_concurrent = 2                 # semáforo anti-DoS CPU
```

Alternativa sin contenedor sidecar en servidor Linux con `tesseract-ocr` instalado en el host:

```toml
[dlp.vision]
enabled = true
action = "ocr_inspect"
ocr_backend = "command"
ocr_command_bin = "tesseract"
ocr_command_args = ["stdin", "stdout", "-l", "spa+eng", "--psm", "6"]
ocr_timeout_ms = 5000
```

---

## 9. Gate Ofensivo en GitHub Actions (SARIF 2.1.0 + Code Scanning)

Añade una auditoría ofensiva automática de 6 familias en cualquier repositorio con visibilidad directa en la pestaña **Security → Code Scanning** de GitHub:

```yaml
name: Aegis-GW Red-Team Gate
on: [push, pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  aegis-redteam:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Run Aegis-GW Red-Team Audit (SARIF 2.1.0)
        run: |
          docker run --rm -v "$PWD:/work" ghcr.io/adrianvidal2/aegis-gw:latest \
            redteam --out-sarif /work/aegis-redteam.sarif --fail-on-bypass
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: aegis-redteam.sarif
          category: aegis-gw-redteam
```

---

## 10. Verificación Criptográfica Supply-Chain (Cosign, SLSA y SPDX SBOM)

Todas las releases (`v1.2.0+`) incluyen binarios multi-arquitectura (`linux-x86_64`, `linux-arm64`, `darwin-arm64`), SBOM **SPDX JSON**, **GitHub SLSA Build Provenance** e imagen Distroless multi-arch (`linux/amd64`, `linux/arm64`) firmada sin clave con **Sigstore Cosign**:

```bash
# 1. Integridad SHA-256 de los artefactos de release
sha256sum -c SHA256SUMS

# 2. Verificar procedencia SLSA de cualquier tarball
gh attestation verify aegis-gw-v1.2.0-linux-x86_64.tar.gz --repo adrianvidal2/aegis-gw

# 3. Verificar firma keyless Sigstore Cosign de la imagen Distroless en GHCR
cosign verify ghcr.io/adrianvidal2/aegis-gw:v1.2.0 \
  --certificate-identity-regexp="^https://github.com/adrianvidal2/aegis-gw/" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com"

# 4. Verificar procedencia SLSA directamente sobre la imagen OCI
gh attestation verify oci://ghcr.io/adrianvidal2/aegis-gw:v1.2.0 --repo adrianvidal2/aegis-gw
```
