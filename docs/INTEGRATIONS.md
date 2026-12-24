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
