# Configuration & Operations Reference (`aegis-gw v1.2.2`)

This reference documents every TOML configuration section, HTTP header, Control Plane RBAC permission, operational endpoint, and common fail-closed troubleshooting rule for **`aegis-gw`**.

> Ready-to-use templates:
> - Development: [`config/aegis-gw.example.toml`](../config/aegis-gw.example.toml)
> - Production (hardened fail-closed): [`config/aegis-gw.production.example.toml`](../config/aegis-gw.production.example.toml)
> - Docker Compose Quickstart: [`deploy/quickstart.toml`](../deploy/quickstart.toml)
>
> Validate any config before starting or reloading with:
> ```bash
> aegis-gw check-config -c /etc/aegis-gw/aegis-gw.toml
> ```

---

## 1. TOML Sections Overview

| Section | Purpose | Hot-Reloadable (`SIGHUP` / `/_admin/reload`) |
| :--- | :--- | :---: |
| `[server]` / `[server.data_tls]` / `[server.admin_tls]` | Profile (`dev` \| `production`), Data/Admin bind addresses, TLS 1.3 / mTLS (`rustls`), worker threads, graceful shutdown drain | No (requires restart) |
| `[routing]` | `default_upstream`, `default_mode` (`passthrough` \| `anonymize` \| `hybrid`), `local_upstream`, `local_only_entities` | No |
| `[upstreams.<name>]` | Provider (`open_ai_compat` \| `azure_open_ai` \| `gemini` \| `anthropic`), `base_url`, `api_key_env`, `deployment_map`, concurrency & queue timeouts | No |
| `[auth]` / `[auth.oidc]` / `[[auth.keys]]` | Data Plane API keys (`key_env`), per-key `rpm_limit`, `max_tokens_cap`, `default_priority`, and optional OIDC/JWKS SSO | **Yes** |
| `[admin_auth]` / `[[admin_auth.keys]]` | Control Plane RBAC keys (`admin`, `soc_analyst`, `auditor`) and `allow_metrics_unauthenticated` | **Yes** |
| `[anonymizer]` | Format-preserving IPs/emails, `vault_ttl_secs`, `internal_domains`, and `custom_terms` | **Yes** (`custom_terms`) |
| `[semantic]` | Local CPU ONNX Tier-1 engine (`model_path`, `tokenizer_path`, `meta_path`, `intra_op_threads`, `fail_closed_on_error`) | No |
| `[policy]` / `[policy.output_guard]` / `[policy.teams.<team>]` | Policy profile (`strict_eu`, `balanced`, `audit_only`), Lethal Trifecta IFC, HITL timeout, injection/MCP thresholds, Output Guardrails, per-team budgets, `allowed_models`, `denied_tools`, `security_audit_mode` | **Yes** |
| `[dlp]` / `[dlp.vision]` | Pure-Rust Document DLP (PDF/DOCX/XLSX/PPTX/CSV/JSON, Zip-Bomb & bulk-PII limits) + Multimodal Vision DLP Layer-A & Layer-B CPU OCR (`none` \| `http` \| `command`) | **Yes** (Layer-B OCR engine) |
| `[mcp]` / `[mcp.servers.<id>]` | Cognitive MCP Firewall (BLAKE3 tool pinning, Rug-Pull quarantine, SSRF/path traversal guard, per-argument & SQL policies) | No |
| `[ha]` | Multi-replica client-encrypted Redis/Valkey Vault sync (`XChaCha20-Poly1305`, `master_key_env`) | No |
| `[telemetry]` / `[telemetry.siem]` / `[alerts]` | BLAKE3 hash-chained rotating audit JSONL, `inspect_local`, SIEM forwarding (Splunk HEC / Syslog CEF), HMAC/Slack/Teams alerts | No |
| `[learning]` | Opt-in HITL Active Learning feedback store & bounded Beta-Binomial threshold advisor `[0.65, 0.90]` | No |

---

## 2. Production Profile Invariants (`server.profile = "production"`)

When `server.profile = "production"` is set, `AegisConfig::validate()` fails closed at startup unless all invariants hold:

1. `auth.require_auth = true` with at least one resolved Data Plane credential (`[[auth.keys]]`, enabled `[auth.oidc]`, or Data Plane mTLS `client_ca_path`).
2. `admin_auth.require_auth = true` with at least one resolved `role = "admin"` credential.
3. `telemetry.inspect_local = false` (prevents plaintext prompt retention in RAM).
4. Data Plane and Control Plane bind on distinct ports (`data_bind != admin_bind`).
5. Query-string credentials (`?key=`) are rejected with `HTTP 400` on Gemini routes.
6. `[dlp.vision]` `ocr_backend = "command"` rejects shell metacharacters (`;`, `|`, `&`, `$`, backticks) in `ocr_command_bin` and `ocr_command_args`.

---

## 3. Environment Variables

Secrets are referenced by env-var name (`*_env` fields in TOML) so plaintext secrets never need to be stored in config files:

| Variable | Referenced By | Description |
| :--- | :--- | :--- |
| `AEGIS_CLIENT_API_KEY` | `[[auth.keys]].key_env` | Data Plane Bearer / `api-key` / `x-goog-api-key` secret |
| `AEGIS_ADMIN_KEY` | `[[admin_auth.keys]].key_env` | Control Plane `admin` credential |
| `AEGIS_SOC_KEY` | `[[admin_auth.keys]].key_env` | Control Plane `soc_analyst` credential |
| `AEGIS_AUDITOR_KEY` | `[[admin_auth.keys]].key_env` | Control Plane `auditor` credential |
| `AEGIS_VAULT_MASTER_KEY` | `[ha].master_key_env` | Shared 32-byte key (hex/base64/passphrase) for HA Redis Vault encryption |
| `AEGIS_REDIS_PASSWORD` | `[ha].redis_password_env` | Optional Redis/Valkey authentication password |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` / `AZURE_OPENAI_API_KEY` | `[upstreams.<name>].api_key_env` | Upstream provider API credentials |
| `AEGIS_OCR_TOKEN` | `[dlp.vision].ocr_api_key_env` | Optional Bearer token for Layer-B HTTP OCR sidecar |
| `SIEM_HEC_TOKEN` | `[telemetry.siem].auth_token_env` | Optional Splunk HEC / SIEM HTTP token |
| `AEGIS_WEBHOOK_HMAC_SECRET` | `[[alerts.sinks]].hmac_secret_env` | Optional HMAC-SHA256 signing secret for SOC webhooks |
| `RUST_LOG` | Runtime tracing filter | Default: `info,aegis_proxy=info` |

---

## 4. Data Plane HTTP Routes & Headers (`:8090`)

### Supported Endpoints

| Method & Path | Protocol |
| :--- | :--- |
| `POST /v1/chat/completions` | OpenAI Chat Completions (stream SSE & non-stream) |
| `POST /v1/responses` | OpenAI Responses API (stream SSE & non-stream) |
| `POST /v1/files` | OpenAI Files Upload (`multipart/form-data`, Document DLP) |
| `POST /openai/deployments/{deployment}/chat/completions` | Microsoft Azure OpenAI Chat |
| `POST /openai/deployments/{deployment}/responses` | Microsoft Azure OpenAI Responses |
| `POST /v1beta/models/{model}:{generateContent\|streamGenerateContent}` | Google Gemini / Vertex AI (also `/v1/models/...`) |
| `POST /v1/messages` | Anthropic Messages API (stream SSE & non-stream) |
| `POST /mcp/{server_id}` | Streamable HTTP / JSON-RPC 2.0 MCP Firewall |
| `GET /v1/models`, `GET /healthz`, `GET /readyz` | Model catalog, liveness, and readiness probes |

### Request & Response Headers

| Header | Direction | Meaning |
| :--- | :---: | :--- |
| `Authorization: Bearer <token>` | Request | API key or OIDC JWT (also `api-key` for Azure, `x-goog-api-key` for Gemini) |
| `X-GW-Mode` | Request | Override gateway mode (`passthrough` \| `anonymize` \| `hybrid`) unless locked by `team.force_mode` |
| `X-GW-Priority` | Request | Upstream scheduler priority (`high` \| `normal` \| `low`) |
| `X-GW-Session` (or `X-Aegis-Session`, `X-Session-Id`, `Mcp-Session-Id`) | Request | Explicit session ID for Vault rehydration & IFC taint tracking |
| `X-Engagement-Id` | Request | Cryptographic per-client isolation (`1..=64` ASCII `[A-Za-z0-9._-]`); scopes Vault keys, HA Redis, IFC taint, and DPO compliance reports |
| `X-Aegis-Request-Id` | Response | Monotonic gateway request ID matching audit ledger & traces |
| `X-Aegis-Session` | Response | Effective scoped session identifier |
| `X-Aegis-Redacted` | Response | Number of spans anonymized into Vault for this request |
| `X-Aegis-Policy-Rule` | Response (`403`) | Deterministic or Tier-1 rule that blocked the request |
| `Retry-After` | Response (`429`) | Seconds until RPM quota window resets |

---

## 5. Control Plane RBAC Matrix (`:61890`)

Control Plane credentials are sent via `Authorization: Bearer <key>` or `X-Aegis-Admin-Key: <key>` (or OIDC JWT mapped via `[auth.oidc.admin_role_map]`).

| Endpoint | Public (no auth) | `auditor` | `soc_analyst` | `admin` |
| :--- | :---: | :---: | :---: | :---: |
| `GET /_ui`, `/_ui/styles.css`, `/_ui/app.js`, `/healthz`, `/readyz` | Yes | Yes | Yes | Yes |
| `GET /_admin/me`, `/_admin/snapshot`, `/_admin/events`, `/_admin/security/overview` | No | Yes | Yes | Yes |
| `GET /_admin/traces/{id}`, `/_admin/sessions/taint`, `/_admin/mcp/pins`, `/_admin/teams/usage` | No | Yes | Yes | Yes |
| `GET /_admin/audit/verify`, `/_admin/compliance/report[?format=markdown&engagement=X]` | No | Yes | Yes | Yes |
| `GET /metrics` | Only if `allow_metrics_unauthenticated = true` | Yes | Yes | Yes |
| `POST /_admin/playground` | No | No (`403`) | Yes | Yes |
| `GET /_admin/hitl/pending`, `POST /_admin/hitl/{id}/decide`, `GET /_admin/learning/recommendations` | No | No (`403`) | Yes | Yes |
| `DELETE /_admin/mcp/pins/{server}/{tool}` | No | No (`403`) | No (`403`) | Yes |
| `POST /_admin/reload` | No | No (`403`) | No (`403`) | Yes |

---

## 6. Operations: Kubernetes Probes, Hot-Reload & Audit Verification

- **Liveness:** `GET /healthz` → `200 OK` while process is alive.
- **Readiness:** `GET /readyz` → `200 OK` when ready, `503 Service Unavailable` immediately upon `SIGINT`/`SIGTERM` drain or if `semantic.enabled = true` and Tier-1 is inactive.
- **Zero-downtime Hot-Reload:** Send `SIGHUP` to `aegis-gw` or `POST /_admin/reload` (as `admin`). Invalid TOML changes are rejected atomically without interrupting active traffic.
- **Offline BLAKE3 Ledger Verification:**
  ```bash
  aegis-gw verify-audit --file /var/log/aegis-gw/aegis-audit.jsonl
  aegis-gw compliance-report --audit /var/log/aegis-gw/aegis-audit.jsonl --engagement acme-2026 --format markdown
  ```

---

## 7. Troubleshooting Common Fail-Closed Responses

| HTTP Status | Typical Rule / Cause | Resolution |
| :---: | :--- | :--- |
| `400` | Invalid `X-Engagement-Id`, malformed JSON, or `?key=` on Gemini in `production` | Use `[A-Za-z0-9._-]` (`1..=64` chars) for `X-Engagement-Id`; pass Gemini key in `x-goog-api-key` header |
| `401` | Missing/invalid Data Plane or Control Plane key, or expired OIDC JWT | Verify `key_env` env var is exported and non-empty; check `GET /_admin/me` |
| `403` | `tier1:prompt_injection`, `ifc:lethal_trifecta`, `dlp:*`, `team_policy:*`, or RBAC denial | Inspect `X-Aegis-Policy-Rule` header and `/_ui` Live Feed; for pentest/audit teams enable `security_audit_mode = true` |
| `403` (`dlp:vision_ocr_unavailable`) | `[dlp.vision].action = "ocr_inspect"` with `ocr_backend = "none"` | Configure `ocr_backend = "http"` (sidecar) or `"command"` (`tesseract`) in `[dlp.vision]` |
| `429` | Per-key `rpm_limit` or team `daily_token_budget` exceeded | Respect `Retry-After` header or raise `rpm_limit` / `daily_token_budget` (`0` = unlimited) and hot-reload |
| `503` | Upstream queue saturated, Tier-1 `fail_closed_on_error`, or server draining | Check `GET /readyz`, `/metrics`, and upstream `max_in_flight` / `max_queue_depth` |
