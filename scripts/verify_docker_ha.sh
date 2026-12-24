#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Aegis-GW — Block 6.1 Suite D: Real Distroless Docker & 2-Replica HA Redis E2E
# Verifies:
#   D1: Reproducible Distroless build, nonroot user, no shell, SHA-256 model verify
#   D2: Fail-closed production boot, read_only + cap_drop=ALL, /readyz 200, 0 VRAM
#   D3: Real 2-Replica HA failover with redis:7-alpine (0 plaintext PII/SID in Redis)
#   D4: Live Control Plane RBAC (401/403/200), DPO compliance report & BLAKE3 verify
# =============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

IMAGE="aegis-gw:verify"
NET="aegis-verify-ha-net"
TMP_DIR="$(mktemp -d /tmp/aegis-docker-d1d4.XXXXXX)"
MOCK_PID=""

cleanup() {
    set +e
    if [[ -n "$MOCK_PID" ]]; then kill "$MOCK_PID" 2>/dev/null || true; fi
    docker rm -f aegis-verify-gw1 aegis-verify-gw2 aegis-verify-redis aegis-verify-mock 2>/dev/null || true
    docker network rm "$NET" 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "========================================================================"
echo "[D1] Building hardened Distroless image ($IMAGE)..."
echo "========================================================================"
docker build -t "$IMAGE" .

IMG_SIZE="$(docker image inspect "$IMAGE" --format '{{.Size}}')"
IMG_USER="$(docker image inspect "$IMAGE" --format '{{.Config.User}}')"
echo "  -> Image size: $((IMG_SIZE / 1024 / 1024)) MiB | Configured User: $IMG_USER"
[[ "$IMG_USER" == "nonroot:nonroot" ]] || { echo "FAIL D1: expected nonroot:nonroot, got $IMG_USER"; exit 1; }

echo "  -> Verifying image has NO /bin/sh shell (true distroless)..."
if docker run --rm --entrypoint /bin/sh "$IMAGE" -c "id" 2>/dev/null; then
    echo "FAIL D1: /bin/sh should NOT exist in distroless image!"
    exit 1
fi
echo "  -> OK: no shell present in image."

echo "  -> Verifying Tier-1 model bundle SHA-256 inside distroless container..."
docker run --rm \
    -v "$ROOT_DIR/models:/app/models:ro" \
    "$IMAGE" model verify --dir /app/models/aegis-encoder-v5
echo "[D1] PASS"

echo "========================================================================"
echo "[D2] Fail-closed production boot & hardened read_only container..."
echo "========================================================================"
if timeout 10 docker run --rm "$IMAGE" serve --config /etc/aegis-gw/aegis-gw.toml 2>"$TMP_DIR/failclosed.log"; then
    echo "FAIL D2: production config without secrets should have failed closed!"
    exit 1
fi
grep -qi "fail-closed" "$TMP_DIR/failclosed.log" || {
    echo "FAIL D2: expected fail-closed runtime error, got:"
    cat "$TMP_DIR/failclosed.log"
    exit 1
}
echo "  -> OK: production boot failed closed without env secrets."

# Prepare production HA config + writable audit dirs owned by nonroot (65532)
mkdir -p "$TMP_DIR/audit1" "$TMP_DIR/audit2" "$TMP_DIR/mock"
chmod 777 "$TMP_DIR/audit1" "$TMP_DIR/audit2"

cat > "$TMP_DIR/aegis-ha.toml" <<'EOF'
[server]
profile = "production"
data_bind = "0.0.0.0:8090"
admin_bind = "0.0.0.0:61890"
shutdown_grace_secs = 5

[routing]
default_upstream = "mock-llm"
default_mode = "anonymize"
local_upstream = "mock-llm"

[anonymizer]
vault_ttl_secs = 300

[semantic]
enabled = true
model_path = "/app/models/aegis-encoder-v5/aegis-encoder-v1-int8.onnx"
tokenizer_path = "/app/models/aegis-encoder-v5/tokenizer.json"
meta_path = "/app/models/aegis-encoder-v5/aegis_model_meta.json"
execution_provider = "cpu"
intra_op_threads = 3
max_concurrent_inferences = 2

[telemetry]
audit_jsonl_path = "/var/log/aegis-gw/aegis-audit.jsonl"
audit_hash_chain = true
inspect_local = false

[ha]
enabled = true
redis_addr = "aegis-verify-redis:6379"
redis_password_env = "AEGIS_REDIS_PASS"
master_key_env = "AEGIS_HA_MASTER_KEY"
key_prefix = "aegis-d3"
timeout_ms = 500

[auth]
require_auth = true

[[auth.keys]]
key_env = "AEGIS_CLIENT_API_KEY"
user = "enterprise-client"
team = "platform"
role = "developer"

[admin_auth]
require_auth = true

[[admin_auth.keys]]
key_env = "AEGIS_ADMIN_KEY"
user = "ciso.admin"
role = "admin"

[[admin_auth.keys]]
key_env = "AEGIS_AUDITOR_KEY"
user = "dpo.auditor"
role = "auditor"

[upstreams.mock-llm]
base_url = "http://aegis-verify-mock:8080"
max_in_flight = 16
max_queue_depth = 32
queue_timeout_ms = 5000
request_timeout_ms = 5000
models = ["qwen4"]
EOF

cat > "$TMP_DIR/mock/server.py" <<'PYEOF'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        # Zero-Leak Oracle inside container mock
        for forbidden in ["12345678Z", "ES91 2100 0418 4502 0005 1332", "Sofía Méndez"]:
            if forbidden in raw:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(f"PII LEAK DETECTED: {forbidden}".encode())
                return
        data = json.loads(raw)
        user_msg = data["messages"][-1]["content"]
        reply = f"OK-T1: {user_msg}" if "<DNI_1>" in user_msg else "OK-T2: Seguimiento de <PERSON_1> con <DNI_1> y cuenta <IBAN_1>."
        resp = {
            "id": "chatcmpl-docker-ha",
            "object": "chat.completion",
            "model": "qwen4",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50},
        }
        payload = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, format, *args):
        pass

HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
PYEOF

docker network create "$NET" >/dev/null

echo "  -> Starting real redis:7-alpine + mock LLM on isolated network $NET..."
docker run -d --name aegis-verify-redis --network "$NET" \
    redis:7-alpine redis-server --requirepass "redis-d3-pass-secret" >/dev/null

docker run -d --name aegis-verify-mock --network "$NET" \
    -v "$TMP_DIR/mock:/mock:ro" \
    python:3.12-alpine python /mock/server.py >/dev/null

COMMON_ENV=(
    -e AEGIS_CLIENT_API_KEY="client-prod-key-d3"
    -e AEGIS_ADMIN_KEY="admin-prod-key-d3"
    -e AEGIS_AUDITOR_KEY="auditor-prod-key-d3"
    -e AEGIS_REDIS_PASS="redis-d3-pass-secret"
    -e AEGIS_HA_MASTER_KEY="docker-ha-master-key-32bytes-001"
)

PORT_GW1_DATA="${AEGIS_VERIFY_GW1_DATA:-38090}"
PORT_GW1_ADMIN="${AEGIS_VERIFY_GW1_ADMIN:-36890}"
PORT_GW2_DATA="${AEGIS_VERIFY_GW2_DATA:-48090}"
PORT_GW2_ADMIN="${AEGIS_VERIFY_GW2_ADMIN:-46890}"

echo "  -> Starting Replica 1 (aegis-verify-gw1) & Replica 2 (aegis-verify-gw2) with --read-only --cap-drop=ALL..."
docker run -d --name aegis-verify-gw1 --network "$NET" \
    --read-only --cap-drop=ALL --security-opt no-new-privileges:true \
    -p "127.0.0.1:${PORT_GW1_DATA}:8090" -p "127.0.0.1:${PORT_GW1_ADMIN}:61890" \
    -v "$TMP_DIR/aegis-ha.toml:/etc/aegis-gw/aegis-gw.toml:ro" \
    -v "$ROOT_DIR/models:/app/models:ro" \
    -v "$TMP_DIR/audit1:/var/log/aegis-gw" \
    "${COMMON_ENV[@]}" \
    "$IMAGE" serve --config /etc/aegis-gw/aegis-gw.toml >/dev/null

docker run -d --name aegis-verify-gw2 --network "$NET" \
    --read-only --cap-drop=ALL --security-opt no-new-privileges:true \
    -p "127.0.0.1:${PORT_GW2_DATA}:8090" -p "127.0.0.1:${PORT_GW2_ADMIN}:61890" \
    -v "$TMP_DIR/aegis-ha.toml:/etc/aegis-gw/aegis-gw.toml:ro" \
    -v "$ROOT_DIR/models:/app/models:ro" \
    -v "$TMP_DIR/audit2:/var/log/aegis-gw" \
    "${COMMON_ENV[@]}" \
    "$IMAGE" serve --config /etc/aegis-gw/aegis-gw.toml >/dev/null

for port in "$PORT_GW1_ADMIN" "$PORT_GW2_ADMIN"; do
    ok=0
    for _ in $(seq 1 30); do
        if curl -sf "http://127.0.0.1:${port}/readyz" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 0.5
    done
    if [[ "$ok" -ne 1 ]]; then
        echo "FAIL D2: /readyz on :${port} did not become ready!"
        docker logs aegis-verify-gw1 || true
        docker logs aegis-verify-gw2 || true
        exit 1
    fi
done
echo "  -> OK: Both hardened read_only replicas ready (/readyz 200 OK)."
if command -v nvidia-smi >/dev/null 2>&1; then
    if nvidia-smi --query-compute-apps=process_name --format=csv,noheader | grep -qi "aegis-gw"; then
        echo "FAIL D2: aegis-gw should use 0 MiB VRAM!"
        exit 1
    fi
    echo "  -> OK: Verified 0 MiB GPU VRAM via nvidia-smi."
fi
echo "[D2] PASS"

echo "========================================================================"
echo "[D3] Real 2-Replica HA Failover via Redis (XChaCha20-Poly1305 + BLAKE3)..."
echo "========================================================================"
SID="docker-ha-e2e-session-99"
T1_RESP="$(curl -sf "http://127.0.0.1:${PORT_GW1_DATA}/v1/chat/completions" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer client-prod-key-d3" \
    -H "X-Session-Id: $SID" \
    -d '{"model":"qwen4","messages":[{"role":"user","content":"Paciente Sofía Méndez con DNI 12345678Z e IBAN ES91 2100 0418 4502 0005 1332"}]}')"

echo "  -> Turn 1 (Replica 1): $T1_RESP"
echo "$T1_RESP" | grep -q "12345678Z" || { echo "FAIL D3: Turn 1 did not rehydrate DNI"; exit 1; }
echo "$T1_RESP" | grep -q "ES91 2100 0418 4502 0005 1332" || { echo "FAIL D3: Turn 1 did not rehydrate IBAN"; exit 1; }
echo "$T1_RESP" | grep -q "Sofía Méndez" || { echo "FAIL D3: Turn 1 did not rehydrate PERSON (Tier-1 ONNX)"; exit 1; }

REDIS_KEYS="$(docker exec aegis-verify-redis redis-cli -a "redis-d3-pass-secret" --no-auth-warning KEYS '*')"
echo "  -> Redis keys stored: $REDIS_KEYS"
echo "$REDIS_KEYS" | grep -q "^aegis-d3:vault:" || { echo "FAIL D3: Expected aegis-d3:vault:<blake3> key in Redis"; exit 1; }
if echo "$REDIS_KEYS" | grep -q "$SID"; then
    echo "FAIL D3: Plaintext session ID leaked into Redis key!"
    exit 1
fi

REDIS_KEY="$(echo "$REDIS_KEYS" | head -n 1 | tr -d '\r')"
REDIS_BLOB_STR="$(docker exec aegis-verify-redis redis-cli -a "redis-d3-pass-secret" --no-auth-warning --raw GET "$REDIS_KEY" | strings || true)"
for forbidden in "12345678Z" "ES91" "Sofía" "Méndez" "$SID"; do
    if echo "$REDIS_BLOB_STR" | grep -q "$forbidden"; then
        echo "FAIL D3: Plaintext '$forbidden' leaked into Redis ciphertext!"
        exit 1
    fi
done
echo "  -> OK: Zero plaintext PII and zero plaintext session ID in Redis."

T2_RESP="$(curl -sf "http://127.0.0.1:${PORT_GW2_DATA}/v1/chat/completions" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer client-prod-key-d3" \
    -H "X-Session-Id: $SID" \
    -d '{"model":"qwen4","messages":[{"role":"user","content":"Dame el seguimiento"}]}')"

echo "  -> Turn 2 (Replica 2 cold RAM -> decrypted from Redis): $T2_RESP"
echo "$T2_RESP" | grep -q "12345678Z" || { echo "FAIL D3: Replica 2 failed to rehydrate DNI from Redis!"; exit 1; }
echo "$T2_RESP" | grep -q "ES91 2100 0418 4502 0005 1332" || { echo "FAIL D3: Replica 2 failed to rehydrate IBAN from Redis!"; exit 1; }
echo "$T2_RESP" | grep -q "Sofía Méndez" || { echo "FAIL D3: Replica 2 failed to rehydrate PERSON from Redis!"; exit 1; }
echo "[D3] PASS"

echo "========================================================================"
echo "[D4] Control Plane RBAC (401/403/200), DPO Report & BLAKE3 Verify..."
echo "========================================================================"
CODE_UNAUTH="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT_GW1_ADMIN}/_admin/snapshot")"
[[ "$CODE_UNAUTH" == "401" ]] || { echo "FAIL D4: expected 401 unauth, got $CODE_UNAUTH"; exit 1; }

CODE_AUDITOR_RELOAD="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
    -H "Authorization: Bearer auditor-prod-key-d3" \
    "http://127.0.0.1:${PORT_GW1_ADMIN}/_admin/reload")"
[[ "$CODE_AUDITOR_RELOAD" == "403" ]] || { echo "FAIL D4: expected 403 for Auditor reload, got $CODE_AUDITOR_RELOAD"; exit 1; }

DPO_CODE="$(curl -s -o "$TMP_DIR/dpo.md" -w '%{http_code}' \
    -H "Authorization: Bearer admin-prod-key-d3" \
    "http://127.0.0.1:${PORT_GW1_ADMIN}/_admin/compliance/report?format=markdown")"
[[ "$DPO_CODE" == "200" ]] || { echo "FAIL D4: expected 200 DPO report, got $DPO_CODE"; exit 1; }
grep -qi "BLAKE3" "$TMP_DIR/dpo.md" || { echo "FAIL D4: DPO report missing BLAKE3 section"; exit 1; }
echo "  -> OK: RBAC 401/403/200 verified & DPO Markdown report generated."

docker run --rm \
    -v "$TMP_DIR/audit1:/var/log/aegis-gw:ro" \
    "$IMAGE" verify-audit /var/log/aegis-gw/aegis-audit.jsonl
echo "[D4] PASS"

echo "========================================================================"
echo "ALL DOCKER SUITE D CHECKS (D1-D4) PASSED!"
echo "========================================================================"
