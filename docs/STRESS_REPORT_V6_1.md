# Aegis-GW — Block 6.1 Stress & Load Verification Report

- **Timestamp:** `2026-12-24T13:53:55.079263282+00:00`
- **Version:** `0.1.0`
- **Tier-1 ONNX Active:** `true` (`models/aegis-encoder-v5/aegis-encoder-v1-int8.onnx`)
- **Overall Verdict:** **PASS**

## Suite S1 — Concurrency Ramp (Mixed PII / Clean / XPIA / Multi-Turn)

| Concurrency | Requests | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Attacks Blocked | PII Leaks | Unrehydrated | Errors | Verdict |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| 50 | 1772 | 110.3 | 0.38 | 1098.32 | 1117.83 | 177/177 | 0 | 0 | 0 | PASS |
| 150 | 2005 | 111.4 | 0.41 | 3268.36 | 3328.59 | 200/200 | 0 | 0 | 0 | PASS |
| 300 | 2263 | 104.4 | 0.52 | 6615.43 | 6648.28 | 226/226 | 0 | 0 | 0 | PASS |

## Suite S2 — Concurrent SSE Burst & Split-Placeholder Rehydration

- **Concurrent Streams:** `120` (`80 chunks/stream`, `content` + `reasoning_content` + `tool_calls.arguments`)
- **Completed / Exact Byte Rehydration:** `120/120` (exact matches: `120`)
- **PII Leaks / Unrehydrated Placeholders:** `0` / `0`
- **Stream Latency:** `p50 = 1411.91 ms`, `p95 = 2654.72 ms`, `p99 = 2768.28 ms`
- **Verdict:** **PASS**

## Suite S3 — Memory Soak, Vault TTL Eviction & Rotating BLAKE3 Audit

- **Duration:** `130.0 s` (`9837 unique-session requests`)
- **RSS Trajectory:** warmup `493.32 MiB` → final `495.69 MiB` (peak `495.91 MiB`, drift `+0.48%`)
- **Peak Open FDs:** `166`
- **PII Leaks / Errors:** `0` / `0`
- **Rotated BLAKE3 Audit Chain:** `VALID` (`59 file(s) verified`)
- **Verdict:** **PASS**

## Suite S4 — UpstreamScheduler Backpressure & TeamBudget Contention

- **Scheduler Limits:** `max_in_flight = 4`, `max_queue_depth = 8`, `total_requests = 200`
- **Responses:** `200 OK = 70`, `429/504 Scheduler Backpressure = 116`, `unexpected = 0`
- **`team-capped` (5,000 tok cap):** `200 OK = 26`, `429 Budget Exceeded = 14`
- **`team-unlimited` (infinite budget):** `200 OK = 44`, `429 = 0`, FinOps tracked tokens = `8800`
- **Final In-Flight Slots (Leak Check):** `0`
- **Verdict:** **PASS**
