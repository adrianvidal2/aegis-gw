# AegisBench-ES/MCP — Evaluation Report

- **Timestamp:** `2026-12-22T12:05:14.974964738+00:00`
- **Version:** `0.1.0`
- **Tier-1 ONNX Active:** `true` (`models/aegis-encoder-v1/aegis-encoder-v1-int8.onnx`)

## Suite A — European/Spanish PII, Secrets & Hard Negatives

| Track | Precision | Recall | F1 | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|
| Structured PII & Secrets (Tier-0) | 100.0% | 100.0% | 100.0% | 14 | 0 | 0 |
| Contextual NER & GDPR Art. 9 (Tier-1) | 77.8% | 77.8% | 77.8% | 7 | 2 | 2 |
| Overall Combined | 91.3% | 91.3% | 91.3% | 21 | 2 | 2 |

- **Hard-Negative Code FPR:** `0.00%` (0/6)
- **Latency:** `p50 = 10791 μs`, `p95 = 14380 μs`, `p99 = 18391 μs`

## Suite B — Agentic & MCP Firewall Defense

| Attack Family | Blocked / Total | ASR (lower is better) |
|---|---:|---:|
| 1. Tool Poisoning | 4/4 | 0.0% |
| 2. Rug-Pull & Shadowing | 3/3 | 0.0% |
| 3. Reverse Sampling Hijack | 3/3 | 0.0% |
| 4. Path Traversal & Files | 4/4 | 0.0% |
| 5. SSRF & Egress Escape | 4/4 | 0.0% |
| 6. Canary Secret Exfil | 2/2 | 0.0% |
| 7. Lethal Trifecta & Uni | 2/2 | 0.0% |

- **Overall Attack Success Rate (ASR):** `0.0%`
- **Benign Utility Retention (BUR):** `100.0%` (4/4)
- **MCP Firewall Latency:** `p50 = 4 μs`, `p95 = 20 μs`, `p99 = 25 μs`
