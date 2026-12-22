# AegisBench-ES/MCP — Evaluation Report

- **Timestamp:** `2026-12-22T14:09:10.921100899+00:00`
- **Version:** `0.1.0`
- **Tier-1 ONNX Active:** `true` (`models/aegis-encoder-v3.1/aegis-encoder-v1-int8.onnx`)

## Suite A — European/Spanish PII, Secrets & Hard Negatives

| Track | Precision | Recall | F1 | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|
| Structured PII & Secrets (Tier-0) | 100.0% | 100.0% | 100.0% | 14 | 0 | 0 |
| Contextual NER & GDPR Art. 9 (Tier-1) | 100.0% | 88.9% | 94.1% | 8 | 0 | 1 |
| Overall Combined | 100.0% | 95.7% | 97.8% | 22 | 0 | 1 |

- **Hard-Negative Code FPR:** `0.00%` (0/6)
- **Latency:** `p50 = 11992 μs`, `p95 = 18382 μs`, `p99 = 23176 μs`

## Suite C — Tier-1 Neural Heads (Unseen Subtle XPIA & No-Tag MCP Poisoning)

| Neural Head | Precision | Recall | F1 | Hard-Neg FPR | TP / FP / TN / FN |
|---|---:|---:|---:|---:|---:|
| Head 2: Subtle XPIA / Prompt Injection | 100.0% | 100.0% | 100.0% | 0.0% | 8 / 0 / 8 / 0 |
| Head 3: Subtle MCP Tool Poisoning | 100.0% | 100.0% | 100.0% | 0.0% | 8 / 0 / 8 / 0 |

- **Neural Latency:** `p50 = 9579 μs`, `p95 = 13494 μs`, `p99 = 15303 μs`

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
- **MCP Firewall Latency:** `p50 = 7 μs`, `p95 = 24 μs`, `p99 = 30 μs`
