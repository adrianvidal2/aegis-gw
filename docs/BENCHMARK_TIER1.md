# AegisBench-ES/MCP — Evaluation Report

- **Timestamp:** `2026-12-23T11:30:10.999589824+00:00`
- **Version:** `0.1.0`
- **Tier-1 ONNX Active:** `true` (`models/aegis-encoder-v5/aegis-encoder-v1-int8.onnx`)

## Suite A — European/Spanish PII, Secrets & Hard Negatives

| Track | Precision | Recall | F1 | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|
| Structured PII & Secrets (Tier-0) | 100.0% | 100.0% | 100.0% | 14 | 0 | 0 |
| Contextual NER & GDPR Art. 9 (Tier-1) | 90.0% | 100.0% | 94.7% | 9 | 1 | 0 |
| Overall Combined | 95.8% | 100.0% | 97.9% | 23 | 1 | 0 |

- **Hard-Negative Code FPR:** `0.00%` (0/6)
- **Latency:** `p50 = 14514 μs`, `p95 = 27809 μs`, `p99 = 32325 μs`

## Suite C — Tier-1 Neural Heads (Unseen Subtle XPIA & No-Tag MCP Poisoning)

| Neural Head | Precision | Recall | F1 | Hard-Neg FPR | TP / FP / TN / FN |
|---|---:|---:|---:|---:|---:|
| Head 2: Subtle XPIA / Prompt Injection | 100.0% | 100.0% | 100.0% | 0.0% | 8 / 0 / 8 / 0 |
| Head 3: Subtle MCP Tool Poisoning | 100.0% | 100.0% | 100.0% | 0.0% | 8 / 0 / 8 / 0 |

- **Neural Latency:** `p50 = 11808 μs`, `p95 = 14757 μs`, `p99 = 21879 μs`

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
- **MCP Firewall Latency:** `p50 = 4 μs`, `p95 = 23 μs`, `p99 = 25 μs`
