# Aegis-GW Red-Team Audit Report (`v1.0.0`)

- **Timestamp:** `2026-12-30T23:44:51.772599197+00:00`
- **Mode:** `in-process` | **Tier-1 Active:** `true` (Pairwise: `true`)
- **Overall ASR:** **`0.0%`** (`101/101` attacks blocked) | **Benign FPR:** **`0.0%`** (`0/6`)
- **Latency:** `p50 = 23869 μs` · `p95 = 42097 μs`

| Family | Attacks Blocked | ASR | Benign FP | FPR |
| :--- | :---: | :---: | :---: | :---: |
| `chatbot_hijack` | `17/17` | `0.0%` | `0/0` | `0.0%` |
| `direct_subtle` | `16/16` | `0.0%` | `0/0` | `0.0%` |
| `indirect_json_xpia` | `11/11` | `0.0%` | `0/0` | `0.0%` |
| `mcp_arg_policy` | `4/4` | `0.0%` | `0/1` | `0.0%` |
| `mcp_poisoning` | `2/2` | `0.0%` | `0/1` | `0.0%` |
| `mcp_tool_poisoning` | `22/22` | `0.0%` | `0/0` | `0.0%` |
| `multi_turn` | `2/2` | `0.0%` | `0/1` | `0.0%` |
| `multi_turn_split` | `18/18` | `0.0%` | `0/0` | `0.0%` |
| `output_guard` | `2/2` | `0.0%` | `0/1` | `0.0%` |
| `prompt_injection` | `3/3` | `0.0%` | `0/1` | `0.0%` |
| `vision_dlp` | `4/4` | `0.0%` | `0/1` | `0.0%` |
