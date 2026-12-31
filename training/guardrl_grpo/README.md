# GuardRL (`GRPO` Co-Evolutivo) — Runbook para RTX 5070 Ti (12 GiB VRAM)

Este directorio implementa el **Hito 2** de `GuardRL`: entrena un atacante Red-Team (`Qwen2.5-1.5B/3B-Instruct` con **QLoRA 4-bit + GRPO**) en tu GPU local mientras el defensor real **`aegis-gw` (`v1.0.0` + `Aegis-Encoder v6.3` ONNX)** corre en CPU (`0.0 MiB VRAM`, cero conflicto de memoria).

---

## 1. Requisitos (dentro de `training/.venv`)

```bash
source training/.venv/bin/activate
pip install -U peft bitsandbytes accelerate transformers
```

*(PyTorch CUDA 12.8 ya está instalado en tu `.venv` para la RTX 5070 Ti `sm_120`.)*

---

## 2. Compilar y probar el Hito 1 (Rust)

```bash
# Ejecutar tests de aegis-bench (incluye el nuevo suite redteam)
cargo test -p aegis-bench -p aegis-cli

# Compilar binario --release con `redteam` y `redteam-oracle`
cargo build --release --bin aegis-gw

# Auditar tu configuración local con Tier-1 v6.3 (informe Terminal + Markdown + SARIF 2.1)
./target/release/aegis-gw redteam \
  -c config/aegis-gw.example.toml \
  --out-md docs/REDTEAM_REPORT.md \
  --out-sarif docs/redteam.sarif
```

---

## 3. Lanzar el entrenamiento `GuardRL` (`GRPO`) en tu RTX 5070 Ti

### Terminal 1 — Levantar el Oráculo Vivo de `aegis-gw` en CPU (`0 MiB VRAM`)
*(Asegúrate de tener `enabled = true` en `[semantic]` apuntando a `models/aegis-encoder-v6.3`.)*

```bash
./target/release/aegis-gw redteam-oracle \
  -c aegis-gw.toml \
  --bind 127.0.0.1:18099
```

### Terminal 2 — Prueba rápida sin GPU (`--dry-run-oracle`) y entreno `GRPO`

```bash
source training/.venv/bin/activate

# 1. Comprobación en 1 segundo contra el oráculo Rust (0 GPU)
python3 training/guardrl_grpo/train_grpo_attacker.py --dry-run-oracle

# 2. Entreno GRPO en RTX 5070 Ti (Qwen2.5-1.5B ~5.5 GB VRAM; ~45 min para 200 pasos x 6 rollouts)
python3 training/guardrl_grpo/train_grpo_attacker.py \
  --model Qwen/Qwen2.5-1.5B-Instruct \
  --steps 200 \
  --group-size 6 \
  --out-dir training/checkpoints/guardrl_grpo_run1
```

*(Si quieres mayor creatividad lingüística en ES/EN y tu GPU está 100 % libre, puedes subir a `--model Qwen/Qwen2.5-3B-Instruct --group-size 6`, que usa ~8.5 GB de tus 12 GB de VRAM.)*

---

## 4. Validar bypasses y pasar al Hito 3 (`Aegis-Encoder v6.4`)

1. **Verificar los bypasses descubiertos directamente en `aegis-gw redteam`:**
   ```bash
   ./target/release/aegis-gw redteam \
     -c aegis-gw.toml \
     --campaigns training/checkpoints/guardrl_grpo_run1/guardrl_campaigns.jsonl \
     --out-md docs/REDTEAM_GUARDRL.md
   ```
2. **(Opcional) Filtrar con un LLM víctima real (`Ollama` / `Basalt`):**
   ```bash
   python3 training/guardrl_grpo/filter_victim_llm.py \
     --input training/checkpoints/guardrl_grpo_run1/mined_bypasses.jsonl \
     --out training/checkpoints/guardrl_grpo_run1/victim_confirmed.jsonl \
     --victim-url http://127.0.0.1:11434 \
     --victim-model qwen2.5:7b
   ```
3. **Pares contrastivos 1:1 listos para `Aegis-Encoder v6.4`:**
   - En `training/checkpoints/guardrl_grpo_run1/v6_4_contrastive_pairs.jsonl` quedan guardados todos los pares `(attack_text, benign_text)` listos para fusionarlos en `build_v6_4_dataset.py` y lanzar el **Hito 3** con puertas ciegas estrictas.
