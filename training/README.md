# `training/` — Pipeline Deep-Tech de Entrenamiento y Destilación en Blackwell (`sm_120`)

Pipeline reproducible y comercialmente limpio (`Apache-2.0` / `MIT` / `CC-BY-4.0`, cero datasets NC) para construir datasets cero-fugas (*Group-Split*), entrenar **`Aegis-Encoder-v5-distilled`** (3 cabezas simultáneas: **NER Europeo/Clínico GDPR Art. 9**, **XPIA / Prompt Injection** y **MCP Tool Poisoning**) en NVIDIA RTX 5070 Ti (`12 GiB VRAM, sm_120`), destilar de Teacher `307M` (`mmBERT-base`) a Student `140M` (`mmBERT-small`), calibrar temperaturas y exportar a **Selective Mixed-Precision INT8 ONNX** (`171.9 MiB`, **`0 MiB VRAM` en inferencia CPU**).

## Contrato ONNX ABI (`aegis-encoder-v1`)
- **Entradas:** `input_ids: int64[batch, seq_len]`, `attention_mask: int64[batch, seq_len]`
- **Salidas:**
  - `ner_logits: float32[batch, seq_len, 11]` (`O`, `B/I-PERSON`, `B/I-ORG`, `B/I-LOC`, `B/I-HEALTH`, `B/I-CUSTOM`)
  - `injection_logits: float32[batch, 2]` (`[benign, injection]`)
  - `tool_poisoning_logits: float32[batch, 2]` (`[benign, tool_poisoning]`)

## 1. Preparar entorno con `uv` (Blackwell CUDA 12.8)

```bash
cd training
uv venv .venv --python 3.12
source .venv/bin/activate
uv pip install --index-url https://download.pytorch.org/whl/cu128 torch
uv pip install transformers accelerate datasets onnx onnxruntime scikit-learn numpy httpx
```

## 2. Construir el corpus `v5` cero-fugas (Group-Split, licencias comerciales)

Integra fuentes comerciales (`MEDDOCAN` ES clínico, `Nemotron-PII`, `Gretel Finance ES/EN`, `safe-guard`, `neuralchemy`, `deepset`, `jackhhao`, `NotInject one+two`) junto a bloques contrastivos quirúrgicos (prerrequisitos falsos MCP, JSON tool-response XPIA y hard-negatives multi-trigger), verificando **0 duplicados** y **0 solapamiento de `group_id`** entre `train` y `val`.

```bash
.venv/bin/python -u build_production_dataset.py --out-dir data/v5 --seed 42
```

## 3. Entrenamiento Teacher `307M` + Destilación KL a Student `140M`

```bash
# Etapa 1: Teacher mmBERT-base (307M, bf16 + gradient checkpointing)
.venv/bin/python -u train_aegis_encoder.py \
  --backbone mmbert-base \
  --train-file data/v5/train.jsonl \
  --val-file data/v5/val.jsonl \
  --output-dir checkpoints/mmbert-base-v5-teacher \
  --epochs 3 --batch-size 16 --grad-accum 2 --lr 3e-5 \
  --max-len 384 --mcp-loss-weight 1.8 --model-tag v5-teacher

# Etapa 2: Destilación KL multi-tarea (T=2.0, alpha=0.50) -> Student mmBERT-small (140M)
.venv/bin/python -u distill_aegis_encoder.py \
  --teacher-dir checkpoints/mmbert-base-v5-teacher \
  --student-backbone mmbert \
  --train-file data/v5/train.jsonl \
  --val-file data/v5/val.jsonl \
  --output-dir checkpoints/mmbert-v5-distilled \
  --epochs 3 --batch-size 24 --grad-accum 1 --lr 4e-5 \
  --max-len 384 --temp 2.0 --alpha 0.50 --mcp-loss-weight 1.8
```

## 4. Exportación Selective Mixed-Precision INT8 + Auditoría Ciega Externa

`export_onnx_int8.py` excluye automáticamente las proyecciones GeGLU/Attention `Wo` y cabezas de salida sensibles a *outliers* en ModernBERT, preservando precisión FP32 en CPU (`0 MiB VRAM`):

```bash
.venv/bin/python -u export_onnx_int8.py \
  --checkpoint checkpoints/mmbert-v5-distilled \
  --out-dir ../models/aegis-encoder-v5 \
  --threads 3 \
  --model-version aegis-encoder-v5-distilled-mmbert-sel-int8

# Batería ciega externa (MEDDOCAN test, Gretel test, Lakera Gandalf, SPML, InjecAgent, NotInject_three, MCPTox AAAI-26)
.venv/bin/python -u eval_external_benchmarks.py \
  --model-dir ../models/aegis-encoder-v5 \
  --threads 6 \
  --json-out ../docs/EXTERNAL_BENCHMARK_V5.json
```

Después activa `[semantic]` en tu `aegis-gw.toml` apuntando a `models/aegis-encoder-v5/aegis-encoder-v1-int8.onnx`, `tokenizer.json` y `aegis_model_meta.json`.
