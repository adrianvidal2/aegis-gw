# `training/` — Pipeline Deep-Tech de Entrenamiento en Blackwell (`sm_120`)

Pipeline reproducible para generar datos sintéticos bilingües (ES/EN), entrenar **`Aegis-Encoder-v1`** (3 cabezas simultáneas: **NER Europeo/GDPR**, **XPIA / Prompt Injection** y **MCP Tool Poisoning**) en tu GPU **RTX 5070 Ti (`12 GiB VRAM, sm_120`)**, calibrar temperaturas y exportar un modelo **ONNX INT8** listo para `crates/aegis-tier1` con **0 MiB de VRAM en inferencia**.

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
uv pip install transformers accelerate onnx onnxruntime scikit-learn numpy httpx
```

## 2. Generar dataset sintético ES/EN (Offline o amplificado con Basalt local a 0 €)

```bash
# Modo rápido determinista + mutaciones (8.000 muestras en < 3 segundos)
python generate_synthetic_dataset.py --out data/aegis_multitask.jsonl --count 8000

# O amplificado con tu LLM local en Basalt (127.0.0.1:8080)
python generate_synthetic_dataset.py \
  --out data/aegis_multitask_basalt.jsonl \
  --count 12000 \
  --basalt-url http://127.0.0.1:8080/v1/chat/completions \
  --model qwen4 \
  --llm-samples 2000
```

## 3. Entrenar `Aegis-Encoder-v1` en Blackwell (bf16 + gradient checkpointing)

```bash
# Opción A: mmBERT-small (ModernBERT multilingüe nativo, 140M params, máxima velocidad CPU INT8)
python train_aegis_encoder.py \
  --backbone mmbert \
  --dataset data/aegis_multitask.jsonl \
  --output-dir checkpoints/mmbert-v1 \
  --epochs 3 \
  --batch-size 16

# Opción B: XLM-RoBERTa-base (o EuroBERT-210m con transformers 4.x)
python train_aegis_encoder.py \
  --backbone xlmr \
  --dataset data/aegis_multitask.jsonl \
  --output-dir checkpoints/xlmr-v1 \
  --epochs 3 \
  --batch-size 16
```

## 4. Exportar a ONNX INT8 + Benchmark CPU (0 MiB VRAM)

```bash
python export_onnx_int8.py \
  --checkpoint checkpoints/eurobert-v1 \
  --out-dir ../models/aegis-encoder-v1 \
  --threads 3
```

Después activa `[semantic]` en tu `aegis-gw.toml` apuntando a `models/aegis-encoder-v1/aegis-encoder-v1-int8.onnx`, `tokenizer.json` y `aegis_model_meta.json`.
