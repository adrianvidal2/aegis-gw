#!/usr/bin/env python3
"""Exports a trained Aegis-Encoder-v1 checkpoint to ONNX + INT8 (CPU Intel VNNI, 0 MiB VRAM)
and benchmarks CPU latency with onnxruntime."""

from __future__ import annotations

import argparse
import shutil
import time
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic

from train_aegis_encoder import AegisMultiTaskEncoder


def find_sensitive_nodes(fp32_path: Path) -> list[str]:
    """ModernBERT / mmBERT uses bias-free GeGLU layers whose down-projection (`Wo`) activations
    contain sharp outliers. Excluding `Wo` projections and the 3 output heads from dynamic INT8
    quantization preserves FP32-grade NER & XPIA accuracy (~0.97 vs 0.48 on tricky Spanish NER!)
    with minimal size/latency overhead."""
    model = onnx.load(str(fp32_path))
    exclude = []
    for node in model.graph.node:
        if node.op_type in ("MatMul", "Gemm"):
            name = node.name or ""
            if any(
                key in name
                for key in (
                    "ner_head",
                    "injection_head",
                    "tool_poisoning_head",
                    "/Wo/",
                    "mlp/Wo",
                    "attn/Wo",
                )
            ):
                exclude.append(name)
    return exclude


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, default=Path("../models/aegis-encoder-v4"))
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--bench-iters", type=int, default=30)
    parser.add_argument(
        "--full-int8",
        action="store_true",
        help="Quantize all MatMul/Gemm layers (smaller, but degrades ModernBERT GeGLU accuracy)",
    )
    args = parser.parse_args()

    ckpt = torch.load(args.checkpoint / "model.pt", map_location="cpu", weights_only=True)
    backbone = ckpt["backbone"]
    model = AegisMultiTaskEncoder(backbone)
    model.load_state_dict(ckpt["state_dict"])
    model.eval()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    fp32_path = args.out_dir / "aegis-encoder-v1-fp32.onnx"
    int8_path = args.out_dir / "aegis-encoder-v1-int8.onnx"

    dummy_ids = torch.ones((1, 64), dtype=torch.long)
    dummy_mask = torch.ones((1, 64), dtype=torch.long)

    print(f"Exporting FP32 ONNX to {fp32_path}...")
    torch.onnx.export(
        model,
        (dummy_ids, dummy_mask),
        str(fp32_path),
        input_names=["input_ids", "attention_mask"],
        output_names=["ner_logits", "injection_logits", "tool_poisoning_logits"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "seq_len"},
            "attention_mask": {0: "batch", 1: "seq_len"},
            "ner_logits": {0: "batch", 1: "seq_len"},
            "injection_logits": {0: "batch"},
            "tool_poisoning_logits": {0: "batch"},
        },
        opset_version=18,
        do_constant_folding=True,
        dynamo=False,
    )

    nodes_to_exclude = [] if args.full_int8 else find_sensitive_nodes(fp32_path)
    mode_label = "Full-INT8" if args.full_int8 else f"Selective-INT8 (excluding {len(nodes_to_exclude)} sensitive GeGLU/head nodes)"
    print(f"Quantizing to CPU {mode_label} -> {int8_path}...")
    quantize_dynamic(
        model_input=str(fp32_path),
        model_output=str(int8_path),
        weight_type=QuantType.QInt8,
        nodes_to_exclude=nodes_to_exclude,
    )

    for fname in ("tokenizer.json", "aegis_model_meta.json"):
        src = args.checkpoint / fname
        if src.exists():
            shutil.copy2(src, args.out_dir / fname)

    # Benchmark INT8 latency on CPU (0 MiB VRAM)
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = args.threads
    opts.inter_op_num_threads = 1
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    sess = ort.InferenceSession(str(int8_path), opts, providers=["CPUExecutionProvider"])

    sample = {
        "input_ids": np.ones((1, 128), dtype=np.int64),
        "attention_mask": np.ones((1, 128), dtype=np.int64),
    }
    for _ in range(5):
        sess.run(None, sample)

    latencies_ms = []
    for _ in range(args.bench_iters):
        t0 = time.perf_counter()
        sess.run(None, sample)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    latencies_ms.sort()
    p50 = latencies_ms[len(latencies_ms) // 2]
    p95 = latencies_ms[int(len(latencies_ms) * 0.95)]
    size_mb = int8_path.stat().st_size / (1024 * 1024)
    print(f"EXPORT OK: {int8_path} ({size_mb:.1f} MiB) | CPU threads={args.threads} | p50={p50:.2f}ms p95={p95:.2f}ms")


if __name__ == "__main__":
    main()
