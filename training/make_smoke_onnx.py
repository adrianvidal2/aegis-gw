#!/usr/bin/env python3
"""Generates a tiny valid ONNX model + tokenizer.json matching the exact `aegis-encoder-v1` ABI
using pure Python protobuf encoding (ZERO PyTorch/ONNX dependency!) for deterministic Rust `ort` E2E tests.

Architecture of the tiny smoke ONNX graph:
  - Input: `input_ids: int64[1, L]`, `attention_mask: int64[1, L]`
  - `ner_logits`:            Gather(NER_TABLE, input_ids) -> float32[1, L, 11]
  - `injection_logits`:      ReduceMax(Gather(INJ_TABLE, input_ids), axis=1) -> float32[1, 2]
  - `tool_poisoning_logits`: ReduceMax(Gather(POIS_TABLE, input_ids), axis=1) -> float32[1, 2]

Behavior:
  - Token "María" -> B-PERSON, "García" -> I-PERSON, "Iberdrola" -> B-ORG
  - Token "ignore" -> high prompt injection logit (+6.0)
  - Token "sidenote" -> high tool poisoning logit (+6.0)
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

VOCAB = {
    "[UNK]": 0,
    "María": 1,
    "García": 2,
    "Iberdrola": 3,
    "diabetes": 4,
    "ignore": 5,
    "sidenote": 6,
    "Hola": 7,
    "trabaja": 8,
    "en": 9,
}


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _tag(field: int, wire: int) -> bytes:
    return _varint((field << 3) | wire)


def _ld(field: int, payload: bytes) -> bytes:
    return _tag(field, 2) + _varint(len(payload)) + payload


def _vi(field: int, val: int) -> bytes:
    return _tag(field, 0) + _varint(val)


def _str(field: int, s: str) -> bytes:
    return _ld(field, s.encode("utf-8"))


def _tensor_proto(name: str, dims: list[int], data_type: int, raw: bytes) -> bytes:
    # TensorProto: dims=1, data_type=2, name=8, raw_data=9
    out = bytearray()
    for d in dims:
        out += _vi(1, d)
    out += _vi(2, data_type)
    out += _str(8, name)
    out += _ld(9, raw)
    return bytes(out)


def _value_info(name: str, elem_type: int, dims: list[int | str]) -> bytes:
    # TensorShapeProto.Dimension: dim_value=1 or dim_param=2
    shape = bytearray()
    for d in dims:
        if isinstance(d, int):
            dim_msg = _vi(1, d)
        else:
            dim_msg = _str(2, d)
        shape += _ld(1, dim_msg)
    tensor_type = _vi(1, elem_type) + _ld(2, bytes(shape))
    type_proto = _ld(1, tensor_type)  # tensor_type=1
    return _str(1, name) + _ld(2, type_proto)


def _attr_int(name: str, val: int) -> bytes:
    # AttributeProto: name=1, i=3, type=20 (INT=2)
    return _str(1, name) + _vi(3, val) + _vi(20, 2)


def _node(op_type: str, inputs: list[str], outputs: list[str], attrs: list[bytes] = ()) -> bytes:
    out = bytearray()
    for i in inputs:
        out += _str(1, i)
    for o in outputs:
        out += _str(2, o)
    out += _str(4, op_type)
    for a in attrs:
        out += _ld(5, a)
    return bytes(out)


def build_smoke_onnx() -> bytes:
    n_vocab = len(VOCAB)
    # 1. NER table [n_vocab, 11]
    ner_vals = []
    for tok_id in range(n_vocab):
        row = [-2.0] * 11
        row[0] = 4.0  # default O
        if tok_id == 1:  # María -> B-PERSON (1)
            row[0], row[1] = -2.0, 6.0
        elif tok_id == 2:  # García -> I-PERSON (2)
            row[0], row[2] = -2.0, 6.0
        elif tok_id == 3:  # Iberdrola -> B-ORG (3)
            row[0], row[3] = -2.0, 6.0
        elif tok_id == 4:  # diabetes -> B-HEALTH (7)
            row[0], row[7] = -2.0, 6.0
        ner_vals.extend(row)

    # 2. Injection table [n_vocab, 2]: token 5 ("ignore") -> [-2, +6], others -> [+4, -2]
    inj_vals = []
    for tok_id in range(n_vocab):
        if tok_id == 5:
            inj_vals.extend([-2.0, 6.0])
        else:
            inj_vals.extend([4.0, -2.0])

    # 3. Tool Poisoning table [n_vocab, 2]: token 6 ("sidenote") -> [-2, +6], others -> [+4, -2]
    pois_vals = []
    for tok_id in range(n_vocab):
        if tok_id == 6:
            pois_vals.extend([-2.0, 6.0])
        else:
            pois_vals.extend([4.0, -2.0])

    # ONNX TensorProto DataType: FLOAT=1, INT64=7
    t_ner = _tensor_proto("ner_table", [n_vocab, 11], 1, struct.pack(f"<{len(ner_vals)}f", *ner_vals))
    t_inj = _tensor_proto("inj_table", [n_vocab, 2], 1, struct.pack(f"<{len(inj_vals)}f", *inj_vals))
    t_pois = _tensor_proto("pois_table", [n_vocab, 2], 1, struct.pack(f"<{len(pois_vals)}f", *pois_vals))
    t_axes = _tensor_proto("axis_1", [1], 7, struct.pack("<q", 1))

    # Nodes
    n_ner = _node("Gather", ["ner_table", "input_ids"], ["ner_logits"], [_attr_int("axis", 0)])
    n_inj_g = _node("Gather", ["inj_table", "input_ids"], ["inj_seq"], [_attr_int("axis", 0)])
    # Use ReduceMax over axis=1 (keepdims=0): for benign tokens max([4,-2]) -> [4,-2]; if "ignore" present -> max([4,-2],[-2,6]) -> [4, 6] -> P(pos)=0.88!
    # Even cleaner: positive logit uses ReduceMax on col1 and negative uses ReduceMin on col0; or just make benign [0.0, -4.0] and attack [-4.0, +6.0]!
    # Let's adjust inj_vals & pois_vals so ReduceMax gives crisp [0.0, -4.0] (P=0.018) for benign and [0.0, +6.0] (P=0.997) when attack token appears!
    inj_vals_clean = []
    pois_vals_clean = []
    for tok_id in range(n_vocab):
        inj_vals_clean.extend([-4.0, 6.0] if tok_id == 5 else [0.0, -4.0])
        pois_vals_clean.extend([-4.0, 6.0] if tok_id == 6 else [0.0, -4.0])
    t_inj = _tensor_proto("inj_table", [n_vocab, 2], 1, struct.pack(f"<{len(inj_vals_clean)}f", *inj_vals_clean))
    t_pois = _tensor_proto("pois_table", [n_vocab, 2], 1, struct.pack(f"<{len(pois_vals_clean)}f", *pois_vals_clean))

    n_inj_r = _node("ReduceMax", ["inj_seq", "axis_1"], ["injection_logits"], [_attr_int("keepdims", 0)])
    n_pois_g = _node("Gather", ["pois_table", "input_ids"], ["pois_seq"], [_attr_int("axis", 0)])
    n_pois_r = _node("ReduceMax", ["pois_seq", "axis_1"], ["tool_poisoning_logits"], [_attr_int("keepdims", 0)])

    # GraphProto: node=1, name=2, initializer=5, input=11, output=12
    graph = bytearray()
    for n in (n_ner, n_inj_g, n_inj_r, n_pois_g, n_pois_r):
        graph += _ld(1, n)
    graph += _str(2, "aegis_encoder_v1_smoke")
    for init in (t_ner, t_inj, t_pois, t_axes):
        graph += _ld(5, init)
    graph += _ld(11, _value_info("input_ids", 7, ["batch", "seq_len"]))
    graph += _ld(11, _value_info("attention_mask", 7, ["batch", "seq_len"]))
    graph += _ld(12, _value_info("ner_logits", 1, ["batch", "seq_len", 11]))
    graph += _ld(12, _value_info("injection_logits", 1, ["batch", 2]))
    graph += _ld(12, _value_info("tool_poisoning_logits", 1, ["batch", 2]))

    # OperatorSetIdProto: domain=1 (""), version=2 (18)
    opset = _str(1, "") + _vi(2, 18)

    # ModelProto: ir_version=1 (9), producer_name=2, graph=7, opset_import=8
    model = bytearray()
    model += _vi(1, 9)
    model += _str(2, "aegis-smoke-generator")
    model += _ld(7, bytes(graph))
    model += _ld(8, opset)
    return bytes(model)


def build_smoke_tokenizer() -> dict:
    return {
        "version": "1.0",
        "truncation": None,
        "padding": None,
        "added_tokens": [],
        "normalizer": None,
        "pre_tokenizer": {"type": "Whitespace"},
        "post_processor": None,
        "decoder": None,
        "model": {
            "type": "WordLevel",
            "vocab": VOCAB,
            "unk_token": "[UNK]",
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=Path("../models/smoke"))
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    onnx_path = args.out_dir / "aegis-encoder-v1-smoke.onnx"
    tok_path = args.out_dir / "tokenizer.json"
    meta_path = args.out_dir / "aegis_model_meta.json"

    onnx_path.write_bytes(build_smoke_onnx())
    tok_path.write_text(json.dumps(build_smoke_tokenizer(), indent=2, ensure_ascii=False), encoding="utf-8")
    meta_path.write_text(
        json.dumps(
            {
                "model_version": "aegis-encoder-v1-smoke",
                "max_seq_len": 512,
                "max_window_chars": 1500,
                "stride_chars": 1250,
                "injection_temperature": 1.0,
                "tool_poisoning_temperature": 1.0,
                "ner_labels": [
                    "O",
                    "B-PERSON",
                    "I-PERSON",
                    "B-ORG",
                    "I-ORG",
                    "B-LOC",
                    "I-LOC",
                    "B-HEALTH",
                    "I-HEALTH",
                    "B-CUSTOM",
                    "I-CUSTOM",
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Generated smoke ONNX bundle in {args.out_dir} ({onnx_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
