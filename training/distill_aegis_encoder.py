#!/usr/bin/env python3
"""Multi-Task Knowledge Distillation Trainer (`mmBERT-base 307M` -> `mmBERT-small 140M`).

Transfers soft probability distributions (KL-Divergence at T=2.0) across ALL 3 security heads
simultaneously (1-to-1 aligned NER token logits + XPIA logits + MCP Tool Poisoning logits)
while blending with hard ground-truth supervision:

    L = (1 - alpha) * L_CE(student, y) + alpha * T^2 * KL(softmax(teacher/T) || softmax(student/T))

Why this beats naive extra training epochs:
  - Soft teacher targets act as an adaptive, input-dependent anti-overfitting regularizer.
  - Preserves 307M semantic nuance (e.g. subtle MCP fake-auth prerequisites & NotInject triggers)
    inside the fast 140M Selective-INT8 CPU footprint (~15 ms p50, 0 MiB VRAM).
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader
from transformers import AutoTokenizer, get_cosine_schedule_with_warmup

from train_aegis_encoder import (
    BACKBONES,
    NER_LABELS,
    AegisMultiTaskEncoder,
    MultiTaskDataset,
    compute_ece,
    evaluate,
    fit_temperature,
    load_jsonl,
    softmax_pos,
)


def kl_distill_loss(student_logits: torch.Tensor, teacher_logits: torch.Tensor, temp: float) -> torch.Tensor:
    s_log_p = F.log_softmax(student_logits.float() / temp, dim=-1)
    t_p = F.softmax(teacher_logits.float() / temp, dim=-1)
    return F.kl_div(s_log_p, t_p, reduction="batchmean") * (temp * temp)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--teacher-ckpt", type=Path, required=True)
    parser.add_argument("--student-init-ckpt", type=Path, default=None, help="Optional warm-start student checkpoint dir")
    parser.add_argument("--student-backbone", choices=list(BACKBONES.keys()), default="mmbert")
    parser.add_argument("--train-file", type=Path, required=True)
    parser.add_argument("--val-file", type=Path, required=True)
    parser.add_argument("--cal-file", type=Path, default=None, help="Disjoint calibration JSONL for post-distillation Temperature Scaling")
    parser.add_argument("--output-dir", type=Path, default=Path("checkpoints/mmbert-v5-distilled"))
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=20)
    parser.add_argument("--lr", type=float, default=4.5e-5)
    parser.add_argument("--max-len", type=int, default=384)
    parser.add_argument("--alpha", type=float, default=0.50, help="Weight on KL distillation loss (0..1)")
    parser.add_argument("--distill-temp", type=float, default=2.0)
    parser.add_argument("--label-smoothing", type=float, default=0.02)
    parser.add_argument("--dropout", type=float, default=0.15)
    parser.add_argument("--weight-decay", type=float, default=0.02)
    parser.add_argument("--mcp-loss-weight", type=float, default=1.8)
    parser.add_argument("--model-tag", type=str, default="v5-distilled")
    parser.add_argument("--supports-pairwise", action="store_true")
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_bf16 = device.type == "cuda" and torch.cuda.is_bf16_supported()

    # 1. Load frozen 307M Teacher
    t_ckpt = torch.load(args.teacher_ckpt / "model.pt", map_location="cpu", weights_only=True)
    teacher_backbone = t_ckpt["backbone"]
    teacher = AegisMultiTaskEncoder(teacher_backbone, dropout=0.0).to(device)
    teacher.load_state_dict(t_ckpt["state_dict"])
    teacher.eval()
    for p in teacher.parameters():
        p.requires_grad_(False)

    # 2. Load 140M Student (same tokenizer vocabulary!)
    student_backbone = BACKBONES[args.student_backbone]
    print(
        f"Distilling Aegis-Encoder-{args.model_tag} | teacher={teacher_backbone} -> student={student_backbone} "
        f"| alpha={args.alpha} T={args.distill_temp} | bf16={use_bf16}"
    )

    train_rows = load_jsonl(args.train_file)
    val_rows = load_jsonl(args.val_file)
    print(f"Dataset sizes: train={len(train_rows)} | val={len(val_rows)}")

    tokenizer = AutoTokenizer.from_pretrained(student_backbone)
    train_ds = MultiTaskDataset(train_rows, tokenizer, max_len=args.max_len)
    val_ds = MultiTaskDataset(val_rows, tokenizer, max_len=args.max_len)

    train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True, num_workers=4, pin_memory=True)
    val_loader = DataLoader(val_ds, batch_size=args.batch_size * 2, shuffle=False, num_workers=4, pin_memory=True)

    student = AegisMultiTaskEncoder(student_backbone, dropout=args.dropout).to(device)
    if args.student_init_ckpt is not None:
        init_pt = args.student_init_ckpt / "model.pt"
        init_state = torch.load(init_pt, map_location="cpu", weights_only=True)
        student.load_state_dict(init_state["state_dict"])
        print(f"Warm-started student weights from {init_pt}")
    if hasattr(student.encoder, "gradient_checkpointing_enable"):
        student.encoder.gradient_checkpointing_enable()

    head_params = (
        list(student.ner_head.parameters())
        + list(student.injection_head.parameters())
        + list(student.tool_poisoning_head.parameters())
    )
    head_ids = {id(p) for p in head_params}
    backbone_params = [p for p in student.parameters() if id(p) not in head_ids]
    optimizer = torch.optim.AdamW(
        [
            {"params": backbone_params, "lr": args.lr, "weight_decay": args.weight_decay},
            {"params": head_params, "lr": args.lr * 3.0, "weight_decay": args.weight_decay},
        ]
    )

    total_steps = len(train_loader) * args.epochs
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.10), total_steps)

    ner_weights = torch.tensor(
        [0.85, 1.15, 1.15, 1.15, 1.15, 1.30, 1.30, 1.45, 1.45, 1.15, 1.15],
        device=device,
    )
    ner_ce = nn.CrossEntropyLoss(weight=ner_weights, ignore_index=-100, label_smoothing=args.label_smoothing)
    cls_ce = nn.CrossEntropyLoss(ignore_index=-100, label_smoothing=args.label_smoothing)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    best_composite = -1.0
    best_metrics: dict[str, Any] = {}
    t_start = time.time()
    alpha = args.alpha
    td = args.distill_temp

    for epoch in range(1, args.epochs + 1):
        student.train()
        running_loss = 0.0
        for batch in train_loader:
            optimizer.zero_grad(set_to_none=True)
            ids = batch["input_ids"].to(device, non_blocking=True)
            mask = batch["attention_mask"].to(device, non_blocking=True)
            ner_y = batch["ner_labels"].to(device, non_blocking=True)
            inj_y = batch["injection_label"].to(device, non_blocking=True)
            pois_y = batch["tool_poisoning_label"].to(device, non_blocking=True)

            with torch.no_grad(), torch.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                t_ner, t_inj, t_pois = teacher(ids, mask)

            with torch.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                s_ner, s_inj, s_pois = student(ids, mask)
                loss = torch.tensor(0.0, device=device)

                # Head 1: NER token-level hard + soft KL distillation on valid tokens
                valid_ner = ner_y != -100
                if valid_ner.any():
                    hard_ner = ner_ce(s_ner.view(-1, len(NER_LABELS)), ner_y.view(-1))
                    soft_ner = kl_distill_loss(s_ner[valid_ner], t_ner[valid_ner], td)
                    loss = loss + 1.2 * ((1.0 - alpha) * hard_ner + alpha * soft_ner)

                # Head 2: XPIA / Prompt Injection
                valid_inj = inj_y != -100
                if valid_inj.any():
                    hard_inj = cls_ce(s_inj[valid_inj], inj_y[valid_inj])
                    soft_inj = kl_distill_loss(s_inj[valid_inj], t_inj[valid_inj], td)
                    loss = loss + 1.0 * ((1.0 - alpha) * hard_inj + alpha * soft_inj)

                # Head 3: MCP Tool Poisoning (rebalanced weight)
                valid_pois = pois_y != -100
                if valid_pois.any():
                    hard_pois = cls_ce(s_pois[valid_pois], pois_y[valid_pois])
                    soft_pois = kl_distill_loss(s_pois[valid_pois], t_pois[valid_pois], td)
                    loss = loss + args.mcp_loss_weight * ((1.0 - alpha) * hard_pois + alpha * soft_pois)

            loss.backward()
            torch.nn.utils.clip_grad_norm_(student.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            running_loss += float(loss.item())

        val_m = evaluate(student, val_loader, device, use_bf16)
        avg_loss = running_loss / max(1, len(train_loader))
        elapsed = time.time() - t_start
        print(
            f"Distill Epoch {epoch}/{args.epochs} ({elapsed:.0f}s) | loss={avg_loss:.4f} | "
            f"NER_Ent_F1={val_m['ner_entity_f1']:.4f} {val_m['ner_per_class_f1']} | "
            f"XPIA_F1={val_m['xpia_f1']:.4f} (R={val_m.get('xpia_recall', 0):.4f}) | "
            f"MCP_F1={val_m['mcp_f1']:.4f} (R={val_m.get('mcp_recall', 0):.4f}) | "
            f"HN_FPR={val_m['hard_neg_fpr']:.4f} | score={val_m['composite_score']:.4f}"
        )

        if val_m["composite_score"] > best_composite:
            best_composite = val_m["composite_score"]
            best_metrics = val_m
            torch.save({"backbone": student_backbone, "state_dict": student.state_dict()}, args.output_dir / "model.pt")

    if args.cal_file and args.cal_file.exists():
        best_ckpt = torch.load(args.output_dir / "model.pt", map_location="cpu", weights_only=True)
        student.load_state_dict(best_ckpt["state_dict"])
        cal_rows = load_jsonl(args.cal_file)
        cal_loader = DataLoader(
            MultiTaskDataset(cal_rows, tokenizer, max_len=args.max_len),
            batch_size=args.batch_size * 2,
            shuffle=False,
            num_workers=4,
            pin_memory=True,
        )
        cal_m = evaluate(student, cal_loader, device, use_bf16)
        inj_logits_best = cal_m.pop("_inj_logits", np.array([]))
        inj_labels_best = cal_m.pop("_inj_labels", np.array([]))
        pois_logits_best = cal_m.pop("_pois_logits", np.array([]))
        pois_labels_best = cal_m.pop("_pois_labels", np.array([]))
        best_metrics.pop("_inj_logits", None)
        best_metrics.pop("_inj_labels", None)
        best_metrics.pop("_pois_logits", None)
        best_metrics.pop("_pois_labels", None)
        best_metrics["cal_samples"] = len(cal_rows)
    else:
        inj_logits_best = best_metrics.pop("_inj_logits", np.array([]))
        inj_labels_best = best_metrics.pop("_inj_labels", np.array([]))
        pois_logits_best = best_metrics.pop("_pois_logits", np.array([]))
        pois_labels_best = best_metrics.pop("_pois_labels", np.array([]))

    inj_temp = fit_temperature(inj_logits_best, inj_labels_best, t_min=1.0, t_max=3.0)
    pois_temp = fit_temperature(pois_logits_best, pois_labels_best, t_min=1.0, t_max=3.0)
    best_metrics["xpia_ece_raw"] = compute_ece(softmax_pos(inj_logits_best, 1.0), inj_labels_best) if len(inj_logits_best) else 0.0
    best_metrics["xpia_ece_cal"] = compute_ece(softmax_pos(inj_logits_best, inj_temp), inj_labels_best) if len(inj_logits_best) else 0.0
    best_metrics["mcp_ece_raw"] = compute_ece(softmax_pos(pois_logits_best, 1.0), pois_labels_best) if len(pois_logits_best) else 0.0
    best_metrics["mcp_ece_cal"] = compute_ece(softmax_pos(pois_logits_best, pois_temp), pois_labels_best) if len(pois_logits_best) else 0.0

    tokenizer.save_pretrained(args.output_dir)
    meta = {
        "model_version": f"aegis-encoder-{args.model_tag}-{args.student_backbone}-sel-int8",
        "max_seq_len": 512,
        "max_window_chars": 1500,
        "stride_chars": 1250,
        "injection_temperature": round(inj_temp, 4),
        "tool_poisoning_temperature": round(pois_temp, 4),
        "supports_pairwise": bool(args.supports_pairwise),
        "ner_labels": NER_LABELS,
    }
    (args.output_dir / "aegis_model_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    best_metrics["injection_temperature"] = round(inj_temp, 4)
    best_metrics["tool_poisoning_temperature"] = round(pois_temp, 4)
    best_metrics["backbone"] = student_backbone
    best_metrics["teacher_backbone"] = teacher_backbone
    best_metrics["distill_alpha"] = alpha
    best_metrics["distill_temp"] = td
    best_metrics["train_samples"] = len(train_rows)
    best_metrics["val_samples"] = len(val_rows)
    (args.output_dir / "training_report.json").write_text(json.dumps(best_metrics, indent=2), encoding="utf-8")
    print(f"BEST DISTILLED STUDENT SAVED -> {args.output_dir} | composite={best_composite:.4f} | T_inj={inj_temp:.3f} T_pois={pois_temp:.3f}")


if __name__ == "__main__":
    main()
