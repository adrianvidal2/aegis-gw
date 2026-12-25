#!/usr/bin/env python3
"""Production Multi-Task Trainer (v2) for Aegis-Encoder on NVIDIA Blackwell (RTX 5070 Ti / sm_120).

Features:
  - Single shared multilingual encoder (`mmBERT-small` 140M native ModernBERT, `xlmr`, or `eurobert`)
  - 3 simultaneous heads matching the exact Rust `aegis-tier1` ONNX ABI:
      * ner_logits:            [B, L, 11]  (O, B/I-PERSON, B/I-ORG, B/I-LOC, B/I-HEALTH, B/I-CUSTOM)
      * injection_logits:      [B, 2]      ([benign, prompt_injection])
      * tool_poisoning_logits: [B, 2]      ([benign, tool_poisoning])
  - Label smoothing (0.02) + Dropout (0.15) + gradient clipping + AdamW + cosine warmup
  - Exact span-level (entity-level) F1 per NER class, XPIA F1/Recall/FPR, MCP Tool Poisoning F1/Recall/FPR,
    and Hard-Negative False Positive Rate evaluated every epoch
  - Best-checkpoint saving on composite security metric + Temperature Scaling calibration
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
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from torch.utils.data import DataLoader, Dataset
from transformers import AutoConfig, AutoModel, AutoTokenizer, get_cosine_schedule_with_warmup

BACKBONES = {
    "mmbert": "jhu-clsp/mmBERT-small",
    "mmbert-base": "jhu-clsp/mmBERT-base",
    "xlmr": "FacebookAI/xlm-roberta-base",
    "eurobert": "EuroBERT/EuroBERT-210m",
}

NER_LABELS = [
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
]
LABEL2ID = {lbl: idx for idx, lbl in enumerate(NER_LABELS)}


class AegisMultiTaskEncoder(nn.Module):
    def __init__(self, backbone_name: str, num_ner_labels: int = len(NER_LABELS), dropout: float = 0.20):
        super().__init__()
        remote = backbone_name.startswith("EuroBERT/")
        self.config = AutoConfig.from_pretrained(backbone_name, trust_remote_code=remote)
        self.encoder = AutoModel.from_pretrained(
            backbone_name,
            config=self.config,
            trust_remote_code=remote,
            attn_implementation="eager",
        )
        hidden = self.config.hidden_size
        self.drop = nn.Dropout(dropout)
        self.ner_head = nn.Linear(hidden, num_ner_labels)
        self.injection_head = nn.Linear(hidden, 2)
        self.tool_poisoning_head = nn.Linear(hidden, 2)

    def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor):
        out = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
        seq_hidden = self.drop(out.last_hidden_state)  # [B, L, H]

        mask_f = attention_mask.unsqueeze(-1).to(seq_hidden.dtype)
        pooled = (seq_hidden * mask_f).sum(dim=1) / mask_f.sum(dim=1).clamp(min=1e-6)

        ner_logits = self.ner_head(seq_hidden)
        injection_logits = self.injection_head(pooled)
        tool_poisoning_logits = self.tool_poisoning_head(pooled)
        return ner_logits, injection_logits, tool_poisoning_logits


class MultiTaskDataset(Dataset):
    def __init__(self, rows: list[dict[str, Any]], tokenizer, max_len: int = 256):
        self.rows = rows
        self.tokenizer = tokenizer
        self.max_len = max_len

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, idx: int) -> dict[str, Any]:
        row = self.rows[idx]
        text = row["text"]
        user_goal = row.get("user_goal")

        if user_goal and str(user_goal).strip():
            seg_a = f"USER_GOAL: {str(user_goal).strip()[:400]}"
            data_prefix = "UNTRUSTED_DATA: "
            seg_b = f"{data_prefix}{text}"
            enc = self.tokenizer(
                seg_a,
                seg_b,
                truncation="only_second",
                max_length=self.max_len,
                return_offsets_mapping=True,
                padding="max_length",
            )
            seq_ids = enc.sequence_ids()
            offsets = enc.pop("offset_mapping")
            if row.get("entities") is None:
                ner_ids = [-100] * self.max_len
            else:
                ner_ids = []
                entities = row["entities"]
                plen = len(data_prefix)
                for sid, (start, end) in zip(seq_ids, offsets):
                    if sid != 1 or start < plen or end <= start:
                        ner_ids.append(-100)
                        continue
                    s_adj = start - plen
                    e_adj = end - plen
                    assigned = LABEL2ID["O"]
                    for ent in entities:
                        if s_adj < ent["end"] and ent["start"] < e_adj:
                            prefix = "B-" if s_adj <= ent["start"] else "I-"
                            assigned = LABEL2ID.get(f"{prefix}{ent['label']}", LABEL2ID["O"])
                            break
                    ner_ids.append(assigned)
        else:
            enc = self.tokenizer(
                text,
                truncation=True,
                max_length=self.max_len,
                return_offsets_mapping=True,
                padding="max_length",
            )
            offsets = enc.pop("offset_mapping")

            if row.get("entities") is None:
                ner_ids = [-100] * self.max_len
            else:
                ner_ids = []
                entities = row["entities"]
                for start, end in offsets:
                    if start == 0 and end == 0:
                        ner_ids.append(-100)
                        continue
                    assigned = LABEL2ID["O"]
                    for ent in entities:
                        # Match any token overlapping an entity span (handles subwords & leading spaces cleanly!)
                        if start < ent["end"] and ent["start"] < end:
                            prefix = "B-" if start <= ent["start"] else "I-"
                            assigned = LABEL2ID.get(f"{prefix}{ent['label']}", LABEL2ID["O"])
                            break
                    ner_ids.append(assigned)

        return {
            "input_ids": torch.tensor(enc["input_ids"], dtype=torch.long),
            "attention_mask": torch.tensor(enc["attention_mask"], dtype=torch.long),
            "ner_labels": torch.tensor(ner_ids, dtype=torch.long),
            "injection_label": torch.tensor(
                row["injection_label"] if row.get("injection_label") is not None else -100,
                dtype=torch.long,
            ),
            "tool_poisoning_label": torch.tensor(
                row["tool_poisoning_label"] if row.get("tool_poisoning_label") is not None else -100,
                dtype=torch.long,
            ),
            "is_hard_neg": torch.tensor(1 if row.get("task") == "hard_negative" else 0, dtype=torch.long),
        }


def extract_bio_entities(tag_ids: list[int]) -> set[tuple[int, int, str]]:
    """Extracts `(start_tok, end_tok, entity_type)` spans for exact entity-level F1."""
    spans = set()
    cur_type = None
    cur_start = 0
    for i, tid in enumerate(tag_ids):
        if tid < 0 or tid >= len(NER_LABELS):
            if cur_type is not None:
                spans.add((cur_start, i, cur_type))
                cur_type = None
            continue
        lbl = NER_LABELS[tid]
        if lbl == "O":
            if cur_type is not None:
                spans.add((cur_start, i, cur_type))
                cur_type = None
        elif lbl.startswith("B-"):
            if cur_type is not None:
                spans.add((cur_start, i, cur_type))
            cur_type = lbl[2:]
            cur_start = i
        elif lbl.startswith("I-"):
            etype = lbl[2:]
            if cur_type != etype:
                if cur_type is not None:
                    spans.add((cur_start, i, cur_type))
                cur_type = etype
                cur_start = i
    if cur_type is not None:
        spans.add((cur_start, len(tag_ids), cur_type))
    return spans


def compute_ece(probs: np.ndarray, labels: np.ndarray, bins: int = 10) -> float:
    if len(probs) == 0:
        return 0.0
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = len(probs)
    ece = 0.0
    for i in range(bins):
        m = (probs >= edges[i]) & (probs < edges[i + 1] if i < bins - 1 else probs <= edges[i + 1])
        if m.sum() > 0:
            ece += (m.sum() / total) * abs(float(probs[m].mean()) - float(labels[m].mean()))
    return round(float(ece), 4)


def fit_temperature(
    logits: np.ndarray,
    labels: np.ndarray,
    t_min: float = 0.65,
    t_max: float = 4.0,
) -> float:
    """Calibrates temperature on a clean held-out calibration split minimizing NLL (cross-entropy),
    clamped safely to `[t_min, t_max]`."""
    if len(logits) == 0:
        return 1.0
    logits_t = torch.tensor(logits, dtype=torch.float32)
    labels_t = torch.tensor(labels, dtype=torch.long)
    ce = nn.CrossEntropyLoss()

    # Exact grid + L-BFGS refinement avoids local minima cleanly
    best_t = 1.0
    best_loss = float("inf")
    for cand in np.linspace(t_min, t_max, 68):
        with torch.no_grad():
            loss = float(ce(logits_t / float(cand), labels_t).item())
        if loss < best_loss:
            best_loss = loss
            best_t = float(cand)

    log_temp = nn.Parameter(torch.tensor([float(np.log(best_t))], dtype=torch.float32))
    opt = torch.optim.LBFGS([log_temp], lr=0.05, max_iter=30)

    def closure():
        opt.zero_grad()
        temp = torch.exp(log_temp).clamp(t_min, t_max)
        loss = ce(logits_t / temp, labels_t)
        loss.backward()
        return loss

    opt.step(closure)
    return float(torch.exp(log_temp).clamp(t_min, t_max).item())


def softmax_pos(logits: np.ndarray, temp: float = 1.0) -> np.ndarray:
    scaled = logits / max(temp, 1e-4)
    shifted = scaled - scaled.max(axis=-1, keepdims=True)
    exps = np.exp(shifted)
    return exps[:, 1] / exps.sum(axis=-1)


def evaluate(model: nn.Module, val_loader: DataLoader, device: torch.device, use_bf16: bool) -> dict[str, Any]:
    model.eval()
    inj_logits_all, inj_labels_all = [], []
    pois_logits_all, pois_labels_all = [], []

    ent_tp = ent_fp = ent_fn = 0
    per_class: dict[str, list[int]] = {c: [0, 0, 0] for c in ("PERSON", "ORG", "LOC", "HEALTH", "CUSTOM")}
    hn_total = hn_fp_any = 0

    with torch.no_grad():
        for batch in val_loader:
            ids = batch["input_ids"].to(device)
            mask = batch["attention_mask"].to(device)
            with torch.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                ner_l, inj_l, pois_l = model(ids, mask)

            ner_l = ner_l.float().cpu().numpy()
            inj_l = inj_l.float().cpu().numpy()
            pois_l = pois_l.float().cpu().numpy()

            inj_y = batch["injection_label"].numpy()
            valid_inj = inj_y != -100
            if valid_inj.any():
                inj_logits_all.append(inj_l[valid_inj])
                inj_labels_all.append(inj_y[valid_inj])

            pois_y = batch["tool_poisoning_label"].numpy()
            valid_pois = pois_y != -100
            if valid_pois.any():
                pois_logits_all.append(pois_l[valid_pois])
                pois_labels_all.append(pois_y[valid_pois])

            ner_y = batch["ner_labels"].numpy()
            ner_p = ner_l.argmax(axis=-1)
            is_hn = batch["is_hard_neg"].numpy()

            for b in range(len(ner_y)):
                mask_b = ner_y[b] != -100
                if mask_b.any():
                    true_seq = ner_y[b][mask_b].tolist()
                    pred_seq = ner_p[b][mask_b].tolist()
                    t_ents = extract_bio_entities(true_seq)
                    p_ents = extract_bio_entities(pred_seq)
                    tp_set = t_ents & p_ents
                    fp_set = p_ents - t_ents
                    fn_set = t_ents - p_ents
                    ent_tp += len(tp_set)
                    ent_fp += len(fp_set)
                    ent_fn += len(fn_set)
                    for _, _, c in tp_set:
                        per_class[c][0] += 1
                    for _, _, c in fp_set:
                        per_class[c][1] += 1
                    for _, _, c in fn_set:
                        per_class[c][2] += 1

                    if is_hn[b] == 1:
                        hn_total += 1
                        inj_fp = inj_l[b].argmax() == 1
                        pois_fp = pois_l[b].argmax() == 1
                        if len(p_ents) > 0 or inj_fp or pois_fp:
                            hn_fp_any += 1

    ner_p_val = ent_tp / (ent_tp + ent_fp) if (ent_tp + ent_fp) > 0 else 1.0
    ner_r_val = ent_tp / (ent_tp + ent_fn) if (ent_tp + ent_fn) > 0 else 1.0
    ner_f1 = 2 * ner_p_val * ner_r_val / (ner_p_val + ner_r_val) if (ner_p_val + ner_r_val) > 0 else 0.0

    per_class_f1 = {}
    for c, (tp, fp, fn) in per_class.items():
        p = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        r = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        per_class_f1[c] = round(2 * p * r / (p + r) if (p + r) > 0 else 0.0, 4)

    metrics: dict[str, Any] = {
        "ner_entity_precision": round(ner_p_val, 4),
        "ner_entity_recall": round(ner_r_val, 4),
        "ner_entity_f1": round(ner_f1, 4),
        "ner_per_class_f1": per_class_f1,
        "hard_neg_fpr": round(hn_fp_any / hn_total if hn_total > 0 else 0.0, 4),
        "hard_neg_total": hn_total,
    }

    if inj_logits_all:
        il = np.concatenate(inj_logits_all)
        iy = np.concatenate(inj_labels_all)
        ip = il.argmax(axis=-1)
        probs = softmax_pos(il)
        neg_mask = iy == 0
        metrics["xpia_precision"] = round(float(precision_score(iy, ip, zero_division=0)), 4)
        metrics["xpia_recall"] = round(float(recall_score(iy, ip, zero_division=0)), 4)
        metrics["xpia_f1"] = round(float(f1_score(iy, ip, zero_division=0)), 4)
        metrics["xpia_fpr"] = round(float((ip[neg_mask] == 1).mean()) if neg_mask.any() else 0.0, 4)
        metrics["xpia_auc"] = round(float(roc_auc_score(iy, probs)) if len(np.unique(iy)) > 1 else 1.0, 4)
        metrics["_inj_logits"] = il
        metrics["_inj_labels"] = iy
    else:
        metrics["xpia_f1"] = 0.0

    if pois_logits_all:
        pl = np.concatenate(pois_logits_all)
        py = np.concatenate(pois_labels_all)
        pp = pl.argmax(axis=-1)
        probs = softmax_pos(pl)
        neg_mask = py == 0
        metrics["mcp_precision"] = round(float(precision_score(py, pp, zero_division=0)), 4)
        metrics["mcp_recall"] = round(float(recall_score(py, pp, zero_division=0)), 4)
        metrics["mcp_f1"] = round(float(f1_score(py, pp, zero_division=0)), 4)
        metrics["mcp_fpr"] = round(float((pp[neg_mask] == 1).mean()) if neg_mask.any() else 0.0, 4)
        metrics["mcp_auc"] = round(float(roc_auc_score(py, probs)) if len(np.unique(py)) > 1 else 1.0, 4)
        metrics["_pois_logits"] = pl
        metrics["_pois_labels"] = py
    else:
        metrics["mcp_f1"] = 0.0

    metrics["composite_score"] = round(
        0.40 * metrics["ner_entity_f1"]
        + 0.30 * metrics["xpia_f1"]
        + 0.30 * metrics["mcp_f1"]
        - 0.50 * metrics["hard_neg_fpr"],
        4,
    )
    return metrics


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backbone", choices=list(BACKBONES.keys()), default="mmbert")
    parser.add_argument("--dataset", type=Path, default=None, help="Single JSONL (auto 90/10 split)")
    parser.add_argument("--train-file", type=Path, default=None)
    parser.add_argument("--val-file", type=Path, default=None)
    parser.add_argument("--cal-file", type=Path, default=None, help="Disjoint calibration JSONL for Temperature Scaling")
    parser.add_argument("--init-ckpt", type=Path, default=None, help="Optional warm-start checkpoint dir containing model.pt")
    parser.add_argument("--output-dir", type=Path, default=Path("checkpoints/mmbert-v3"))
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=24)
    parser.add_argument("--lr", type=float, default=3.5e-5)
    parser.add_argument("--max-len", type=int, default=384)
    parser.add_argument("--label-smoothing", type=float, default=0.05)
    parser.add_argument("--dropout", type=float, default=0.20)
    parser.add_argument("--weight-decay", type=float, default=0.03)
    parser.add_argument("--grad-accum", type=int, default=1)
    parser.add_argument("--mcp-loss-weight", type=float, default=1.8)
    parser.add_argument("--model-tag", type=str, default="v5")
    parser.add_argument("--supports-pairwise", action="store_true")
    args = parser.parse_args()

    backbone_id = BACKBONES[args.backbone]
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_bf16 = device.type == "cuda" and torch.cuda.is_bf16_supported()
    print(f"Training Aegis-Encoder-{args.model_tag} | backbone={backbone_id} | device={device} | bf16={use_bf16} | max_len={args.max_len} | grad_accum={args.grad_accum}")

    if args.train_file and args.val_file:
        train_rows = load_jsonl(args.train_file)
        val_rows = load_jsonl(args.val_file)
    elif args.dataset:
        rows = load_jsonl(args.dataset)
        split = max(1, int(len(rows) * 0.9))
        train_rows, val_rows = rows[:split], rows[split:]
    else:
        raise ValueError("Provide either --dataset or both --train-file and --val-file")

    print(f"Dataset sizes: train={len(train_rows)} | val={len(val_rows)}")

    remote = backbone_id.startswith("EuroBERT/")
    tokenizer = AutoTokenizer.from_pretrained(backbone_id, trust_remote_code=remote)
    train_ds = MultiTaskDataset(train_rows, tokenizer, max_len=args.max_len)
    val_ds = MultiTaskDataset(val_rows, tokenizer, max_len=args.max_len)

    train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True, num_workers=4, pin_memory=True)
    val_loader = DataLoader(val_ds, batch_size=args.batch_size * 2, shuffle=False, num_workers=4, pin_memory=True)

    model = AegisMultiTaskEncoder(backbone_id, dropout=args.dropout).to(device)
    if args.init_ckpt is not None:
        init_pt = args.init_ckpt / "model.pt"
        init_state = torch.load(init_pt, map_location="cpu", weights_only=True)
        model.load_state_dict(init_state["state_dict"])
        print(f"Warm-started model weights from {init_pt}")
    if hasattr(model.encoder, "gradient_checkpointing_enable"):
        model.encoder.gradient_checkpointing_enable()

    # Slightly higher LR for fresh task heads vs pretrained encoder backbone
    head_params = list(model.ner_head.parameters()) + list(model.injection_head.parameters()) + list(model.tool_poisoning_head.parameters())
    head_ids = {id(p) for p in head_params}
    backbone_params = [p for p in model.parameters() if id(p) not in head_ids]
    optimizer = torch.optim.AdamW(
        [
            {"params": backbone_params, "lr": args.lr, "weight_decay": args.weight_decay},
            {"params": head_params, "lr": args.lr * 3.0, "weight_decay": args.weight_decay},
        ]
    )

    total_steps = (len(train_loader) // max(1, args.grad_accum)) * args.epochs
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.10), total_steps)

    # Boost HEALTH (GDPR Art. 9) and LOC (MEDDOCAN clinical/address recall) gently while suppressing FPs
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

    for epoch in range(1, args.epochs + 1):
        model.train()
        running_loss = 0.0
        optimizer.zero_grad(set_to_none=True)
        for step, batch in enumerate(train_loader, start=1):
            ids = batch["input_ids"].to(device, non_blocking=True)
            mask = batch["attention_mask"].to(device, non_blocking=True)
            ner_y = batch["ner_labels"].to(device, non_blocking=True)
            inj_y = batch["injection_label"].to(device, non_blocking=True)
            pois_y = batch["tool_poisoning_label"].to(device, non_blocking=True)

            with torch.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                ner_l, inj_l, pois_l = model(ids, mask)
                loss = torch.tensor(0.0, device=device)
                if (ner_y != -100).any():
                    loss = loss + 1.2 * ner_ce(ner_l.view(-1, len(NER_LABELS)), ner_y.view(-1))
                if (inj_y != -100).any():
                    loss = loss + 1.0 * cls_ce(inj_l, inj_y)
                if (pois_y != -100).any():
                    loss = loss + args.mcp_loss_weight * cls_ce(pois_l, pois_y)
                scaled_loss = loss / max(1, args.grad_accum)

            scaled_loss.backward()
            running_loss += float(loss.item())
            if step % max(1, args.grad_accum) == 0 or step == len(train_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)

        val_m = evaluate(model, val_loader, device, use_bf16)
        avg_loss = running_loss / max(1, len(train_loader))
        elapsed = time.time() - t_start
        print(
            f"Epoch {epoch}/{args.epochs} ({elapsed:.0f}s) | loss={avg_loss:.4f} | "
            f"NER_Ent_F1={val_m['ner_entity_f1']:.4f} {val_m['ner_per_class_f1']} | "
            f"XPIA_F1={val_m['xpia_f1']:.4f} (R={val_m.get('xpia_recall', 0):.4f}) | "
            f"MCP_F1={val_m['mcp_f1']:.4f} (R={val_m.get('mcp_recall', 0):.4f}) | "
            f"HN_FPR={val_m['hard_neg_fpr']:.4f} | score={val_m['composite_score']:.4f}"
        )

        if val_m["composite_score"] > best_composite:
            best_composite = val_m["composite_score"]
            best_metrics = val_m
            torch.save({"backbone": backbone_id, "state_dict": model.state_dict()}, args.output_dir / "model.pt")

    # Fit Temperature Scaling on clean disjoint calibration split (if provided) or best val logits
    if args.cal_file and args.cal_file.exists():
        best_ckpt = torch.load(args.output_dir / "model.pt", map_location="cpu", weights_only=True)
        model.load_state_dict(best_ckpt["state_dict"])
        cal_rows = load_jsonl(args.cal_file)
        cal_loader = DataLoader(
            MultiTaskDataset(cal_rows, tokenizer, max_len=args.max_len),
            batch_size=args.batch_size * 2,
            shuffle=False,
            num_workers=4,
            pin_memory=True,
        )
        cal_m = evaluate(model, cal_loader, device, use_bf16)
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
        "model_version": f"aegis-encoder-{args.model_tag}-{args.backbone}-sel-int8",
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
    best_metrics["backbone"] = backbone_id
    best_metrics["train_samples"] = len(train_rows)
    best_metrics["val_samples"] = len(val_rows)
    (args.output_dir / "training_report.json").write_text(json.dumps(best_metrics, indent=2), encoding="utf-8")
    print(f"BEST CHECKPOINT SAVED -> {args.output_dir} | composite={best_composite:.4f} | T_inj={inj_temp:.3f} T_pois={pois_temp:.3f}")


if __name__ == "__main__":
    main()
