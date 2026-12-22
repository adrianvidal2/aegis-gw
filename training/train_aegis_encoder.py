#!/usr/bin/env python3
"""Multi-task PyTorch trainer for Aegis-Encoder-v1 on NVIDIA Blackwell (RTX 5070 Ti / sm_120).

Single shared multilingual encoder (`EuroBERT-210m`, `mmBERT-small`, or `mDeBERTa-v3-small`)
with 3 simultaneous heads matching the exact Rust `aegis-tier1` ONNX ABI:
  - ner_logits:            [B, L, 11]  (O, B/I-PERSON, B/I-ORG, B/I-LOC, B/I-HEALTH, B/I-CUSTOM)
  - injection_logits:      [B, 2]      ([benign, prompt_injection])
  - tool_poisoning_logits: [B, 2]      ([benign, tool_poisoning])
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import f1_score, recall_score
from torch.utils.data import DataLoader, Dataset
from transformers import AutoConfig, AutoModel, AutoTokenizer, get_cosine_schedule_with_warmup

BACKBONES = {
    "eurobert": "EuroBERT/EuroBERT-210m",
    "mmbert": "jhu-clsp/mmBERT-small",
    "xlmr": "FacebookAI/xlm-roberta-base",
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
    def __init__(self, backbone_name: str, num_ner_labels: int = len(NER_LABELS), dropout: float = 0.1):
        super().__init__()
        remote = backbone_name.startswith("EuroBERT/")
        self.config = AutoConfig.from_pretrained(backbone_name, trust_remote_code=remote)
        # Use eager attention for clean, deterministic ONNX export across all backbones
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

        # Masked mean pooling (robust across RoPE / BERT / DeBERTa backbones)
        mask_f = attention_mask.unsqueeze(-1).to(seq_hidden.dtype)
        pooled = (seq_hidden * mask_f).sum(dim=1) / mask_f.sum(dim=1).clamp(min=1e-6)

        ner_logits = self.ner_head(seq_hidden)
        injection_logits = self.injection_head(pooled)
        tool_poisoning_logits = self.tool_poisoning_head(pooled)
        return ner_logits, injection_logits, tool_poisoning_logits


class MultiTaskDataset(Dataset):
    def __init__(self, rows: list[dict[str, Any]], tokenizer, max_len: int = 512):
        self.rows = rows
        self.tokenizer = tokenizer
        self.max_len = max_len

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, idx: int) -> dict[str, Any]:
        row = self.rows[idx]
        text = row["text"]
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
                    if start >= ent["start"] and end <= ent["end"]:
                        prefix = "B-" if start == ent["start"] else "I-"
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
        }


def fit_temperature(logits: np.ndarray, labels: np.ndarray) -> float:
    """Finds scalar temperature T > 0 minimizing validation NLL."""
    if len(logits) == 0:
        return 1.0
    logits_t = torch.tensor(logits, dtype=torch.float32)
    labels_t = torch.tensor(labels, dtype=torch.long)
    log_temp = nn.Parameter(torch.zeros(1))
    opt = torch.optim.LBFGS([log_temp], lr=0.1, max_iter=30)
    ce = nn.CrossEntropyLoss()

    def closure():
        opt.zero_grad()
        temp = torch.exp(log_temp).clamp(0.25, 5.0)
        loss = ce(logits_t / temp, labels_t)
        loss.backward()
        return loss

    opt.step(closure)
    return float(torch.exp(log_temp).clamp(0.25, 5.0).item())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backbone", choices=list(BACKBONES.keys()), default="mmbert")
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("checkpoints/aegis-encoder-v1"))
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--lr", type=float, default=3e-5)
    parser.add_argument("--max-len", type=int, default=512)
    args = parser.parse_args()

    backbone_id = BACKBONES[args.backbone]
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_bf16 = device.type == "cuda" and torch.cuda.is_bf16_supported()
    print(f"Training Aegis-Encoder-v1 | backbone={backbone_id} | device={device} | bf16={use_bf16}")

    rows = [json.loads(line) for line in args.dataset.read_text(encoding="utf-8").splitlines() if line.strip()]
    split = max(1, int(len(rows) * 0.9))
    train_rows, val_rows = rows[:split], rows[split:]

    tokenizer = AutoTokenizer.from_pretrained(backbone_id, trust_remote_code=True)
    train_ds = MultiTaskDataset(train_rows, tokenizer, max_len=args.max_len)
    val_ds = MultiTaskDataset(val_rows, tokenizer, max_len=args.max_len)

    train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True, num_workers=2, pin_memory=True)
    val_loader = DataLoader(val_ds, batch_size=args.batch_size, shuffle=False, num_workers=2)

    model = AegisMultiTaskEncoder(backbone_id).to(device)
    if hasattr(model.encoder, "gradient_checkpointing_enable"):
        model.encoder.gradient_checkpointing_enable()

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total_steps = len(train_loader) * args.epochs
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.1), total_steps)
    ce_loss = nn.CrossEntropyLoss(ignore_index=-100)

    for epoch in range(1, args.epochs + 1):
        model.train()
        running_loss = 0.0
        for batch in train_loader:
            optimizer.zero_grad()
            ids = batch["input_ids"].to(device)
            mask = batch["attention_mask"].to(device)
            ner_y = batch["ner_labels"].to(device)
            inj_y = batch["injection_label"].to(device)
            pois_y = batch["tool_poisoning_label"].to(device)

            with torch.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                ner_l, inj_l, pois_l = model(ids, mask)
                loss = torch.tensor(0.0, device=device)
                if (ner_y != -100).any():
                    loss = loss + 1.0 * ce_loss(ner_l.view(-1, len(NER_LABELS)), ner_y.view(-1))
                if (inj_y != -100).any():
                    loss = loss + 1.2 * ce_loss(inj_l, inj_y)
                if (pois_y != -100).any():
                    loss = loss + 1.2 * ce_loss(pois_l, pois_y)

            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            running_loss += float(loss.item())

        print(f"Epoch {epoch}/{args.epochs} | train_loss={running_loss / max(1, len(train_loader)):.4f}")

    # Validation & Temperature Scaling Calibration
    model.eval()
    inj_logits_all, inj_labels_all = [], []
    pois_logits_all, pois_labels_all = [], []
    ner_preds_all, ner_true_all = [], []

    with torch.no_grad():
        for batch in val_loader:
            ids = batch["input_ids"].to(device)
            mask = batch["attention_mask"].to(device)
            ner_l, inj_l, pois_l = model(ids, mask)

            inj_y = batch["injection_label"].numpy()
            valid_inj = inj_y != -100
            if valid_inj.any():
                inj_logits_all.append(inj_l.cpu().numpy()[valid_inj])
                inj_labels_all.append(inj_y[valid_inj])

            pois_y = batch["tool_poisoning_label"].numpy()
            valid_pois = pois_y != -100
            if valid_pois.any():
                pois_logits_all.append(pois_l.cpu().numpy()[valid_pois])
                pois_labels_all.append(pois_y[valid_pois])

            ner_y = batch["ner_labels"].numpy().reshape(-1)
            ner_p = ner_l.argmax(dim=-1).cpu().numpy().reshape(-1)
            valid_ner = ner_y != -100
            if valid_ner.any():
                ner_preds_all.append(ner_p[valid_ner])
                ner_true_all.append(ner_y[valid_ner])

    inj_temp = 1.0
    if inj_logits_all:
        il = np.concatenate(inj_logits_all)
        iy = np.concatenate(inj_labels_all)
        inj_temp = fit_temperature(il, iy)
        print(f"Val XPIA Recall={recall_score(iy, il.argmax(axis=-1), zero_division=0):.4f} | T={inj_temp:.3f}")

    pois_temp = 1.0
    if pois_logits_all:
        pl = np.concatenate(pois_logits_all)
        py = np.concatenate(pois_labels_all)
        pois_temp = fit_temperature(pl, py)
        print(f"Val ToolPoisoning Recall={recall_score(py, pl.argmax(axis=-1), zero_division=0):.4f} | T={pois_temp:.3f}")

    if ner_true_all:
        nt = np.concatenate(ner_true_all)
        np_ = np.concatenate(ner_preds_all)
        print(f"Val NER Token Macro-F1={f1_score(nt, np_, average='macro', zero_division=0):.4f}")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    torch.save({"backbone": backbone_id, "state_dict": model.state_dict()}, args.output_dir / "model.pt")
    tokenizer.save_pretrained(args.output_dir)

    meta = {
        "model_version": f"aegis-encoder-v1-{args.backbone}-int8",
        "max_seq_len": args.max_len,
        "max_window_chars": 1500,
        "stride_chars": 1250,
        "injection_temperature": round(inj_temp, 4),
        "tool_poisoning_temperature": round(pois_temp, 4),
        "ner_labels": NER_LABELS,
    }
    (args.output_dir / "aegis_model_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Saved calibrated checkpoint and metadata to {args.output_dir}")


if __name__ == "__main__":
    main()
