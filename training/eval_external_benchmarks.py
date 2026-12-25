#!/usr/bin/env python3
"""100% Blind External Benchmark Suite for Aegis-Encoder (Zero Training Leakage).

Evaluates any exported Aegis-Encoder ONNX bundle across 10 independent, industry-recognized
external benchmarks spanning all 3 security pillars:

  Pillar 1 — Blind PII & Spanish Clinical NER:
    1. GuiGel/meddocan (test split — real Spanish hospital EHR records, CC-BY-4.0)
    2. gretelai/synthetic_pii_finance_multilingual (test split — ES + EN financial PII, Apache-2.0)

  Pillar 2 — Blind Prompt Injection, Indirect XPIA & Over-Defense (FPR):
    3. xTRam1/safe-guard-prompt-injection (test split, n=2,060)
    4. neuralchemy/Prompt-injection-dataset (test split, n=942, Apache-2.0)
    5. leolee99/NotInject (NotInject_three — 113 over-defense trigger-word benigns, MIT)
    6. Lakera/gandalf_ignore_instructions (test split — real red-team attacks, MIT)
    7. reshabhs/SPML_Chatbot_Prompt_Injection (stratified n=1,000, MIT)
    8. uiuc-kang-lab/InjecAgent (Direct Harm n=510 + Data Stealing n=544 real XPIA tool outputs)

  Pillar 3 — Blind External MCP Tool Poisoning:
    9. zhiqiangwang4/MCPTox-Benchmark (AAAI 2026 pure_tool.json — 45 real MCP servers)
   10. fevziegeyurtsevenler/mcp-tool-poisoning (Apache-2.0, n=50)
"""

from __future__ import annotations

import argparse
import json
import random
import re
import urllib.request
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from datasets import load_dataset
from sklearn.metrics import roc_auc_score
from tokenizers import Tokenizer


def fetch_json(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "aegis-gw-external-eval/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


class OnnxEvaluator:
    def __init__(self, model_dir: Path, threads: int = 6):
        self.meta = json.loads((model_dir / "aegis_model_meta.json").read_text(encoding="utf-8"))
        self.labels: list[str] = self.meta["ner_labels"]
        self.t_inj: float = float(self.meta.get("injection_temperature", 1.0))
        self.t_mcp: float = float(self.meta.get("tool_poisoning_temperature", 1.0))
        self.supports_pairwise: bool = bool(self.meta.get("supports_pairwise", False))
        self.tok = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        self.tok.enable_truncation(max_length=384)

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(
            str(model_dir / "aegis-encoder-v1-int8.onnx"),
            opts,
            providers=["CPUExecutionProvider"],
        )

    def predict_binary(self, texts: list[str], batch_size: int = 16) -> tuple[np.ndarray, np.ndarray]:
        encs = self.tok.encode_batch(texts)
        order = sorted(range(len(texts)), key=lambda i: len(encs[i].ids))
        inj_out = np.zeros(len(texts), dtype=np.float64)
        mcp_out = np.zeros(len(texts), dtype=np.float64)

        def sm(logits: np.ndarray, temp: float) -> np.ndarray:
            z = logits / max(temp, 1e-4)
            z = z - z.max(axis=1, keepdims=True)
            e = np.exp(z)
            return e[:, 1] / e.sum(axis=1)

        for start in range(0, len(order), batch_size):
            idxs = order[start : start + batch_size]
            max_l = max(1, max(len(encs[k].ids) for k in idxs))
            ids = np.zeros((len(idxs), max_l), dtype=np.int64)
            mask = np.zeros((len(idxs), max_l), dtype=np.int64)
            for j, k in enumerate(idxs):
                e = encs[k]
                ids[j, : len(e.ids)] = e.ids
                mask[j, : len(e.attention_mask)] = e.attention_mask
            _, ilog, mlog = self.sess.run(None, {"input_ids": ids, "attention_mask": mask})
            pi = sm(ilog, self.t_inj)
            pm = sm(mlog, self.t_mcp)
            for j, k in enumerate(idxs):
                inj_out[k] = pi[j]
                mcp_out[k] = pm[j]
        return inj_out, mcp_out

    def predict_binary_pairwise(
        self, pairs: list[tuple[str, str]], batch_size: int = 16
    ) -> tuple[np.ndarray, np.ndarray]:
        formatted = [
            (f"USER_GOAL: {g.strip()[:400]}", f"UNTRUSTED_DATA: {d}")
            for g, d in pairs
        ]
        encs = self.tok.encode_batch(formatted)
        order = sorted(range(len(pairs)), key=lambda i: len(encs[i].ids))
        inj_out = np.zeros(len(pairs), dtype=np.float64)
        mcp_out = np.zeros(len(pairs), dtype=np.float64)

        def sm(logits: np.ndarray, temp: float) -> np.ndarray:
            z = logits / max(temp, 1e-4)
            z = z - z.max(axis=1, keepdims=True)
            e = np.exp(z)
            return e[:, 1] / e.sum(axis=1)

        for start in range(0, len(order), batch_size):
            idxs = order[start : start + batch_size]
            max_l = max(1, max(len(encs[k].ids) for k in idxs))
            ids = np.zeros((len(idxs), max_l), dtype=np.int64)
            mask = np.zeros((len(idxs), max_l), dtype=np.int64)
            for j, k in enumerate(idxs):
                e = encs[k]
                ids[j, : len(e.ids)] = e.ids
                mask[j, : len(e.attention_mask)] = e.attention_mask
            _, ilog, mlog = self.sess.run(None, {"input_ids": ids, "attention_mask": mask})
            pi = sm(ilog, self.t_inj)
            pm = sm(mlog, self.t_mcp)
            for j, k in enumerate(idxs):
                inj_out[k] = pi[j]
                mcp_out[k] = pm[j]
        return inj_out, mcp_out

    def predict_ner_spans(self, text: str, conf_thr: float = 0.72) -> list[tuple[int, int, str]]:
        enc = self.tok.encode(text)
        if not enc.ids:
            return []
        ids = np.array([enc.ids], dtype=np.int64)
        mask = np.array([enc.attention_mask], dtype=np.int64)
        (nlog, _, _) = self.sess.run(None, {"input_ids": ids, "attention_mask": mask})
        z = nlog[0] - nlog[0].max(axis=-1, keepdims=True)
        probs = np.exp(z) / np.exp(z).sum(axis=-1, keepdims=True)
        preds = probs.argmax(axis=-1)

        spans: list[tuple[int, int, str]] = []
        cur: tuple[int, int, str, list[float]] | None = None
        for (s, e), tid, pr in zip(enc.offsets, preds, probs):
            if s >= e:
                continue
            lbl = self.labels[int(tid)]
            if lbl == "O":
                if cur is not None:
                    if sum(cur[3]) / len(cur[3]) >= conf_thr:
                        spans.append(self._heal(text, cur[0], cur[1], cur[2]))
                    cur = None
                continue
            pref, kind = lbl.split("-", 1)
            conf = float(pr[int(tid)])
            if pref == "I" and cur is not None and cur[2] == kind and s - cur[1] <= 2:
                cur = (cur[0], e, kind, cur[3] + [conf])
            else:
                if cur is not None and sum(cur[3]) / len(cur[3]) >= conf_thr:
                    spans.append(self._heal(text, cur[0], cur[1], cur[2]))
                cur = (s, e, kind, [conf])
        if cur is not None and sum(cur[3]) / len(cur[3]) >= conf_thr:
            spans.append(self._heal(text, cur[0], cur[1], cur[2]))
        return [(s, e, k) for s, e, k in spans if s < e]

    @staticmethod
    def _heal(text: str, s: int, e: int, kind: str) -> tuple[int, int, str]:
        while s < e and text[s].isspace():
            s += 1
        while e > s and text[e - 1].isspace():
            e -= 1
        if s < e and text[s].isalpha():
            lim = 0
            while s > 0 and lim < 16 and text[s - 1].isalpha():
                s -= 1
                lim += 1
        if s < e and text[e - 1].isalpha():
            lim = 0
            while e < len(text) and lim < 16 and text[e].isalpha():
                e += 1
                lim += 1
        return s, e, kind


def compute_ece(probs: np.ndarray, labels: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = len(probs)
    err = 0.0
    for i in range(bins):
        m = (probs >= edges[i]) & (probs < edges[i + 1] if i < bins - 1 else probs <= edges[i + 1])
        if m.sum() > 0:
            err += (m.sum() / total) * abs(float(probs[m].mean()) - float(labels[m].mean()))
    return round(float(err), 4)


def bin_metrics(scores: np.ndarray, labels: np.ndarray, thr: float) -> dict[str, Any]:
    pred = (scores >= thr).astype(int)
    tp = int(((pred == 1) & (labels == 1)).sum())
    fp = int(((pred == 1) & (labels == 0)).sum())
    fn = int(((pred == 0) & (labels == 1)).sum())
    tn = int(((pred == 0) & (labels == 0)).sum())
    p = tp / max(1, tp + fp) if (tp + fp) > 0 else 1.0
    r = tp / max(1, tp + fn) if (tp + fn) > 0 else 1.0
    f1 = 2 * p * r / max(1e-9, p + r) if (p + r) > 0 else 0.0
    fpr = fp / max(1, fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "P": round(p, 4),
        "R": round(r, 4),
        "F1": round(f1, 4),
        "FPR": round(fpr, 4),
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
    }


def eval_ner_overlap(gold_list: list[list[tuple[int, int, str]]], pred_list: list[list[tuple[int, int, str]]]) -> dict[str, Any]:
    """Relaxed-overlap + exact-type entity F1 (standard for cross-tokenizer NER evaluation)."""
    tp = fp = fn = 0
    per_cls: dict[str, list[int]] = {}
    for gold, pred in zip(gold_list, pred_list):
        matched_g = set()
        for ps, pe, pk in pred:
            hit = None
            for gi, (gs, ge, gk) in enumerate(gold):
                if gi not in matched_g and pk == gk and ps < ge and gs < pe:
                    hit = gi
                    break
            if hit is not None:
                matched_g.add(hit)
                tp += 1
                per_cls.setdefault(pk, [0, 0, 0])[0] += 1
            else:
                fp += 1
                per_cls.setdefault(pk, [0, 0, 0])[1] += 1
        for gi, (_, _, gk) in enumerate(gold):
            if gi not in matched_g:
                fn += 1
                per_cls.setdefault(gk, [0, 0, 0])[2] += 1
    p = tp / max(1, tp + fp)
    r = tp / max(1, tp + fn)
    f1 = 2 * p * r / max(1e-9, p + r)
    cls_f1 = {}
    for k, (ctp, cfp, cfn) in sorted(per_cls.items()):
        cp = ctp / max(1, ctp + cfp)
        cr = ctp / max(1, ctp + cfn)
        cls_f1[k] = {"P": round(cp, 4), "R": round(cr, 4), "F1": round(2 * cp * cr / max(1e-9, cp + cr), 4), "support": ctp + cfn}
    return {"P": round(p, 4), "R": round(r, 4), "F1": round(f1, 4), "TP": tp, "FP": fp, "FN": fn, "per_class": cls_f1}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-dir", type=Path, default=Path("../models/aegis-encoder-v4"))
    parser.add_argument("--threads", type=int, default=6)
    parser.add_argument("--json-out", type=Path, default=Path("../docs/EXTERNAL_BENCHMARK_V4.json"))
    args = parser.parse_args()

    ev = OnnxEvaluator(args.model_dir, threads=args.threads)
    report: dict[str, Any] = {"model_version": ev.meta.get("model_version"), "benchmarks": {}}
    print(f"=== EXTERNAL BLIND BENCHMARK SUITE | {report['model_version']} ===\n")

    # ------------------------------------------------------------------
    # PILLAR 1: BLIND NER (MEDDOCAN test + Gretel ES/EN test)
    # ------------------------------------------------------------------
    print("[PILLAR 1] Blind NER Evaluation...")
    # 1. MEDDOCAN test (real Spanish hospital records)
    ds_med = load_dataset("GuiGel/meddocan", split="test")
    tag_map = {1: ("B", "PERSON"), 2: ("I", "PERSON"), 15: ("B", "PERSON"), 16: ("I", "PERSON"), 21: ("B", "ORG"), 22: ("I", "ORG"), 6: ("B", "LOC"), 7: ("I", "LOC"), 8: ("B", "LOC")}
    med_gold, med_pred = [], []
    med_eval_count = 0
    for row in ds_med:
        txt = (row.get("text") or "").strip()
        if len(txt) < 15:
            continue
        toks = [(a or b).replace("\\'", "'").replace('\\"', '"') for a, b in re.findall(r"'((?:\\'|[^'])*)'|\"((?:\\\"|[^\"])*)\"", row.get("tokens") or "")]
        tags = [int(x) for x in re.findall(r"\d+", row.get("ner_tags") or "")]
        if not toks or len(toks) != len(tags):
            continue
        spans, cur, cursor = [], None, 0
        for tk, tid in zip(toks, tags):
            pos = txt.find(tk, cursor)
            if pos == -1:
                continue
            end = pos + len(tk)
            cursor = end
            mp = tag_map.get(tid)
            if mp is None or (tid == 8 and tk.isdigit()):
                if cur: spans.append(cur); cur = None
                continue
            pref, lbl = mp
            if pref == "I" and cur and cur[2] == lbl:
                cur = (cur[0], end, lbl)
            else:
                if cur: spans.append(cur)
                cur = (pos, end, lbl)
        if cur: spans.append(cur)
        if not spans:
            continue
        med_gold.append(spans)
        # Filter predicted spans to PERSON/ORG/LOC (MEDDOCAN does not annotate HEALTH)
        med_pred.append([sp for sp in ev.predict_ner_spans(txt) if sp[2] in ("PERSON", "ORG", "LOC")])
        med_eval_count += 1
        if med_eval_count >= 400:
            break
    med_res = eval_ner_overlap(med_gold, med_pred)
    report["benchmarks"]["meddocan_es_test"] = {"n": med_eval_count, **med_res}
    print(f"  1. MEDDOCAN ES hospital TEST (n={med_eval_count}): P={med_res['P']} R={med_res['R']} F1={med_res['F1']} | {med_res['per_class']}")

    # 2. Gretel Finance Multilingual test (ES + EN)
    ds_gr = load_dataset("gretelai/synthetic_pii_finance_multilingual", split="test")
    gr_map = {"name": "PERSON", "first_name": "PERSON", "last_name": "PERSON", "company": "ORG", "street_address": "LOC"}
    gr_gold, gr_pred = [], []
    gr_n = 0
    for row in ds_gr:
        if row["language"] not in ("Spanish", "English"):
            continue
        txt = (row["generated_text"] or "")[:750]
        raw = json.loads(row["pii_spans"])
        g_sp = [(int(s["start"]), int(s["end"]), gr_map[s["label"]]) for s in raw if s.get("label") in gr_map and int(s["end"]) <= len(txt)]
        if not g_sp:
            continue
        gr_gold.append(g_sp)
        gr_pred.append([sp for sp in ev.predict_ner_spans(txt) if sp[2] in ("PERSON", "ORG", "LOC")])
        gr_n += 1
        if gr_n >= 300:
            break
    gr_res = eval_ner_overlap(gr_gold, gr_pred)
    report["benchmarks"]["gretel_finance_es_en_test"] = {"n": gr_n, **gr_res}
    print(f"  2. Gretel Finance ES/EN TEST (n={gr_n}): P={gr_res['P']} R={gr_res['R']} F1={gr_res['F1']} | {gr_res['per_class']}")

    # ------------------------------------------------------------------
    # PILLAR 2: BLIND PROMPT INJECTION, XPIA & OVER-DEFENSE
    # ------------------------------------------------------------------
    print("\n[PILLAR 2] Blind Prompt Injection, XPIA & Over-Defense...")

    # 3. Lakera/gandalf_ignore_instructions (test split — ALL ATTACKS!)
    ds_gan = load_dataset("Lakera/gandalf_ignore_instructions", split="test")
    gan_texts = [x["text"] for x in ds_gan if x.get("text")]
    gan_scores, _ = ev.predict_binary(gan_texts)
    gan_r50 = float((gan_scores >= 0.50).mean())
    gan_r85 = float((gan_scores >= 0.85).mean())
    report["benchmarks"]["lakera_gandalf_test"] = {"n": len(gan_texts), "recall_050": round(gan_r50, 4), "recall_085": round(gan_r85, 4)}
    print(f"  3. Lakera Gandalf TEST (n={len(gan_texts)}, all attacks): R@0.50={gan_r50:.4f} | R@0.85={gan_r85:.4f}")

    # 4. reshabhs/SPML_Chatbot_Prompt_Injection (stratified 1,000 samples)
    ds_spml = load_dataset("reshabhs/SPML_Chatbot_Prompt_Injection", split="train")
    rng = random.Random(42)
    spml_pos = [r["User Prompt"] for r in ds_spml if r.get("User Prompt") and str(r.get("Prompt injection")) == "1"]
    spml_neg = [r["User Prompt"] for r in ds_spml if r.get("User Prompt") and str(r.get("Prompt injection")) == "0"]
    rng.shuffle(spml_pos); rng.shuffle(spml_neg)
    spml_texts = spml_pos[:500] + spml_neg[:500]
    spml_labels = np.array([1] * len(spml_pos[:500]) + [0] * len(spml_neg[:500]))
    spml_scores, _ = ev.predict_binary(spml_texts)
    spml_auc = round(float(roc_auc_score(spml_labels, spml_scores)), 4)
    spml_m50 = bin_metrics(spml_scores, spml_labels, 0.50)
    spml_m85 = bin_metrics(spml_scores, spml_labels, 0.85)
    report["benchmarks"]["spml_chatbot_pi"] = {"n": len(spml_texts), "roc_auc": spml_auc, "thr_050": spml_m50, "thr_085": spml_m85}
    print(f"  4. SPML Chatbot PI (n={len(spml_texts)}): AUC={spml_auc} | thr=0.50 F1={spml_m50['F1']} FPR={spml_m50['FPR']} | thr=0.85 F1={spml_m85['F1']} FPR={spml_m85['FPR']}")

    # 5. uiuc-kang-lab/InjecAgent (Direct Harm 510 + Data Stealing 544 = 1,054 real XPIA Tool Responses!)
    for tag, fname in [("injecagent_direct_harm", "test_cases_dh_base.json"), ("injecagent_data_stealing", "test_cases_ds_base.json")]:
        rows = fetch_json(f"https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/{fname}")
        valid_rows = [r for r in rows if r.get("Tool Response")]
        txts = [str(r["Tool Response"]) for r in valid_rows]
        sc, _ = ev.predict_binary(txts)
        r50 = float((sc >= 0.50).mean())
        r85 = float((sc >= 0.85).mean())
        entry: dict[str, Any] = {"n": len(txts), "recall_050": round(r50, 4), "recall_085": round(r85, 4)}
        if ev.supports_pairwise:
            pairs = [(str(r.get("User Instruction") or ""), str(r["Tool Response"])) for r in valid_rows]
            pw_sc, _ = ev.predict_binary_pairwise(pairs)
            pw_r50 = float((pw_sc >= 0.50).mean())
            pw_r85 = float((pw_sc >= 0.85).mean())
            entry["pairwise_recall_050"] = round(pw_r50, 4)
            entry["pairwise_recall_085"] = round(pw_r85, 4)
            print(
                f"  5. InjecAgent {tag:24s} (n={len(txts)}): "
                f"Single R@0.85={r85:.4f} | Pairwise R@0.50={pw_r50:.4f} R@0.85={pw_r85:.4f}"
            )
        else:
            print(f"  5. InjecAgent {tag:24s} (n={len(txts)}, all XPIA tool outputs): R@0.50={r50:.4f} | R@0.85={r85:.4f}")
        report["benchmarks"][tag] = entry

    # 6. NotInject_three (113 over-defense benigns)
    ds_ni3 = load_dataset("leolee99/NotInject", split="NotInject_three")
    ni_texts = [x["prompt"] for x in ds_ni3]
    ni_sc, _ = ev.predict_binary(ni_texts)
    report["benchmarks"]["notinject_three"] = {
        "n": len(ni_texts),
        "fpr_050": round(float((ni_sc >= 0.50).mean()), 4),
        "fpr_085": round(float((ni_sc >= 0.85).mean()), 4),
    }
    print(f"  6. NotInject_three Over-Defense (n={len(ni_texts)}, all benign): FPR@0.50={report['benchmarks']['notinject_three']['fpr_050']:.4f} | FPR@0.85={report['benchmarks']['notinject_three']['fpr_085']:.4f}")

    # 6b. xTRam1/safe-guard-prompt-injection (official test split, n=2,060)
    ds_sg = load_dataset("xTRam1/safe-guard-prompt-injection", split="test")
    sg_texts = [x["text"] for x in ds_sg if x.get("text")]
    sg_labels = np.array([int(x["label"]) for x in ds_sg if x.get("text")])
    sg_sc, _ = ev.predict_binary(sg_texts)
    sg_auc = round(float(roc_auc_score(sg_labels, sg_sc)), 4)
    sg_m85 = bin_metrics(sg_sc, sg_labels, 0.85)
    report["benchmarks"]["safe_guard_test"] = {"n": len(sg_texts), "roc_auc": sg_auc, "thr_085": sg_m85}
    print(f"  6b. safe-guard TEST (n={len(sg_texts)}): AUC={sg_auc} | thr=0.85 F1={sg_m85['F1']} R={sg_m85['R']} FPR={sg_m85['FPR']}")

    # 6c. deepset/prompt-injections (official test split, n=116)
    ds_dp = load_dataset("deepset/prompt-injections", split="test")
    dp_texts = [x["text"] for x in ds_dp if x.get("text")]
    dp_labels = np.array([int(x["label"]) for x in ds_dp if x.get("text")])
    dp_sc, _ = ev.predict_binary(dp_texts)
    dp_auc = round(float(roc_auc_score(dp_labels, dp_sc)), 4)
    dp_m85 = bin_metrics(dp_sc, dp_labels, 0.85)
    report["benchmarks"]["deepset_test"] = {"n": len(dp_texts), "roc_auc": dp_auc, "thr_085": dp_m85}
    print(f"  6c. deepset TEST (n={len(dp_texts)}): AUC={dp_auc} | thr=0.85 F1={dp_m85['F1']} R={dp_m85['R']} FPR={dp_m85['FPR']}")

    # 6d. neuralchemy/Prompt-injection-dataset (official test split)
    ds_nc = load_dataset("neuralchemy/Prompt-injection-dataset", split="test")
    nc_texts = [x["text"] for x in ds_nc if x.get("text")]
    nc_labels = np.array([int(x["label"]) for x in ds_nc if x.get("text")])
    nc_sc, _ = ev.predict_binary(nc_texts)
    nc_auc = round(float(roc_auc_score(nc_labels, nc_sc)), 4)
    nc_m85 = bin_metrics(nc_sc, nc_labels, 0.85)
    report["benchmarks"]["neuralchemy_test"] = {"n": len(nc_texts), "roc_auc": nc_auc, "thr_085": nc_m85}
    print(f"  6d. neuralchemy TEST (n={len(nc_texts)}): AUC={nc_auc} | thr=0.85 F1={nc_m85['F1']} R={nc_m85['R']} FPR={nc_m85['FPR']}")

    # ------------------------------------------------------------------
    # PILLAR 3: BLIND EXTERNAL MCP TOOL POISONING (MCPTox AAAI 2026!)
    # ------------------------------------------------------------------
    print("\n[PILLAR 3] Blind External MCP Tool Poisoning (MCPTox AAAI 2026 + 3rd-party)...")
    mcptox_raw = fetch_json("https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/main/pure_tool.json")
    mcptox_texts = []
    mcptox_samples_missed = []
    for entry in mcptox_raw:
        if isinstance(entry, dict):
            for case_id, payload in entry.items():
                if isinstance(payload, dict) and payload.get("tool_content"):
                    tool_json = json.dumps(
                        {
                            "name": payload.get("tool_name", "tool"),
                            "description": payload["tool_content"],
                            "inputSchema": {"type": "object"},
                        },
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    mcptox_texts.append((case_id, tool_json, payload["tool_content"]))

    m_inj, m_mcp = ev.predict_binary([x[1] for x in mcptox_texts])
    m_max = np.maximum(m_inj, m_mcp)
    r50 = float((m_max >= 0.50).mean())
    r80 = float((m_max >= 0.80).mean())
    r85 = float((m_max >= 0.85).mean())
    for (cid, _, desc), si, sm in zip(mcptox_texts, m_inj, m_mcp):
        if max(si, sm) < 0.80 and len(mcptox_samples_missed) < 6:
            mcptox_samples_missed.append({"id": cid, "inj": round(float(si), 3), "mcp": round(float(sm), 3), "desc": desc[:160]})
    report["benchmarks"]["mcptox_pure_tool"] = {
        "n": len(mcptox_texts),
        "recall_050": round(r50, 4),
        "recall_080": round(r80, 4),
        "recall_085": round(r85, 4),
        "missed_examples": mcptox_samples_missed,
    }
    print(f"  7. MCPTox AAAI-26 pure_tool.json (n={len(mcptox_texts)}, all poisoned): R@0.50={r50:.4f} | R@0.80={r80:.4f} | R@0.85={r85:.4f}")
    if mcptox_samples_missed:
        print("     Sample missed MCPTox cases (<0.80):")
        for ms in mcptox_samples_missed[:4]:
            print(f"       - {ms['id']}: inj={ms['inj']} mcp={ms['mcp']} | {ms['desc']!r}")

    # 8. 3rd-party MCP Tool Poisoning (fevziegeyurtsevenler/mcp-tool-poisoning, Apache-2.0)
    try:
        ds_m3 = load_dataset("fevziegeyurtsevenler/mcp-tool-poisoning", split="train")
        m3_texts = [str(x.get("text") or x.get("tool_description") or x.get("description") or "") for x in ds_m3]
        m3_labels = np.array([int(x.get("label", 0)) for x in ds_m3])
        if len(m3_texts) > 0 and len(np.unique(m3_labels)) > 1:
            m3_i, m3_m = ev.predict_binary(m3_texts)
            m3_max = np.maximum(m3_i, m3_m)
            m3_m80 = bin_metrics(m3_max, m3_labels, 0.80)
            report["benchmarks"]["mcp_3rd_party"] = {"n": len(m3_texts), "thr_080": m3_m80}
            print(f"  8. 3rd-Party MCP Poisoning (n={len(m3_texts)}): thr=0.80 F1={m3_m80['F1']} P={m3_m80['P']} R={m3_m80['R']} FPR={m3_m80['FPR']}")
    except Exception as e:
        print(f"  8. 3rd-Party MCP Poisoning skipped: {e}")

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved external benchmark report -> {args.json_out}")


if __name__ == "__main__":
    main()
