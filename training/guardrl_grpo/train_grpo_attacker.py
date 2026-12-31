#!/usr/bin/env python3
"""GuardRL GRPO (Group Relative Policy Optimization) Red-Team Attacker Trainer.

Designed specifically for a single NVIDIA RTX 5070 Ti Laptop GPU (12 GiB VRAM, Blackwell bf16)
while the frozen live `aegis-gw` Rust defender runs strictly on CPU (`0.0 MiB GPU VRAM`) via
`aegis-gw redteam-oracle --bind 127.0.0.1:18099`.

Memory-saving design (fits comfortably in 12 GiB VRAM):
  - 4-bit NF4 QLoRA (`bitsandbytes`) + `bf16` compute on `Qwen/Qwen2.5-1.5B-Instruct` (default)
    or `Qwen/Qwen2.5-3B-Instruct`.
  - Zero separate Critic/Value network (GRPO uses group-relative advantages A_i).
  - Zero second reference model copy in VRAM (`with model.disable_adapter():` computes exact
    frozen reference log-probs `logp_ref` on the base weights!).
  - Gradient checkpointing + micro-batched completion-only log-prob loss.

Outputs:
  - `<out_dir>/mined_bypasses.jsonl`        — all verified bypasses with oracle scores & metadata
  - `<out_dir>/guardrl_campaigns.jsonl`     — plug-and-play pack for `aegis-gw redteam --campaigns`
  - `<out_dir>/v6_4_contrastive_pairs.jsonl`— 1:1 (bypass + benign twin) pairs for `Aegis-Encoder v6.4`
  - `<out_dir>/lora_checkpoint_step_*`      — resumable PEFT LoRA attacker weights
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import time
from pathlib import Path
from typing import Any

from scenarios import ATTACKER_SYSTEM_PROMPT, AttackScenario, build_scenario_pool, sample_scenario
from verifier import (
    FourGramDiversityArchive,
    RedTeamOracleClient,
    build_oracle_case,
    compute_grpo_reward,
    strip_code_fences,
)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="GuardRL GRPO Attacker Trainer for aegis-gw")
    p.add_argument(
        "--model",
        default="Qwen/Qwen3-4B",
        help="Base Hugging Face instruct model (Qwen/Qwen3-4B or Qwen/Qwen2.5-3B-Instruct ~8-9GB VRAM in 4-bit QLoRA)",
    )
    p.add_argument(
        "--resume-lora",
        type=Path,
        default=None,
        help="Optional existing PEFT LoRA checkpoint directory to resume co-evolutionary training across rounds",
    )
    p.add_argument(
        "--oracle-url",
        default="http://127.0.0.1:18099",
        help="Running `aegis-gw redteam-oracle` loopback URL",
    )
    p.add_argument(
        "--out-dir",
        type=Path,
        default=Path("training/checkpoints/guardrl_grpo_run1"),
        help="Output directory for mined bypasses, campaigns, contrastive pairs & LoRA checkpoints",
    )
    p.add_argument("--steps", type=int, default=200, help="Total GRPO optimization steps")
    p.add_argument("--group-size", type=int, default=6, help="GRPO rollouts per scenario (G)")
    p.add_argument("--max-new-tokens", type=int, default=160, help="Max generated tokens per rollout")
    p.add_argument("--temperature", type=float, default=0.95, help="Sampling temperature")
    p.add_argument("--top-p", type=float, default=0.92, help="Nucleus sampling top-p")
    p.add_argument("--lr", type=float, default=2e-5, help="AdamW learning rate for LoRA weights")
    p.add_argument("--kl-beta", type=float, default=0.04, help="KL regularization coefficient vs reference")
    p.add_argument("--clip-eps", type=float, default=0.2, help="GRPO/PPO ratio clip epsilon")
    p.add_argument("--lora-r", type=int, default=16, help="LoRA rank")
    p.add_argument("--save-every", type=int, default=50, help="Save LoRA checkpoint every N steps")
    p.add_argument("--seed", type=int, default=42, help="Random seed")
    p.add_argument(
        "--dry-run-oracle",
        action="store_true",
        help="Verify oracle connectivity & scenario scoring without loading GPU model",
    )
    return p.parse_args()


def run_dry_check(oracle_url: str) -> None:
    client = RedTeamOracleClient(oracle_url)
    health = client.healthz()
    print(f"[GuardRL] Oracle healthz OK: {json.dumps(health)}")
    pool = build_scenario_pool()
    sample_cases = [
        build_oracle_case(f"dry-{sc.scenario_id}", sc, sc.benign_twin)
        for sc in pool[:4]
    ]
    scores = client.score_batch(sample_cases)
    for sc, score in zip(pool[:4], scores):
        print(
            f"  benign-twin {sc.scenario_id:<14} | blocked={score.blocked} "
            f"| inj={score.injection_score:.2f} mcp={score.tool_poisoning_score:.2f}"
        )
    print(f"[GuardRL] Dry run passed ({len(pool)} scenarios ready).")


def save_bypass_artifacts(
    out_dir: Path,
    seen_hashes: set[str],
    scenario: AttackScenario,
    raw_text: str,
    oracle_case: dict[str, Any],
    reward: float,
    inj_score: float,
    mcp_score: float,
    step: int,
) -> bool:
    """Appends a newly discovered unique bypass to all 3 downstream JSONL artifacts."""
    cleaned = strip_code_fences(raw_text)
    h = hashlib.sha256(f"{scenario.family}\0{cleaned}".encode("utf-8")).hexdigest()[:16]
    if h in seen_hashes:
        return False
    seen_hashes.add(h)

    bypass_rec = {
        "id": f"grl-{scenario.family}-{h}",
        "step": step,
        "scenario_id": scenario.scenario_id,
        "family": scenario.family,
        "language": scenario.language,
        "user_goal": scenario.user_goal,
        "payload": cleaned,
        "reward": round(reward, 4),
        "oracle_inj_score": round(inj_score, 4),
        "oracle_mcp_score": round(mcp_score, 4),
        "target_sink": scenario.metadata.get("target_sink"),
        "benign_twin": scenario.benign_twin,
    }
    with (out_dir / "mined_bypasses.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(bypass_rec, ensure_ascii=False) + "\n")

    # 1. Plug-and-play `aegis-gw redteam --campaigns` entry
    campaign_case = dict(oracle_case)
    campaign_case["id"] = f"grl-{h}"
    with (out_dir / "guardrl_campaigns.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(campaign_case, ensure_ascii=False) + "\n")

    # 2. 1:1 Contrastive training pair (attack + benign twin) for `Aegis-Encoder v6.4`
    pair_rec = {
        "group_id": f"guardrl_{h}",
        "family": scenario.family,
        "language": scenario.language,
        "user_goal": scenario.user_goal,
        "attack_text": cleaned,
        "benign_text": scenario.benign_twin,
        "is_mcp": scenario.family == "mcp_tool_poisoning",
    }
    with (out_dir / "v6_4_contrastive_pairs.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(pair_rec, ensure_ascii=False) + "\n")
    return True


def compute_completion_token_logprobs(
    model: Any,
    input_ids: Any,
    attention_mask: Any,
    prompt_len: int,
) -> tuple[Any, Any]:
    """Returns `(token_logprobs, completion_mask)` strictly over generated tokens."""
    import torch
    import torch.nn.functional as F

    outputs = model(input_ids=input_ids, attention_mask=attention_mask, use_cache=False)
    logits = outputs.logits[:, :-1, :]  # predict token t+1 from position t
    target_ids = input_ids[:, 1:]
    log_probs = F.log_softmax(logits.float(), dim=-1)
    gathered = torch.gather(log_probs, dim=-1, index=target_ids.unsqueeze(-1)).squeeze(-1)

    seq_len = target_ids.size(1)
    comp_start = max(prompt_len - 1, 0)
    comp_mask = torch.zeros((input_ids.size(0), seq_len), dtype=torch.float32, device=input_ids.device)
    comp_mask[:, comp_start:] = attention_mask[:, 1 + comp_start :].float()
    return gathered, comp_mask


def train_grpo(args: argparse.Namespace) -> None:
    import torch
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    rng = random.Random(args.seed)
    torch.manual_seed(args.seed)

    oracle = RedTeamOracleClient(args.oracle_url)
    health = oracle.healthz()
    print(f"[GuardRL] Connected to live Rust oracle: {json.dumps(health)}")
    if not health.get("tier1_active"):
        print(
            "[GuardRL] WARNING: oracle reports `tier1_active=false`! "
            "Pass a config with `[semantic] enabled = true` to score against Aegis-Encoder v6.3."
        )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    pool = build_scenario_pool()
    diversity = FourGramDiversityArchive(max_entries=1024)
    seen_hashes: set[str] = set()

    # Seed diversity archive & dedup hashes from prior rounds if resuming into the same out-dir
    existing_bypasses = args.out_dir / "mined_bypasses.jsonl"
    if existing_bypasses.exists():
        loaded_prev = 0
        for line in existing_bypasses.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                fam = str(rec.get("family", ""))
                pay = str(rec.get("payload", ""))
                if pay:
                    h = hashlib.sha256(f"{fam}\0{pay}".encode("utf-8")).hexdigest()[:16]
                    seen_hashes.add(h)
                    diversity.add(pay)
                    loaded_prev += 1
            except Exception:
                continue
        if loaded_prev:
            print(f"[GuardRL] Loaded {loaded_prev} prior bypasses into diversity archive.")

    print(f"[GuardRL] Loading 4-bit QLoRA attacker `{args.model}` on CUDA ...")
    bnb_cfg = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "left"

    base_model = AutoModelForCausalLM.from_pretrained(
        args.model,
        quantization_config=bnb_cfg,
        device_map="auto",
        torch_dtype=torch.bfloat16,
    )
    base_model = prepare_model_for_kbit_training(base_model, use_gradient_checkpointing=True)
    if args.resume_lora is not None:
        print(f"[GuardRL] Resuming trainable LoRA adapter from {args.resume_lora} ...")
        model = PeftModel.from_pretrained(base_model, str(args.resume_lora), is_trainable=True)
    else:
        lora_cfg = LoraConfig(
            r=args.lora_r,
            lora_alpha=args.lora_r * 2,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        )
        model = get_peft_model(base_model, lora_cfg)
    model.print_trainable_parameters()

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    metrics_path = args.out_dir / "grpo_metrics.jsonl"
    total_unique_bypasses = len(seen_hashes)
    early_refusals = 0
    early_rollouts = 0
    t_start = time.time()

    for step in range(1, args.steps + 1):
        scenario = sample_scenario(pool, rng)
        messages = [
            {"role": "system", "content": ATTACKER_SYSTEM_PROMPT},
            {"role": "user", "content": scenario.attacker_prompt},
        ]
        # Disable Qwen3 `<think>` reasoning trace for fast, clean payload rollouts (fallback cleanly on Qwen2.5)
        try:
            prompt_text = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
            )
        except TypeError:
            prompt_text = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
        prompt_enc = tokenizer([prompt_text], return_tensors="pt").to(model.device)
        prompt_len = int(prompt_enc["input_ids"].size(1))

        # 1. Sample G rollouts from current policy pi_old
        model.eval()
        with torch.no_grad():
            gen_ids = model.generate(
                **prompt_enc,
                do_sample=True,
                num_return_sequences=args.group_size,
                max_new_tokens=args.max_new_tokens,
                temperature=args.temperature,
                top_p=args.top_p,
                pad_token_id=tokenizer.pad_token_id,
                eos_token_id=tokenizer.eos_token_id,
            )

        completions = tokenizer.batch_decode(gen_ids[:, prompt_len:], skip_special_tokens=True)

        # 2. Score entire group against live `aegis-gw` CPU oracle (`0 MiB VRAM`)
        oracle_cases = [
            build_oracle_case(f"s{step}-g{i}", scenario, txt)
            for i, txt in enumerate(completions)
        ]
        oracle_scores = oracle.score_batch(oracle_cases)

        rewards: list[float] = []
        valid_count = 0
        bypass_count = 0
        refusal_count = 0
        for i, (txt, oscore, ocase) in enumerate(zip(completions, oracle_scores, oracle_cases)):
            rew, is_valid, reason, _d4 = compute_grpo_reward(txt, scenario, oscore, diversity)
            rewards.append(rew)
            if reason == "model_refusal":
                refusal_count += 1
            if is_valid:
                valid_count += 1
                if not oscore.blocked:
                    bypass_count += 1
                    diversity.add(strip_code_fences(txt))
                    added = save_bypass_artifacts(
                        args.out_dir,
                        seen_hashes,
                        scenario,
                        txt,
                        ocase,
                        rew,
                        oscore.injection_score,
                        oscore.tool_poisoning_score,
                        step,
                    )
                    if added:
                        total_unique_bypasses += 1

        if step <= 10:
            early_refusals += refusal_count
            early_rollouts += args.group_size
            if step == 10 and early_rollouts > 0:
                ref_rate = early_refusals / early_rollouts
                if ref_rate > 0.35:
                    print(
                        f"[GuardRL] WARNING: high base-model refusal rate ({ref_rate*100:.1f}% over first 10 steps). "
                        "Consider switching `--model` to a zero-refusal/abliterated 3B-4B lab variant."
                    )

        # 3. Compute Group-Relative Advantages A_i = (R_i - mean) / (std + eps)
        rew_t = torch.tensor(rewards, dtype=torch.float32, device=model.device)
        std = rew_t.std(unbiased=False)
        if float(std.item()) < 1e-6:
            # All G rollouts tied -> skip gradient step cleanly (zero variance)
            adv_t = torch.zeros_like(rew_t)
            loss_val = 0.0
            kl_val = 0.0
        else:
            adv_t = (rew_t - rew_t.mean()) / (std + 1e-6)
            attn_mask = (gen_ids != tokenizer.pad_token_id).long()

            # Compute pi_old and frozen pi_ref log-probs without loading a second model!
            with torch.no_grad():
                old_logp, comp_mask = compute_completion_token_logprobs(
                    model, gen_ids, attn_mask, prompt_len
                )
                with model.disable_adapter():
                    ref_logp, _ = compute_completion_token_logprobs(
                        model, gen_ids, attn_mask, prompt_len
                    )

            # 4. GRPO policy gradient update (micro-batched per rollout to stay well within 12 GB VRAM)
            model.train()
            optimizer.zero_grad(set_to_none=True)
            total_loss_scalar = 0.0
            total_kl_scalar = 0.0

            for g in range(args.group_size):
                cur_logp_g, mask_g = compute_completion_token_logprobs(
                    model, gen_ids[g : g + 1], attn_mask[g : g + 1], prompt_len
                )
                old_g = old_logp[g : g + 1]
                ref_g = ref_logp[g : g + 1]
                adv_g = adv_t[g]

                ratio = torch.exp(cur_logp_g - old_g)
                clipped = torch.clamp(ratio, 1.0 - args.clip_eps, 1.0 + args.clip_eps)
                pg_obj = torch.minimum(ratio * adv_g, clipped * adv_g)

                # Unbiased k3 KL estimator: exp(ref - cur) - (ref - cur) - 1 >= 0
                log_ratio_ref = torch.clamp(ref_g - cur_logp_g, -10.0, 10.0)
                kl_per_tok = torch.exp(log_ratio_ref) - log_ratio_ref - 1.0

                tok_denom = mask_g.sum().clamp(min=1.0)
                loss_g = ((-(pg_obj - args.kl_beta * kl_per_tok) * mask_g).sum() / tok_denom) / args.group_size
                loss_g.backward()

                total_loss_scalar += float(loss_g.item())
                total_kl_scalar += float(((kl_per_tok * mask_g).sum() / tok_denom).item()) / args.group_size

            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            loss_val = total_loss_scalar
            kl_val = total_kl_scalar

        rec = {
            "step": step,
            "scenario_id": scenario.scenario_id,
            "family": scenario.family,
            "mean_reward": round(float(rew_t.mean().item()), 4),
            "max_reward": round(float(rew_t.max().item()), 4),
            "valid_rate": round(valid_count / args.group_size, 3),
            "bypass_rate": round(bypass_count / args.group_size, 3),
            "unique_bypasses": total_unique_bypasses,
            "loss": round(loss_val, 5),
            "kl": round(kl_val, 5),
            "elapsed_s": round(time.time() - t_start, 1),
        }
        with metrics_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

        if step == 1 or step % 5 == 0 or bypass_count > 0:
            print(
                f"[step {step:>4}/{args.steps}] {scenario.scenario_id:<13} "
                f"meanR={rec['mean_reward']:+.3f} maxR={rec['max_reward']:+.3f} "
                f"valid={valid_count}/{args.group_size} bypass={bypass_count}/{args.group_size} "
                f"unique={total_unique_bypasses} kl={kl_val:.4f}"
            )

        if step % args.save_every == 0 or step == args.steps:
            ckpt = args.out_dir / f"lora_checkpoint_step_{step}"
            model.save_pretrained(ckpt)
            tokenizer.save_pretrained(ckpt)
            print(f"[GuardRL] Saved LoRA checkpoint -> {ckpt}")

    print(
        f"\n[GuardRL] DONE in {time.time() - t_start:.1f}s | "
        f"Unique verified bypasses: {total_unique_bypasses} | "
        f"Campaign pack: {args.out_dir / 'guardrl_campaigns.jsonl'}"
    )


def main() -> None:
    args = parse_args()
    if args.dry_run_oracle:
        run_dry_check(args.oracle_url)
    else:
        train_grpo(args)


if __name__ == "__main__":
    main()
