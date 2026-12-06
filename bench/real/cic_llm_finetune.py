"""CIC-IDS2018 研判层 LoRA 微调腿（A4 补充：给 LLM 补上"微调后"的一腿）。

问题：现有 A4 对照是「监督 GBDT vs 零样本 LLM」，不对称；据此说"押 GBDT"只回答
"现成 LLM 值不值得押"。本脚本在同一份 CIC-IDS2018 数据、同一时间 80/20 切分的
**训练侧**上做 LoRA 微调，再用 `cic_llm_eval.py --adapter` 在同一切分的测试抽样上
重跑同一套约束式打分与阈值扫描，回答"有限算力微调后能否追上 GBDT"。

协议（与评测腿严格对齐）：
- prompt 复用 `cic_llm_eval.build_prompt`：同一 system 提示、同一特征序列化、同一
  "Answer with exactly one word: ATTACK or NORMAL."，保证训练/评测格式一致。
- 答案 token 复用 ` ATTACK` / ` NORMAL`（单 token），只在答案上算 loss。
- 训练样本只从 temporal 80/20 的 **train 侧**抽，测试侧不参与；默认按类平衡各抽
  1000 条（seed=42），不是全量训练，属"有限算力微调"，结论按这个口径写。
- LoRA：r=8、alpha=16、dropout=0.05、q/k/v/o/gate/up/down_proj；CPU fp32。

产物：adapter 与 `train_meta.json` 写在 `--out` 下（默认放 `bench/real/.cache/`，
不入库）。训练数据不落盘；需要复现时用同一命令重跑。

用法：
  .venv-rkllm/bin/python -m bench.real.cic_llm_finetune \
    --csv bench/real/.cache/cic-ids2018/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv \
    --train-attack 1000 --train-benign 1000 --epochs 1 \
    --out bench/real/.cache/cic-llm-adapter-thu01
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

import numpy as np

try:
    from bench.real.cic_data import build_dataset, temporal_split
    from bench.real.cic_llm_eval import (
        ATTACK_LABEL,
        BENIGN_LABEL,
        DEFAULT_CSV,
        DEFAULT_MODEL,
        build_prompt,
        label_token_ids,
        read_feature_names,
        short_feature_names,
    )
except ImportError:  # 直接跑脚本时
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from bench.real.cic_data import build_dataset, temporal_split
    from bench.real.cic_llm_eval import (
        ATTACK_LABEL,
        BENIGN_LABEL,
        DEFAULT_CSV,
        DEFAULT_MODEL,
        build_prompt,
        label_token_ids,
        read_feature_names,
        short_feature_names,
    )


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--csv", action="append", help="可多次给；默认取缓存里的首个日文件")
    p.add_argument("--train-frac", type=float, default=0.8)
    p.add_argument("--train-attack", type=int, default=1000)
    p.add_argument("--train-benign", type=int, default=1000)
    p.add_argument("--base-model", default=DEFAULT_MODEL)
    p.add_argument("--out", required=True, help="adapter 输出目录（放 .cache，不入库）")
    p.add_argument("--epochs", type=float, default=1.0)
    p.add_argument("--lr", type=float, default=2e-4)
    p.add_argument("--max-len", type=int, default=1024)
    p.add_argument("--batch-size", type=int, default=2)
    p.add_argument("--grad-accum", type=int, default=4)
    p.add_argument("--lora-r", type=int, default=8)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--threads", type=int, default=16)
    p.add_argument("--max-steps", type=int, default=-1, help=">0 时只跑这么多步（测速用）")
    p.add_argument("--log-every", type=int, default=10)
    p.add_argument(
        "--short-names",
        action="store_true",
        help="特征名用 f1..fN（与 cic_llm_eval --short-names 同格式）",
    )
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    import torch
    from datasets import Dataset
    from peft import LoraConfig, get_peft_model
    from transformers import (
        AutoModelForCausalLM,
        AutoTokenizer,
        Trainer,
        TrainingArguments,
    )

    torch.set_num_threads(max(1, args.threads))

    csv_paths = args.csv or [DEFAULT_CSV]
    X, y, ts, stats = build_dataset(csv_paths)
    if len(y) == 0:
        print("没有读到数据", file=sys.stderr)
        return 2
    names = read_feature_names(csv_paths[0])
    if args.short_names:
        names = short_feature_names(names)
    if len(names) != X.shape[1]:
        raise SystemExit(f"特征名 {len(names)} 与数据维度 {X.shape[1]} 不一致")

    train_idx, test_idx = temporal_split(ts, args.train_frac)
    rng = random.Random(args.seed)
    train_attack_pool = train_idx[y[train_idx] == 1]
    train_benign_pool = train_idx[y[train_idx] == 0]
    take_a = min(args.train_attack, len(train_attack_pool))
    take_b = min(args.train_benign, len(train_benign_pool))
    picks = list(rng.sample(list(train_attack_pool), take_a)) + list(
        rng.sample(list(train_benign_pool), take_b)
    )
    rng.shuffle(picks)
    if take_a < args.train_attack or take_b < args.train_benign:
        print(
            f"训练侧样本不足：attack {len(train_attack_pool)} / benign "
            f"{len(train_benign_pool)}，按可用量抽取",
            file=sys.stderr,
        )

    print(f"loading model: {args.base_model}", file=sys.stderr)
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    attack_id, benign_id = label_token_ids(tokenizer)
    attack_ids = tokenizer.encode(ATTACK_LABEL, add_special_tokens=False)
    benign_ids = tokenizer.encode(BENIGN_LABEL, add_special_tokens=False)
    eos_id = tokenizer.eos_token_id

    encoded = []
    truncations = 0
    prompt_lens = []
    for idx in picks:
        prompt = build_prompt(tokenizer, names, X[idx])
        prompt_ids = tokenizer(prompt, add_special_tokens=False).input_ids
        answer_ids = (attack_ids if int(y[idx]) == 1 else benign_ids) + [eos_id]
        if len(answer_ids) >= args.max_len:
            answer_ids = answer_ids[: args.max_len]
            prompt_ids = []
            truncations += 1
        elif len(prompt_ids) + len(answer_ids) > args.max_len:
            prompt_ids = prompt_ids[-(args.max_len - len(answer_ids)):]
            truncations += 1
        prompt_lens.append(len(prompt_ids) + len(answer_ids))
        encoded.append(
            {
                "input_ids": prompt_ids + answer_ids,
                "labels": [-100] * len(prompt_ids) + answer_ids,
            }
        )
    if truncations:
        print(
            f"注意：{truncations}/{len(picks)} 条超长被截断（max_len={args.max_len}）",
            file=sys.stderr,
        )

    dataset = Dataset.from_list(encoded)
    pad_id = tokenizer.pad_token_id

    def collate(batch):
        width = max(len(x["input_ids"]) for x in batch)
        input_ids, labels, attention = [], [], []
        for x in batch:
            pad = width - len(x["input_ids"])
            input_ids.append(x["input_ids"] + [pad_id] * pad)
            labels.append(x["labels"] + [-100] * pad)
            attention.append([1] * len(x["input_ids"]) + [0] * pad)
        return {
            "input_ids": torch.tensor(input_ids),
            "labels": torch.tensor(labels),
            "attention_mask": torch.tensor(attention),
        }

    t0 = time.time()
    model = AutoModelForCausalLM.from_pretrained(args.base_model, dtype=torch.float32)
    lora = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_r * 2,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=[
            "q_proj", "k_proj", "v_proj", "o_proj",
            "gate_proj", "up_proj", "down_proj",
        ],
    )
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()

    training = TrainingArguments(
        output_dir=str(args.out),
        per_device_train_batch_size=args.batch_size,
        gradient_accumulation_steps=args.grad_accum,
        num_train_epochs=args.epochs,
        max_steps=args.max_steps,
        learning_rate=args.lr,
        logging_steps=args.log_every,
        save_strategy="no",
        report_to=[],
        seed=args.seed,
        remove_unused_columns=False,
        dataloader_num_workers=0,
        bf16=False,
        fp16=False,
        disable_tqdm=True,
    )
    trainer = Trainer(
        model=model, args=training, train_dataset=dataset, data_collator=collate
    )
    train_start = time.time()
    result = trainer.train()
    train_s = time.time() - train_start

    args.out = Path(args.out)
    args.out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(args.out)
    tokenizer.save_pretrained(args.out)
    meta = {
        "base_model": args.base_model,
        "method": "LoRA SFT, 答案 token 与评测腿一致（ ATTACK / NORMAL）",
        "data": {
            "files": csv_paths,
            "train_rows_total": int(len(train_idx)),
            "test_rows_total": int(len(test_idx)),
            "train_attack_available": int(len(train_attack_pool)),
            "train_benign_available": int(len(train_benign_pool)),
            "train_attack_used": take_a,
            "train_benign_used": take_b,
            "sampling_seed": args.seed,
            "note": "只从 temporal 训练侧抽样；测试侧未参与训练",
        },
        "hyper": {
            "epochs": args.epochs,
            "max_steps": args.max_steps,
            "lr": args.lr,
            "lora_r": args.lora_r,
            "lora_alpha": args.lora_r * 2,
            "lora_dropout": 0.05,
            "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj",
                               "gate_proj", "up_proj", "down_proj"],
            "feature_names": "short (f1..fN)" if args.short_names else "full",
            "max_len": args.max_len,
            "batch_size": args.batch_size,
            "grad_accum": args.grad_accum,
            "dtype": "float32",
            "device": "cpu",
        },
        "tokens": {
            "prompt_plus_answer_p50": float(np.percentile(prompt_lens, 50)),
            "max": int(max(prompt_lens)),
            "truncated": truncations,
        },
        "attack_token_id": attack_id,
        "benign_token_id": benign_id,
        "train_loss": float(result.training_loss),
        "elapsed_s": train_s,
        "load_s": train_start - t0,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    (args.out / "train_meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        f"adapter 已保存：{args.out}  loss={result.training_loss:.4f}  "
        f"elapsed={train_s:.0f}s  examples={len(picks)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())