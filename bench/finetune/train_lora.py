"""LoRA 微调：让 0.5B/1.5B 模型稳定输出 True/False 安全判定。

用法：
    python3 bench/finetune/train_lora.py \
        --data data/finetune/sft_train.jsonl \
        --base-model Qwen/Qwen2.5-Coder-0.5B-Instruct \
        --out data/finetune/adapter-0.5b

说明：
- 只在 assistant 回复上算 loss（prompt 部分标 -100），避免模型学成续写代码。
- 默认 LoRA r=8，bf16；显存不够时加 --fp32。
- 产物是 adapter 权重，不入库（.gitignore 已排除 data/finetune/）。

边界：训练数据规模小（约 30 条）时，本脚本只用于验证链路与格式服从，
不能据此宣称判定准确率。
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

SYSTEM = "你是安全判定引擎。只回答 True 或 False，不要解释。"


def load_rows(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    if not rows:
        raise SystemExit(f"训练数据为空：{path}")
    return rows


def build_prompt(tokenizer, instruction: str, code: str) -> str:
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": f"{instruction}\n\n```python\n{code}\n```"},
    ]
    return tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True
    )


def encode(tokenizer, row: dict, max_len: int) -> dict:
    prompt = build_prompt(tokenizer, row["instruction"], row["input"])
    answer = row["output"].strip()
    prompt_ids = tokenizer(prompt, add_special_tokens=False).input_ids
    ans_ids = tokenizer(" " + answer, add_special_tokens=False).input_ids
    ans_ids = ans_ids + [tokenizer.eos_token_id]
    if len(ans_ids) >= max_len:
        ans_ids = ans_ids[:max_len]
        prompt_ids = []
    else:
        prompt_ids = prompt_ids[-(max_len - len(ans_ids)):]
    input_ids = prompt_ids + ans_ids
    labels = [-100] * len(prompt_ids) + ans_ids
    return {"input_ids": input_ids, "labels": labels}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LoRA 微调安全判定模型")
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--base-model", default="Qwen/Qwen2.5-Coder-0.5B-Instruct")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--epochs", type=float, default=5.0)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--max-len", type=int, default=1024)
    ap.add_argument("--grad-accum", type=int, default=4)
    ap.add_argument("--lora-r", type=int, default=8)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--fp32", action="store_true", help="显存/兼容性问题时用 fp32")
    args = ap.parse_args(argv)

    try:
        import torch
        from datasets import Dataset
        from peft import LoraConfig, get_peft_model
        from transformers import (
            AutoModelForCausalLM,
            AutoTokenizer,
            Trainer,
            TrainingArguments,
        )
    except ImportError as exc:  # pragma: no cover - 环境问题
        raise SystemExit(
            f"训练依赖未安装：{exc}\n先在 requirements.txt 里取消微调依赖注释并安装"
        ) from exc

    rows = load_rows(args.data)
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    encoded = [encode(tokenizer, row, args.max_len) for row in rows]
    dataset = Dataset.from_list(encoded)

    def collate(batch):
        max_len = max(len(x["input_ids"]) for x in batch)
        pad_id = tokenizer.pad_token_id
        input_ids, labels, attention = [], [], []
        for x in batch:
            pad = max_len - len(x["input_ids"])
            input_ids.append(x["input_ids"] + [pad_id] * pad)
            labels.append(x["labels"] + [-100] * pad)
            attention.append([1] * len(x["input_ids"]) + [0] * pad)
        return {
            "input_ids": torch.tensor(input_ids),
            "labels": torch.tensor(labels),
            "attention_mask": torch.tensor(attention),
        }

    cuda = torch.cuda.is_available()
    dtype = torch.float32 if args.fp32 or not cuda else torch.bfloat16
    model = AutoModelForCausalLM.from_pretrained(args.base_model, torch_dtype=dtype)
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
        per_device_train_batch_size=1,
        gradient_accumulation_steps=args.grad_accum,
        num_train_epochs=args.epochs,
        learning_rate=args.lr,
        logging_steps=1,
        save_strategy="no",
        report_to=[],
        seed=args.seed,
        remove_unused_columns=False,
        dataloader_num_workers=0,
        bf16=(dtype == torch.bfloat16),
        fp16=False,
    )
    trainer = Trainer(model=model, args=training, train_dataset=dataset, data_collator=collate)
    result = trainer.train()

    args.out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(args.out)
    tokenizer.save_pretrained(args.out)
    meta = {
        "base_model": args.base_model,
        "train_examples": len(rows),
        "epochs": args.epochs,
        "lr": args.lr,
        "lora_r": args.lora_r,
        "max_len": args.max_len,
        "train_loss": result.training_loss,
        "device": "cuda" if cuda else "cpu",
    }
    (args.out / "train_meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"adapter 已保存：{args.out}  loss={result.training_loss:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
