"""评测微调前后：输出格式服从率、留出集准确率、单条延迟。

用法：
    # 基线（不加载 adapter）
    python3 bench/finetune/eval_lora.py --eval data/finetune/sft_holdout.jsonl \
        --base-model Qwen/Qwen2.5-Coder-0.5B-Instruct --out data/finetune/eval_base.json

    # 微调后
    python3 bench/finetune/eval_lora.py --eval data/finetune/sft_holdout.jsonl \
        --base-model Qwen/Qwen2.5-Coder-0.5B-Instruct \
        --adapter data/finetune/adapter-0.5b --out data/finetune/eval_tuned.json

只写指标与逐条判定，不写源码。样本量很小时准确率没有统计意义，
重点看「格式服从率」：模型是否稳定只回 True/False。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

SYSTEM = "你是安全判定引擎。只回答 True 或 False，不要解释。"


def parse_verdict(text: str) -> str | None:
    head = (text or "").strip().split()[0].strip(".,:;") if (text or "").strip() else ""
    low = head.lower()
    if low.startswith("true"):
        return "True"
    if low.startswith("false"):
        return "False"
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="评测安全判定模型")
    ap.add_argument("--eval", required=True, type=Path)
    ap.add_argument("--base-model", default="Qwen/Qwen2.5-Coder-0.5B-Instruct")
    ap.add_argument("--adapter", type=Path, default=None)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--max-new-tokens", type=int, default=4)
    args = ap.parse_args(argv)

    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(f"训练依赖未安装：{exc}") from exc

    rows = [
        json.loads(line)
        for line in args.eval.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    model = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        torch_dtype=torch.bfloat16 if torch.cuda.is_available() else torch.float32,
    )
    if args.adapter:
        from peft import PeftModel

        model = PeftModel.from_pretrained(model, str(args.adapter))
    model.eval()
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)

    results, latencies = [], []
    format_ok = correct = 0
    for row in rows:
        messages = [
            {"role": "system", "content": SYSTEM},
            {
                "role": "user",
                "content": f"{row['instruction']}\n\n```python\n{row['input']}\n```",
            },
        ]
        prompt = tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True
        )
        inputs = tokenizer(prompt, return_tensors="pt").to(device)
        start = time.monotonic()
        with torch.no_grad():
            out = model.generate(
                **inputs,
                max_new_tokens=args.max_new_tokens,
                do_sample=False,
                pad_token_id=tokenizer.pad_token_id,
            )
        latency = int((time.monotonic() - start) * 1000)
        text = tokenizer.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
        verdict = parse_verdict(text)
        expected = row.get("expected")
        ok = verdict is not None
        hit = verdict == expected
        format_ok += ok
        correct += hit
        latencies.append(latency)
        results.append(
            {
                "case": row.get("meta", {}).get("case"),
                "side": row.get("meta", {}).get("side"),
                "expected": expected,
                "verdict": verdict,
                "raw": text[:40],
                "latency_ms": latency,
            }
        )

    n = len(rows)
    latencies.sort()
    report = {
        "base_model": args.base_model,
        "adapter": str(args.adapter) if args.adapter else None,
        "n": n,
        "format_ok": format_ok,
        "format_rate": round(format_ok / n, 3) if n else 0,
        "correct": correct,
        "accuracy": round(correct / n, 3) if n else 0,
        "latency_ms_avg": round(sum(latencies) / n, 1) if n else 0,
        "latency_ms_p95": latencies[int(0.95 * (n - 1))] if n else 0,
        "device": device,
        "results": results,
        "note": "样本量小，准确率无统计意义；重点看 format_rate。",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"n={n} format={format_ok}/{n} correct={correct}/{n} "
        f"avg={report['latency_ms_avg']}ms → {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
