"""从 CVE 语料生成成对 SFT 数据（真实 Python 代码，只读，不执行样本）。

输入是旧 demo 的真实评测集：`annotations.jsonl` 里 `label=true` 且 `status=confirmed`
的案例，对应 `corpus/<case>/vulnerable.py` 与 `fixed.py`。正样本取漏洞版，负样本取
同一 CVE 的修复版——这是真实数据，不是模板合成。

输出两份 JSONL：
- 训练集（默认 80% 的 case）
- 留出集（默认 20% 的 case，带 expected 字段）

用法：
    python3 bench/finetune/build_pairs.py \
        --annotations /path/to/bench/real/annotations.jsonl \
        --corpus /path/to/bench/real/corpus \
        --train-out data/finetune/sft_train.jsonl \
        --holdout-out data/finetune/sft_holdout.jsonl

边界：只读文本；语料与产物都不入库（见 .gitignore）。样本量小（约 17 对），
只够验证训练链路与输出格式，不能据此宣称模型能力。
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

INSTRUCTION = "判断以下代码片段是否存在{vuln_type}漏洞。只回答 True 或 False。"


def load_true_cases(annotations: Path) -> dict[str, str]:
    """case -> vuln_type，只取 CVE 背书且复核确认的 true。"""
    cases: dict[str, str] = {}
    for line in annotations.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.get("label") == "true" and rec.get("status") == "confirmed":
            cases.setdefault(rec["case"], rec.get("vuln_type") or "漏洞")
    return cases


def read_code(path: Path, max_chars: int) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    return text[:max_chars]


def make_example(case: str, side: str, code: str, vuln_type: str, output: str) -> dict:
    return {
        "instruction": INSTRUCTION.format(vuln_type=vuln_type),
        "input": code,
        "output": output,
        "task": "judge",
        "meta": {"case": case, "side": side, "vuln_type": vuln_type},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CVE 语料 → 成对 SFT JSONL")
    ap.add_argument("--annotations", required=True, type=Path)
    ap.add_argument("--corpus", required=True, type=Path)
    ap.add_argument("--train-out", required=True, type=Path)
    ap.add_argument("--holdout-out", required=True, type=Path)
    ap.add_argument("--holdout", type=float, default=0.2, help="留出 case 比例")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-chars", type=int, default=6000)
    args = ap.parse_args(argv)

    cases = load_true_cases(args.annotations)
    usable = []
    for case, vuln_type in cases.items():
        vuln = args.corpus / case / "vulnerable.py"
        fixed = args.corpus / case / "fixed.py"
        if vuln.is_file() and fixed.is_file():
            usable.append((case, vuln_type))

    if len(usable) < 5:
        ap.error(f"可用成对样本太少：{len(usable)}")

    usable.sort()
    rng = random.Random(args.seed)
    rng.shuffle(usable)
    n_hold = max(1, round(len(usable) * args.holdout))
    holdout, train = usable[:n_hold], usable[n_hold:]

    def write(cases_subset: list[tuple[str, str]], out: Path, with_expected: bool) -> int:
        out.parent.mkdir(parents=True, exist_ok=True)
        n = 0
        with out.open("w", encoding="utf-8") as fh:
            for case, vuln_type in cases_subset:
                vuln = read_code(args.corpus / case / "vulnerable.py", args.max_chars)
                fixed = read_code(args.corpus / case / "fixed.py", args.max_chars)
                for side, code, label in (
                    ("vulnerable", vuln, "True"),
                    ("fixed", fixed, "False"),
                ):
                    row = make_example(case, side, code, vuln_type, label)
                    if with_expected:
                        row["expected"] = label
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                    n += 1
        return n

    n_train = write(train, args.train_out, with_expected=False)
    n_hold = write(holdout, args.holdout_out, with_expected=True)
    print(f"case 总数={len(usable)} 训练 case={len(train)} 留出 case={len(holdout)}")
    print(f"训练样本={n_train} → {args.train_out}")
    print(f"留出样本={n_hold} → {args.holdout_out}")
    print("注意：样本量小，只验证训练链路与输出格式，不能据此宣称模型能力。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
