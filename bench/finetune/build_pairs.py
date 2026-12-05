"""从 CVE 语料生成成对 SFT 数据（真实 Python 代码，只读，不执行样本）。

输入两种格式，按 `--manifest` / `--annotations` 选择：
- manifest（推荐）：`fetch_cve_pairs.py` 的产物，每个 case 都是真漏洞修复对
  （vulnerable.py / fixed.py），正样本漏洞版、负样本修复版。
- annotations（旧 demo 评测集）：只取 `label=true` 且 `status=confirmed` 的案例，
  且须同时存在 vulnerable.py / fixed.py。

输出两份 JSONL：
- 训练集（默认 80% 的 case）
- 留出集（默认 20% 的 case，带 expected 字段）

用法：
    python3 bench/finetune/build_pairs.py \
        --manifest bench/finetune/manifest.json \
        --corpus bench/finetune/corpus \
        --train-out data/finetune/sft_train.jsonl \
        --holdout-out data/finetune/sft_holdout.jsonl

边界：只读文本；语料与产物都不入库（见 .gitignore）。所有标签来自 CVE 修复提交
（漏洞版）与其父提交（修复版），未逐条人工复核，属弱标签。
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

INSTRUCTION = "判断以下代码片段是否存在{vuln_type}漏洞。只回答 True 或 False。"


def load_cases_from_manifest(manifest: Path) -> dict[str, tuple[str, dict]]:
    """case -> (vuln_type, changed_lines)。manifest 里的 case 都是真实 CVE 修复对。"""
    data = json.loads(manifest.read_text(encoding="utf-8"))
    cases: dict[str, tuple[str, dict]] = {}
    for rec in data.get("cases") or []:
        case = rec.get("id")
        if case:
            changed = rec.get("changed_lines") or {}
            cases.setdefault(case, (rec.get("vuln_type") or "漏洞", changed))
    return cases


def load_true_cases(annotations: Path) -> dict[str, tuple[str, dict]]:
    """case -> (vuln_type, {})，只取 CVE 背书且复核确认的 true。"""
    cases: dict[str, tuple[str, dict]] = {}
    for line in annotations.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.get("label") == "true" and rec.get("status") == "confirmed":
            cases.setdefault(rec["case"], (rec.get("vuln_type") or "漏洞", {}))
    return cases


def read_code(path: Path, max_chars: int) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    return text[:max_chars]


def read_window(path: Path, changed_lines: list[int], context: int, max_chars: int) -> str:
    """取变化行附近的小窗口。标签是文件级的，但漏洞只占少数行——整文件贴进去时，
    修复版里残留的可疑 API 会让「修复版」看起来仍像漏洞，标签就模糊了。
    只留变化行 ±context 行，窗口里的行为才对应标签。"""
    if not changed_lines:
        return read_code(path, max_chars)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    centers = sorted(set(changed_lines))
    # 合并相邻窗口，避免同一区域被切成多段
    ranges: list[tuple[int, int]] = []
    for center in centers:
        start = max(1, center - context)
        end = min(len(lines), center + context)
        if ranges and start <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
        else:
            ranges.append((start, end))
    parts = []
    for start, end in ranges:
        window = lines[start - 1:end]
        parts.append(f"# 行 {start}-{end}\n" + "\n".join(window))
    return "\n\n".join(parts)[:max_chars]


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
    ap.add_argument("--manifest", type=Path, help="fetch_cve_pairs.py 产物（推荐）")
    ap.add_argument("--annotations", type=Path, help="旧 demo annotations.jsonl")
    ap.add_argument("--corpus", required=True, type=Path)
    ap.add_argument("--train-out", required=True, type=Path)
    ap.add_argument("--holdout-out", required=True, type=Path)
    ap.add_argument("--holdout", type=float, default=0.2, help="留出 case 比例")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-chars", type=int, default=6000)
    ap.add_argument("--window", action="store_true", default=True,
                    help="只取变化行附近窗口（默认开，标签更干净）")
    ap.add_argument("--no-window", dest="window", action="store_false",
                    help="整文件（标签模糊，修复版残留可疑 API 会带脏）")
    ap.add_argument("--context", type=int, default=15, help="窗口上下文行数")
    args = ap.parse_args(argv)

    if args.manifest:
        cases = load_cases_from_manifest(args.manifest)
    elif args.annotations:
        cases = load_true_cases(args.annotations)
    else:
        ap.error("需要 --manifest 或 --annotations 之一")
    usable = []
    for case, (vuln_type, changed) in cases.items():
        vuln = args.corpus / case / "vulnerable.py"
        fixed = args.corpus / case / "fixed.py"
        if vuln.is_file() and fixed.is_file():
            usable.append((case, vuln_type, changed))

    if len(usable) < 5:
        ap.error(f"可用成对样本太少：{len(usable)}")

    usable.sort(key=lambda x: x[0])
    rng = random.Random(args.seed)
    rng.shuffle(usable)
    n_hold = max(1, round(len(usable) * args.holdout))
    holdout, train = usable[:n_hold], usable[n_hold:]

    def write(cases_subset, out: Path, with_expected: bool) -> int:
        out.parent.mkdir(parents=True, exist_ok=True)
        n = 0
        with out.open("w", encoding="utf-8") as fh:
            for case, vuln_type, changed in cases_subset:
                vuln_changed = sorted(set(changed.get("vulnerable", [])))
                fixed_changed = sorted(set(changed.get("fixed", [])))
                if args.window:
                    vuln = read_window(
                        args.corpus / case / "vulnerable.py", vuln_changed,
                        args.context, args.max_chars,
                    )
                    fixed = read_window(
                        args.corpus / case / "fixed.py", fixed_changed,
                        args.context, args.max_chars,
                    )
                else:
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
    print(f"窗口={'开（±' + str(args.context) + ' 行）' if args.window else '关（整文件）'}")
    print(f"训练样本={n_train} → {args.train_out}")
    print(f"留出样本={n_hold} → {args.holdout_out}")
    print("标签来自 CVE 修复对，未逐条人工复核（弱标签）。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
