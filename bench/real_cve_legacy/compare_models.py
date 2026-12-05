"""对比真实 CVE 集上不同模型的判定结果（只读，不执行样本代码）。

输入是 `scan_cases.py --judge` 产出的 annotations.jsonl（可多份），输出一张
Markdown 对比表：规则层候选、送模型条数、判真/判假、top-3 展示口径与延迟。

用法：
    python3 bench/real/compare_models.py \
        --run "1.5B=bench/real/annotations.jsonl" \
        --run "0.5B=/tmp/real-05b.jsonl" \
        --out bench/real/compare.md
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.real.scan_cases import top_rows  # noqa: E402

DEFAULT_OUT = ROOT / "bench" / "real" / "compare.md"


def load_rows(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def summarize(rows: list[dict]) -> dict:
    """同时给出规则层结构与模型判定指标；未判定的行 status 为 None。"""
    labels = {name: 0 for name in ("true", "review_fixed", "review", "unknown", "suppressed")}
    statuses = {name: 0 for name in ("confirmed", "false_positive", "degraded", "dropped")}
    for row in rows:
        labels[row["label"]] = labels.get(row["label"], 0) + 1
        if row["status"] in statuses:
            statuses[row["status"]] += 1

    top = top_rows(rows)
    top_true = [row for row in top if row["label"] == "true"]
    top_noise = [row for row in top if row["label"] != "true"]
    cve_cases = {row["case"] for row in rows if row["label"] == "true"}
    top_true_cases = {row["case"] for row in top_true}
    latency = [row["latency_ms"] for row in rows if row.get("latency_ms") is not None]

    return {
        "candidates": len(rows),
        "labels": labels,
        "judged": sum(statuses.values()),
        **statuses,
        "true_n": labels["true"],
        "true_confirmed": sum(
            1 for row in rows if row["label"] == "true" and row["status"] == "confirmed"
        ),
        "review_fixed_confirmed": sum(
            1
            for row in rows
            if row["label"] == "review_fixed" and row["status"] == "confirmed"
        ),
        "unknown_rejected": sum(
            1 for row in rows if row["label"] == "unknown" and row["status"] == "false_positive"
        ),
        "top_n": len(top),
        "top_confirmed": sum(1 for row in top if row["status"] == "confirmed"),
        "top_rejected": sum(1 for row in top if row["status"] == "false_positive"),
        "top_true": len(top_true),
        "top_true_confirmed": sum(1 for row in top_true if row["status"] == "confirmed"),
        "top_noise": len(top_noise),
        "top_noise_rejected": sum(1 for row in top_noise if row["status"] == "false_positive"),
        "cve_cases": len(cve_cases),
        "cve_cases_top_true": len(top_true_cases),
        "latency_median": round(statistics.median(latency), 1) if latency else None,
        "latency_p95": sorted(latency)[int(len(latency) * 0.95) - 1] if latency else None,
    }


def _cell(value) -> str:
    return "—" if value is None else str(value)


def render(rule: dict, runs: list[tuple[str, dict]]) -> str:
    names = ["规则层"] + [name for name, _ in runs]
    summaries = [rule] + [summary for _, summary in runs]
    structural = {
        "案例候选",
        "静态排除",
        "true 候选",
        "top-3 送模型",
        "top-3 非 true",
        "命中 CVE 案例",
        "其中 top-3 含 true 候选",
    }
    lines = [
        "# 真实 CVE 集 · 模型对比",
        "",
        "> 同一批候选、同一套规则指纹；`规则层` 列不含模型判定，只表示规则会送出什么。",
        "",
        "| 指标 | " + " | ".join(names) + " |",
        "| --- | " + " | ".join("---:" for _ in names) + " |",
    ]
    rows = [
        ("案例候选", lambda s: s["candidates"]),
        ("静态排除", lambda s: s["labels"]["suppressed"]),
        ("送模型（全部候选）", lambda s: s["judged"]),
        ("判真", lambda s: s["confirmed"]),
        ("判假", lambda s: s["false_positive"]),
        ("降级", lambda s: s["degraded"]),
        ("丢弃", lambda s: s["dropped"]),
        ("true 候选", lambda s: s["true_n"]),
        ("true 判真", lambda s: s["true_confirmed"]),
        ("review_fixed 判真", lambda s: s["review_fixed_confirmed"]),
        ("unknown 判假", lambda s: s["unknown_rejected"]),
        ("top-3 送模型", lambda s: s["top_n"]),
        ("top-3 判真", lambda s: s["top_confirmed"]),
        ("top-3 判假", lambda s: s["top_rejected"]),
        ("top-3 true 判真", lambda s: s["top_true_confirmed"]),
        ("top-3 非 true", lambda s: s["top_noise"]),
        ("top-3 非 true 判假", lambda s: s["top_noise_rejected"]),
        ("命中 CVE 案例", lambda s: s["cve_cases"]),
        ("其中 top-3 含 true 候选", lambda s: s["cve_cases_top_true"]),
        ("判定中位 ms", lambda s: s["latency_median"]),
        ("判定 p95 ms", lambda s: s["latency_p95"]),
    ]
    for title, getter in rows:
        cells = []
        for index, summary in enumerate(summaries):
            if index == 0 and title not in structural:
                cells.append("—")
            else:
                cells.append(_cell(getter(summary)))
        lines.append(f"| {title} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## 读法",
        "",
        "- `规则层` 的 top-3 非 true 是规则噪声；模型列看它拒掉了多少。",
        "- `unknown` 只表示“与这个 CVE 无关”，不等于误报；判假也要人工复核。",
        "- 判真多不等于精确：模型保留召回的同时可能把噪声一起放行。",
        "- 延迟只统计模型判定本身，不含扫描。",
        "",
        f"> 规则层基线：{rule['candidates']} 条候选，top-3 {rule['top_n']} 条中 "
        f"{rule['top_noise']} 条非 true。",
        "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="对比真实 CVE 集上的模型判定")
    parser.add_argument(
        "--run",
        action="append",
        required=True,
        metavar="NAME=PATH",
        help="标注文件，可重复；第一个作为规则层基线",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    loaded: list[tuple[str, list[dict]]] = []
    for spec in args.run:
        name, sep, raw = spec.partition("=")
        if not sep or not name or not raw:
            parser.error(f"--run 需要 NAME=PATH：{spec}")
        path = Path(raw)
        if not path.exists():
            parser.error(f"找不到标注文件：{path}")
        loaded.append((name, load_rows(path)))

    rule = summarize(loaded[0][1])
    runs = [(name, summarize(rows)) for name, rows in loaded]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(rule, runs), encoding="utf-8")
    print(f"对比 {len(runs)} 份标注：{args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
