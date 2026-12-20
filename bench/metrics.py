"""阶段零指标：用可复跑的脚本产出五个数字，不靠口头估计。

对应 V1.1 的阶段零（先定义指标再选组件）：
1. 初筛抑制率：落在低分带、不进入高置信判定的占比；
2. 高置信判定占比：落在高分带、可直接打标的占比；
3. 低置信升级比例：落在中间带、需要复核/升级的占比；
4. 端到端 P95 延迟：取报告里的单条推理 p95（毫秒）；
5. 误报率：同一测试集全部 benign 上的 FPR。

两类输入：
- 有“逐条分数 + 标签”时，用 `band_summary()` 按分数带统计；
- 只有评测报告 JSON 时，用 `stage_zero_from_report()` 取报告里已算好的指标。

约束：只读评测结果，不训练、不调用模型；不把不同数据集/切分的数字互相推断。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from bench.stats import ci_bounds

# 门控带宽（暂定值，训练集/验证集上校准后再定稿；见 docs/数据源调研.md 的阈值口径）
DEFAULT_LOW = 0.35   # 低于它视为噪声，自动抑制（记录但不进入后续判定）
DEFAULT_HIGH = 0.85  # 高于它视为高置信，自动打标；中间带升级复核


def band_summary(scores, labels, *, low: float = DEFAULT_LOW, high: float = DEFAULT_HIGH) -> dict:
    """按分数带统计：抑制/升级/自动 三段，以及高置信段内的召回与误报。"""
    if len(scores) != len(labels):
        raise ValueError("scores 与 labels 必须等长")
    if not 0.0 <= low < high <= 1.0:
        raise ValueError("需要 0 <= low < high <= 1")
    if not scores:
        raise ValueError("样本为空")
    suppress = review = auto = 0
    auto_tp = auto_fp = 0
    tp = sum(1 for s, y in zip(scores, labels) if y)
    fp_total = sum(1 for s, y in zip(scores, labels) if not y)
    for s, y in zip(scores, labels):
        if s < low:
            suppress += 1
        elif s >= high:
            auto += 1
            if y:
                auto_tp += 1
            else:
                auto_fp += 1
        else:
            review += 1
    n = len(scores)
    return {
        "n": n,
        "bands": {"low": low, "high": high},
        "suppressed": {"count": suppress, "rate": suppress / n},
        "escalated": {"count": review, "rate": review / n},
        "auto_high_conf": {
            "count": auto,
            "rate": auto / n,
            "precision": auto_tp / auto if auto else None,
            "false_positive": auto_fp,
        },
        "attack_total": tp,
        "benign_total": fp_total,
    }


def stage_zero_from_report(path, *, low: float = DEFAULT_LOW, high: float = DEFAULT_HIGH) -> dict:
    """从评测报告 JSON 取五类数字；缺失项显式写 None，不猜。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    metrics = data.get("metrics_test") or {}
    timing = (data.get("timing") or {}).get("single_row") or {}
    recall_ci = fpr_ci = None
    confusion = metrics.get("confusion") or {}
    tp, fn = confusion.get("tp"), confusion.get("fn")
    fp, tn = confusion.get("fp"), confusion.get("tn")
    if all(isinstance(v, int) and v >= 0 for v in (tp, fn, fp, tn)):
        if tp + fn > 0:
            recall_ci = ci_bounds(tp, tp + fn)
        if fp + tn > 0:
            fpr_ci = ci_bounds(fp, fp + tn)
    out = {
        "source": str(path),
        "data_scope": data.get("data_scope") or "",
        "split": (data.get("split") or {}).get("protocol"),
        "model": (data.get("model") or {}).get("class"),
        "threshold": (data.get("model") or {}).get("threshold"),
        "bands": {"low": low, "high": high},
        "recall": metrics.get("recall"),
        "recall_ci95": recall_ci,
        "f1": metrics.get("f1"),
        "false_positive_rate": metrics.get("false_positive_rate"),
        "fpr_ci95": fpr_ci,
        "accuracy": metrics.get("accuracy"),
        "p50_ms": timing.get("p50_ms"),
        "p95_ms": timing.get("p95_ms"),
        "max_ms": timing.get("max_ms"),
        # 抑制率/高置信占比/升级比例只有逐条分数时可算；报告聚合值不冒充这三个数。
        "suppressed_rate": None,
        "high_conf_rate": None,
        "escalated_rate": None,
        "note": "报告为聚合指标；抑制/升级比例需逐条分数，用 band_summary() 另算。",
    }
    return out


def render_markdown(row: dict) -> str:
    def fmt(v, pct=False):
        if v is None:
            return "—"
        return f"{v * 100:.2f}%" if pct else f"{v:.4g}"

    def fmt_ci(v, ci, pct=False):
        text = fmt(v, pct)
        if ci is None or v is None:
            return text
        return f"{text}（95% CI {ci[0]*100:.2f}–{ci[1]*100:.2f}%）"

    lines = [
        "# 阶段零指标",
        "",
        f"- 来源：`{row['source']}`",
        f"- 数据口径：{row['data_scope'] or '—'}",
        f"- 切分：{row['split'] or '—'}；模型：{row['model'] or '—'}；阈值：{row['threshold']}",
        f"- 带宽：低 {row['bands']['low']} / 高 {row['bands']['high']}",
        "",
        "| 指标 | 值 |",
        "| --- | --- |",
        f"| 召回（Recall） | {fmt_ci(row['recall'], row.get('recall_ci95'), True)} |",
        f"| F1 | {fmt(row['f1'])} |",
        f"| 误报率（FPR） | {fmt_ci(row['false_positive_rate'], row.get('fpr_ci95'), True)} |",
        f"| P50 延迟 | {fmt(row['p50_ms'])} ms |",
        f"| P95 延迟 | {fmt(row['p95_ms'])} ms |",
        f"| 初筛抑制率 | {fmt(row['suppressed_rate'], True)} |",
        f"| 高置信判定占比 | {fmt(row['high_conf_rate'], True)} |",
        f"| 低置信升级比例 | {fmt(row['escalated_rate'], True)} |",
        "",
        f"> {row['note']}",
        "",
        "> E3-：真实样本但标签未逐条人工复核；不代表生产效果或上线阈值建议。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench.metrics", description="阶段零指标（只读评测报告）")
    parser.add_argument("report", help="评测报告 JSON，如 bench/real/ids_report.json")
    parser.add_argument("--low", type=float, default=DEFAULT_LOW, help="低分带下界（默认 0.35）")
    parser.add_argument("--high", type=float, default=DEFAULT_HIGH, help="高分带上界（默认 0.85）")
    parser.add_argument("--json", action="store_true", help="输出 JSON 而不是 Markdown")
    args = parser.parse_args(argv)
    row = stage_zero_from_report(args.report, low=args.low, high=args.high)
    if args.json:
        print(json.dumps(row, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(row))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())