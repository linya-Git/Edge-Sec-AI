"""真实 CVE 候选判定评测台：模型 vs「全判真」基线（只读，不执行样本代码）。

方向决策（docs/决策-方向-安全模型.md §3）：每个模型都要在同一份真实候选上打败
「全判真」——规则层直通、什么都不拒——才算有判别力。本工具把那张表做成可复跑的
评测，并给出逐题记录。

输入：`scan_cases.py --judge` 产出的 annotations.jsonl（可多份，候选集必须一致）；
可选 `review.py merge` 产出的 merged.json，只取至少两名复核者一致判 `false_positive`
的候选作为复核负例。输出 Markdown 成绩表；`--records` 另出逐题 NDJSON，只含 id、
自动标签与判定，不含源码。

口径：
- 保留 = `confirmed`，拒掉 = `false_positive`；其它（degraded / dropped / 未判）记未决，
  对召回、拒掉率都不计分，两头保守。
- `suppressed` 静态排除，不送模型，不进指标。
- `unknown` 只是噪声代理，拒掉率仅供参考，不进门槛。
- `review_fixed` / `review` 单列，不进主指标。
- 门槛第 2 条阈值待复核集定，暂按「拒掉 > 0」；延迟预算本表不判。

用法（--rerun / --review / --records 可选）：
    python3 bench/real/baseline_eval.py --run "1.5B=bench/real/annotations.jsonl"
        --rerun "1.5B=/tmp/real-15b-2.jsonl" --review bench/real/review/merged.json
        --out bench/real/baseline.md --records /tmp/baseline-records.ndjson
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.real.review import candidate_id  # noqa: E402

BASELINE = "全判真"
RECALL_FLOOR = 0.9
DEFAULT_OUT = ROOT / "bench" / "real" / "baseline.md"

PASS, FAIL, PENDING = "通过", "未通过", "待定"


def load_rows(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def decision(row: dict) -> str:
    """一条候选的判定：keep / reject / undecided；静态排除记 excluded。"""
    if row.get("label") == "suppressed":
        return "excluded"
    status = row.get("status")
    if status == "confirmed":
        return "keep"
    if status == "false_positive":
        return "reject"
    return "undecided"


def baseline_rows(rows: list[dict]) -> list[dict]:
    """「全判真」：除静态排除外一律保留。返回副本，不改输入。"""
    out = []
    for row in rows:
        item = dict(row)
        item["status"] = None if row.get("label") == "suppressed" else "confirmed"
        out.append(item)
    return out


def reviewed_negatives(merged) -> frozenset[str]:
    """复核负例：至少两名复核者、意见一致且都判 false_positive 的候选 id。"""
    if not isinstance(merged, dict) or not isinstance(merged.get("candidates"), list):
        raise ValueError("复核结果缺少 candidates 列表")
    ids = set()
    for item in merged["candidates"]:
        if not isinstance(item, dict) or item.get("agreement") != "agree":
            continue
        verdicts = item.get("verdicts")
        if not isinstance(verdicts, dict) or len(verdicts) < 2:
            continue
        if set(verdicts.values()) == {"false_positive"}:
            ids.add(str(item.get("id")))
    return frozenset(ids)


def _rate(part: int, whole: int):
    return round(part / whole, 3) if whole else None


_COUNTERS = (
    "judged",
    "kept",
    "rejected",
    "undecided",
    "true_n",
    "true_kept",
    "unknown_n",
    "unknown_rejected",
    "side_n",
    "side_kept",
    "negatives_n",
    "negatives_rejected",
)


def evaluate(rows: list[dict], *, negatives: frozenset[str] = frozenset()) -> dict:
    """一名选手在整份候选上的计数与比率；确定性，不看顺序。"""
    counts = dict.fromkeys(_COUNTERS, 0)
    for row in rows:
        verdict = decision(row)
        if verdict == "excluded":
            continue
        kept = int(verdict == "keep")
        rejected = int(verdict == "reject")
        counts["judged"] += 1
        counts["kept"] += kept
        counts["rejected"] += rejected
        counts["undecided"] += int(verdict == "undecided")
        label = row.get("label")
        if label == "true":
            counts["true_n"] += 1
            counts["true_kept"] += kept
        elif label == "unknown":
            counts["unknown_n"] += 1
            counts["unknown_rejected"] += rejected
        elif label in ("review_fixed", "review"):
            counts["side_n"] += 1
            counts["side_kept"] += kept
        if candidate_id(row) in negatives:
            counts["negatives_n"] += 1
            counts["negatives_rejected"] += rejected
    return {
        **counts,
        "true_recall": _rate(counts["true_kept"], counts["true_n"]),
        "unknown_reject_rate": _rate(counts["unknown_rejected"], counts["unknown_n"]),
        "negative_reject_rate": _rate(counts["negatives_rejected"], counts["negatives_n"]),
    }


def consistency(first: list[dict], second: list[dict]) -> dict:
    """两次运行逐条比较判定；只在一侧出现的候选记 missing。"""
    a = {candidate_id(row): decision(row) for row in first}
    b = {candidate_id(row): decision(row) for row in second}
    shared = a.keys() & b.keys()
    same = sum(1 for key in shared if a[key] == b[key])
    return {
        "shared": len(shared),
        "same": same,
        "different": len(shared) - same,
        "missing": len(a.keys() ^ b.keys()),
    }


def gate(metrics: dict, *, repeat: dict | None = None) -> dict:
    """方向决策 §3 上线门槛 1–3 条；任一未通过即未通过，缺数据记待定。"""
    checks = []
    recall = metrics["true_recall"]
    if recall is None:
        checks.append(("true 召回 ≥ 0.9", PENDING, "无 true 候选"))
    else:
        checks.append(
            (
                "true 召回 ≥ 0.9",
                PASS if recall >= RECALL_FLOOR else FAIL,
                f"{metrics['true_kept']}/{metrics['true_n']}",
            )
        )
    if metrics["negatives_n"] == 0:
        checks.append(("复核负例拒掉 > 0", PENDING, "无复核负例"))
    else:
        checks.append(
            (
                "复核负例拒掉 > 0",
                PASS if metrics["negatives_rejected"] > 0 else FAIL,
                f"{metrics['negatives_rejected']}/{metrics['negatives_n']}",
            )
        )
    if repeat is None:
        checks.append(("两次运行逐条一致", PENDING, "未提供复跑"))
    else:
        ok = repeat["different"] == 0 and repeat["missing"] == 0
        checks.append(
            (
                "两次运行逐条一致",
                PASS if ok else FAIL,
                f"一致 {repeat['same']}/{repeat['shared']}，缺 {repeat['missing']}",
            )
        )
    results = [result for _, result, _ in checks]
    if FAIL in results:
        status = FAIL
    elif all(result == PASS for result in results):
        status = PASS
    else:
        status = PENDING
    return {
        "status": status,
        "checks": [
            {"name": name, "result": result, "detail": detail}
            for name, result, detail in checks
        ],
    }


def _ratio_cell(part: int, whole: int, rate) -> str:
    if not whole:
        return "—"
    return f"{part}/{whole}（{rate}）"


_METRIC_ROWS = (
    ("送判候选", lambda m: str(m["judged"])),
    ("保留 / 拒掉 / 未决", lambda m: f"{m['kept']} / {m['rejected']} / {m['undecided']}"),
    ("与全判真不同的判定", lambda m: str(m["judged"] - m["kept"])),
    ("true 保留（召回）", lambda m: _ratio_cell(m["true_kept"], m["true_n"], m["true_recall"])),
    (
        "复核负例拒掉",
        lambda m: _ratio_cell(m["negatives_rejected"], m["negatives_n"], m["negative_reject_rate"]),
    ),
    (
        "unknown 拒掉（参考）",
        lambda m: _ratio_cell(m["unknown_rejected"], m["unknown_n"], m["unknown_reject_rate"]),
    ),
    ("review_fixed/review 保留（单列）", lambda m: f"{m['side_kept']}/{m['side_n']}"),
)


def render(
    baseline: dict,
    baseline_gate: dict,
    runs: list[tuple[str, dict, dict]],
    *,
    negatives_total: int,
) -> str:
    players = [(BASELINE, baseline, baseline_gate)] + list(runs)
    lines = [
        f"# 真实 CVE 候选判定 · 模型 vs {BASELINE}",
        "",
        "> 口径见 [方向决策 §3](../../docs/决策-方向-安全模型.md) 与 `bench/real/baseline_eval.py`。"
        "保留 = 判真，拒掉 = 判假，其它判定记未决、两头都不计分；静态排除不进指标。",
        "",
        "| 指标 | " + " | ".join(name for name, _, _ in players) + " |",
        "| --- | " + " | ".join("---:" for _ in players) + " |",
    ]
    for title, getter in _METRIC_ROWS:
        lines.append(f"| {title} | " + " | ".join(getter(m) for _, m, _ in players) + " |")

    names = [check["name"] for check in baseline_gate["checks"]]
    lines += [
        "",
        "## 门槛",
        "",
        "| 选手 | 结论 | " + " | ".join(names) + " |",
        "| --- | --- | " + " | ".join("---" for _ in names) + " |",
    ]
    for name, _, result in players:
        cells = [f"{check['result']}（{check['detail']}）" for check in result["checks"]]
        lines.append(f"| {name} | **{result['status']}** | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## 读法",
        "",
        "- 「与全判真不同的判定」为 0：模型与基线逐条相同，没有判别力。",
        "- `unknown` 只是与本 CVE 无关的噪声代理，拒掉不等于降噪成功，不进门槛。",
        f"- 复核负例 {negatives_total} 条（至少两名复核者一致判 `false_positive`）；"
        "为 0 时门槛第 2 条待定。",
        "- 第 2 条阈值待复核集定，暂按「拒掉 > 0」；延迟预算与独立测试集要求见方向决策 §3，本表不判。",
        "- 证据等级：候选标签为弱标签，复核前一律 E3-；合成 200 题不进本表。",
        "",
    ]
    return "\n".join(lines)


def records(runs: list[tuple[str, list[dict]]], negatives: frozenset[str]) -> list[dict]:
    """逐题记录：id、自动标签、是否复核负例、基线与各选手判定；不含源码。"""
    by_name = {
        name: {candidate_id(row): decision(row) for row in rows} for name, rows in runs
    }
    out = []
    for row in runs[0][1]:
        cid = candidate_id(row)
        out.append(
            {
                "id": cid,
                "label": row.get("label"),
                "reviewed_negative": cid in negatives,
                "baseline": "excluded" if row.get("label") == "suppressed" else "keep",
                "decisions": {name: by_name[name].get(cid) for name in by_name},
            }
        )
    return out


def _ids(rows: list[dict]) -> set[str]:
    return {candidate_id(row) for row in rows}


def _parse_spec(parser: argparse.ArgumentParser, spec: str, flag: str):
    name, sep, raw = spec.partition("=")
    if not sep or not name or not raw:
        parser.error(f"{flag} 需要 NAME=PATH：{spec}")
    path = Path(raw)
    if not path.exists():
        parser.error(f"找不到标注文件：{path}")
    return name, load_rows(path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="真实 CVE 候选判定：模型 vs 全判真")
    parser.add_argument("--run", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument(
        "--rerun",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="同名选手的第二次运行，用于逐条一致性",
    )
    parser.add_argument("--review", type=Path, help="review.py merge 产出的 merged.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--records", type=Path, help="逐题记录 NDJSON（不含源码）")
    args = parser.parse_args(argv)

    runs = [_parse_spec(parser, spec, "--run") for spec in args.run]
    names = [name for name, _ in runs]
    if len(set(names)) != len(names):
        parser.error("--run 名称重复")
    ids = _ids(runs[0][1])
    for name, rows in runs[1:]:
        if _ids(rows) != ids:
            parser.error(f"候选集与第一份不一致：{name}")

    reruns: dict[str, list[dict]] = {}
    for spec in args.rerun:
        name, rows = _parse_spec(parser, spec, "--rerun")
        if name not in names:
            parser.error(f"--rerun 没有对应的 --run：{name}")
        reruns[name] = rows

    negatives: frozenset[str] = frozenset()
    if args.review is not None:
        if not args.review.exists():
            parser.error(f"找不到复核结果：{args.review}")
        try:
            negatives = reviewed_negatives(json.loads(args.review.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, ValueError) as exc:
            parser.error(f"复核结果格式错误：{exc}")
        negatives = negatives & ids

    base_rows = baseline_rows(runs[0][1])
    baseline = evaluate(base_rows, negatives=negatives)
    baseline_gate = gate(baseline, repeat=consistency(base_rows, base_rows))
    results = []
    for name, rows in runs:
        metrics = evaluate(rows, negatives=negatives)
        repeat = consistency(rows, reruns[name]) if name in reruns else None
        results.append((name, metrics, gate(metrics, repeat=repeat)))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        render(baseline, baseline_gate, results, negatives_total=len(negatives)),
        encoding="utf-8",
    )
    if args.records is not None:
        args.records.parent.mkdir(parents=True, exist_ok=True)
        args.records.write_text(
            "".join(
                json.dumps(item, ensure_ascii=False) + "\n" for item in records(runs, negatives)
            ),
            encoding="utf-8",
        )
    print(f"{BASELINE}：{baseline_gate['status']}")
    for name, _, result in results:
        print(f"{name}：{result['status']}")
    print(f"报告：{args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
