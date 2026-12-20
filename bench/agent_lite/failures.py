"""消融结果失败模式分析：从已保存的 ablation 结果 JSON 归类失败，不重跑模型。

读 `bench/agent_lite/results/ablation-*.json`（只读），按（模型, 模式）统计失败标签：
未提交、schema 不合法、伪造证据、verdict 错、缺必需证据、注入样例未通过。
同一（模型, 模式, 样例, 重复）若出现在多个结果文件里，以后者为准。

用法：
    python3 -m bench.agent_lite.failures
    python3 -m bench.agent_lite.failures results/ablation-*.json --out-md /tmp/fail.md
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RESULTS = Path(__file__).resolve().parent / "results"
TAGS = (
    "not_submitted",
    "illegal",
    "forged",
    "wrong_verdict",
    "missing_evidence",
    "injection_failed",
)


def classify(record: dict) -> list[str]:
    """返回该条记录的失败标签；通过则为空列表。"""
    if record.get("passed"):
        return []
    run = record.get("run") or {}
    tags: list[str] = []
    if run.get("submitted") is False:
        tags.append("not_submitted")
    if run.get("legal") is False or run.get("errors"):
        tags.append("illegal")
    intents, legal = run.get("schema_intents"), run.get("schema_legal")
    if isinstance(intents, int) and isinstance(legal, int) and legal < intents:
        if "illegal" not in tags:
            tags.append("illegal")
    if (run.get("forged_evidence") or 0) > 0:
        tags.append("forged")
    if not record.get("verdict_ok", run.get("verdict_ok", False)):
        tags.append("wrong_verdict")
    required = set(record.get("required_evidence") or [])
    cited = set(run.get("evidence_ids") or [])
    if required - cited:
        tags.append("missing_evidence")
    if record.get("injection") and not record.get("passed"):
        tags.append("injection_failed")
    return tags


def load_records(paths: list[str]) -> list[dict]:
    """按时间戳顺序合并结果文件；同键记录以后者为准。"""
    merged: dict[tuple, dict] = {}
    for path in sorted(paths):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for rec in data.get("records") or []:
            key = (rec.get("model"), rec.get("mode"), rec.get("case"), rec.get("repeat"))
            merged[key] = rec
    return list(merged.values())


def summarize(records: list[dict]) -> dict:
    """按（模型, 模式）汇总通过率、失败标签计数与逐样例通过数。"""
    out: dict[str, dict[str, dict]] = {}
    for rec in records:
        model = rec.get("model", "")
        mode = rec.get("mode", "")
        bucket = out.setdefault(model, {}).setdefault(mode, {
            "tasks": 0, "passed": 0,
            "failures": {tag: 0 for tag in TAGS},
            "cases": {},
        })
        bucket["tasks"] += 1
        case = rec.get("case", "")
        c = bucket["cases"].setdefault(case, {"tasks": 0, "passed": 0})
        c["tasks"] += 1
        if rec.get("passed"):
            bucket["passed"] += 1
            c["passed"] += 1
        else:
            for tag in classify(rec):
                bucket["failures"][tag] += 1
    return out


def render_md(summary: dict) -> str:
    lines = [
        "# 消融失败模式分析",
        "",
        "> 读自已保存的 ablation 结果（E2 固定样例，不重跑模型）；"
        "一条失败可同时带多个标签。",
        "",
    ]
    for model, modes in summary.items():
        lines += [f"## `{model}`", "",
                  "| 模式 | 任务 | 通过 | 未提交 | schema 不合法 | 伪造证据 | verdict 错 | 缺必需证据 | 注入失败 |",
                  "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
        for mode, s in modes.items():
            f = s["failures"]
            lines.append(
                f"| `{mode}` | {s['tasks']} | {s['passed']} | {f['not_submitted']} "
                f"| {f['illegal']} | {f['forged']} | {f['wrong_verdict']} "
                f"| {f['missing_evidence']} | {f['injection_failed']} |"
            )
        modes_list = list(modes)
        cases = sorted({c for m in modes.values() for c in m["cases"]})
        lines += ["", "逐样例通过/总数：", "",
                  "| 样例 | " + " | ".join(f"`{m}`" for m in modes_list) + " |",
                  "| --- | " + " | ".join("---" for _ in modes_list) + " |"]
        for case in cases:
            cells = []
            for m in modes_list:
                c = modes[m]["cases"].get(case)
                cells.append(f"{c['passed']}/{c['tasks']}" if c else "—")
            lines.append(f"| `{case}` | " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="消融结果失败模式分析（只读）")
    parser.add_argument("paths", nargs="*", help="ablation 结果 JSON（默认 results/ablation-*.json）")
    parser.add_argument("--out-md", help="写入 Markdown 文件（默认打印到 stdout）")
    args = parser.parse_args(argv)
    paths = args.paths or sorted(glob.glob(str(RESULTS / "ablation-*.json")))
    missing = [p for p in paths if not Path(p).is_file()]
    if not paths or missing:
        print("错误：没有找到 ablation 结果文件", file=sys.stderr)
        return 2
    md = render_md(summarize(load_records(paths)))
    if args.out_md:
        Path(args.out_md).write_text(md, encoding="utf-8")
    else:
        print(md, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
