"""扫描真实 CVE 修复对，生成候选级标注表与统计（只读，不执行样本代码）。

输入：`bench/real/manifest.json` 与本地语料 `bench/real/corpus/<id>/{vulnerable,fixed}.py`
输出：
- `bench/real/annotations.jsonl`：每条候选一行，只含位置/规则/标签，不含源码；
- `bench/real/report.md`：按类型的召回、候选与待复核统计；
- `bench/real/last_run.json`：本次运行摘要（不入库）。

标签口径：
- `true`：漏洞版中命中 CVE 改动行、且类型一致——有 CVE 背书的真阳性；
- `review_fixed`：修复版中仍命中改动行——规则误报或不完整修复，需人工判定；
- `review`：改动行附近但类型不一致（任一侧）——可能是另一个漏洞，需人工判定；
- `unknown`：不在改动行附近——与本题无关的候选，需人工判定；
- `suppressed`：被静态证明排除（记录理由，不交模型）。

用法：
    python3 bench/real/scan_cases.py --judge
    python3 bench/real/scan_cases.py --near 3 --max-findings 5
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codescan.scanner import Scanner, default_rules_dir  # noqa: E402
from codescan.suppress import explain_safe  # noqa: E402

DEFAULT_MANIFEST = ROOT / "bench" / "real" / "manifest.json"
DEFAULT_CORPUS = ROOT / "bench" / "real" / "corpus"
DEFAULT_JSONL = ROOT / "bench" / "real" / "annotations.jsonl"
DEFAULT_REPORT = ROOT / "bench" / "real" / "report.md"
DEFAULT_RUN = ROOT / "bench" / "real" / "last_run.json"


def near_changed(line: int, end_line: int, changed: list[int], near: int) -> bool:
    return any(line - near <= item <= end_line + near for item in changed)


def label_finding(*, side: str, near: bool, same_type: bool, suppressed: bool) -> str:
    """候选级标签：同一侧、改动行附近、类型一致才是有 CVE 背书的 true。"""
    if suppressed:
        return "suppressed"
    if near and same_type:
        return "true" if side == "vulnerable" else "review_fixed"
    if near:
        return "review"
    return "unknown"


def _rules_digest(rules_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(rules_dir.rglob("*")):
        if path.is_file():
            digest.update(path.name.encode("utf-8"))
            digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def _verdict(judge, finding) -> tuple[str | None, str | None, int | None]:
    result = judge(finding.vuln_type, finding.snippet)
    latency = getattr(result, "latency_ms", None)
    if result.verdict is True:
        return "True", "confirmed", latency
    if result.verdict is False:
        return "False", "false_positive", latency
    return None, "degraded" if result.degraded else "dropped", latency


def scan_case(
    case: dict,
    *,
    corpus: Path,
    scanner: Scanner,
    judge=None,
    near: int = 2,
    max_findings: int = 3,
) -> tuple[list[dict], bool]:
    """返回 (候选列表, 是否在 CVE 行命中预期类型)。"""
    case_dir = corpus / case["id"]
    rows: list[dict] = []
    cve_hit = False
    for side, changed_key in (("vulnerable", "vulnerable"), ("fixed", "fixed")):
        path = case_dir / f"{side}.py"
        if not path.exists():
            continue
        code = path.read_text(encoding="utf-8")
        findings, scan_ms = scanner.scan(code)
        changed = case["changed_lines"][changed_key]
        selected = findings if max_findings <= 0 else findings[:max_findings]
        for position, finding in enumerate(selected, start=1):
            is_near = near_changed(finding.line, finding.end_line, changed, near)
            same_type = finding.vuln_type == case["vuln_type"]
            reason = explain_safe(code, finding.vuln_type, finding.line)
            label = label_finding(
                side=side,
                near=is_near,
                same_type=same_type,
                suppressed=bool(reason),
            )
            if label == "true":
                cve_hit = True
            verdict = status = latency = None
            if judge is not None and label != "suppressed":
                verdict, status, latency = _verdict(judge, finding)
            rows.append(
                {
                    "case": case["id"],
                    "side": side,
                    "index": position,
                    "line": finding.line,
                    "end_line": finding.end_line,
                    "rule_id": finding.rule_id,
                    "vuln_type": finding.vuln_type,
                    "expected_type": case["vuln_type"],
                    "near_changed": is_near,
                    "label": label,
                    "suppressed": reason or "",
                    "verdict": verdict,
                    "status": status,
                    "latency_ms": latency,
                    "scan_ms": round(scan_ms),
                }
            )
    return rows, cve_hit


def summarize(cases: list[dict], rows: list[dict]) -> dict:
    per_type: dict[str, dict] = {}
    for case in cases:
        item = per_type.setdefault(
            case["vuln_type"],
            {
                "cases": 0,
                "cve_hits": 0,
                "candidates": 0,
                "true": 0,
                "review_fixed": 0,
                "review": 0,
                "unknown": 0,
                "suppressed": 0,
                "confirmed": 0,
                "false_positive": 0,
            },
        )
        item["cases"] += 1
        case_rows = [r for r in rows if r["case"] == case["id"]]
        if any(r["label"] == "true" for r in case_rows):
            item["cve_hits"] += 1
    for row in rows:
        item = per_type.setdefault(
            row["expected_type"],
            {
                "cases": 0,
                "cve_hits": 0,
                "candidates": 0,
                "true": 0,
                "review_fixed": 0,
                "review": 0,
                "unknown": 0,
                "suppressed": 0,
                "confirmed": 0,
                "false_positive": 0,
            },
        )
        item["candidates"] += 1
        item[row["label"]] = item.get(row["label"], 0) + 1
        if row["status"] in ("confirmed", "false_positive"):
            item[row["status"]] += 1
    return per_type


def verdict_breakdown(rows: list[dict]) -> dict[str, dict]:
    """按标签统计模型判定结果；未判定包括静态排除与未启用模型。"""
    out: dict[str, dict] = {}
    for label in ("true", "review_fixed", "review", "unknown", "suppressed"):
        sub = [row for row in rows if row["label"] == label]
        item = {"n": len(sub)}
        for status in ("confirmed", "false_positive", "degraded", "dropped"):
            item[status] = sum(1 for row in sub if row["status"] == status)
        item["unjudged"] = item["n"] - sum(
            item[status]
            for status in ("confirmed", "false_positive", "degraded", "dropped")
        )
        out[label] = item
    return out


def top_rows(rows: list[dict], limit: int = 3) -> list[dict]:
    """按产品口径模拟：每个文件（案例的一侧）静态排除后最多送模型 limit 条。"""
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in rows:
        grouped[(row["case"], row["side"])].append(row)
    selected: list[dict] = []
    for key in sorted(grouped):
        judgeable = [row for row in grouped[key] if row["label"] != "suppressed"]
        selected.extend(judgeable[:limit])
    return selected


def render_report(
    summary: dict,
    total_cases: int,
    total_rows: int,
    meta: dict,
    rows: list[dict],
) -> str:
    lines = [
        "# 真实 CVE 评测集 · 扫描报告",
        "",
        f"> 生成：{meta['generated_at']} · 规则指纹 `{meta['rules_sha256']}`"
        f" · 模型 `{meta['model'] or '未启用'}`",
        "",
        f"- 案例 {total_cases} 条，候选 {total_rows} 条。",
        "- `true` 是漏洞版命中 CVE 改动行的候选（有 CVE 背书）；"
        "`review_fixed`/`review`/`unknown` 需人工复核后才能当标签。",
        "",
        "| 类型 | 案例 | 命中 CVE 行 | 候选 | true | 待复核(fixed) | 待复核(其它) | 无关 | 静态排除 | 模型判真 | 模型判假 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, item in summary.items():
        lines.append(
            f"| {name} | {item['cases']} | {item['cve_hits']} | {item['candidates']} "
            f"| {item['true']} | {item['review_fixed']} | {item['review']} "
            f"| {item['unknown']} | {item['suppressed']} "
            f"| {item['confirmed']} | {item['false_positive']} |"
        )
    lines += ["", "## 模型判定", ""]
    if not meta["model"]:
        lines.append("- 未启用模型判定（`--judge`）；本报告只有规则层结果。")
    else:
        lines += [
            "| 标签 | 候选 | 判真 | 判假 | 降级 | 丢弃 | 未判定 |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for label, item in verdict_breakdown(rows).items():
            lines.append(
                f"| {label} | {item['n']} | {item['confirmed']} "
                f"| {item['false_positive']} | {item['degraded']} "
                f"| {item['dropped']} | {item['unjudged']} |"
            )
        top = top_rows(rows)
        top_conf = sum(1 for row in top if row["status"] == "confirmed")
        top_fp = sum(1 for row in top if row["status"] == "false_positive")
        noise = [row for row in top if row["label"] != "true"]
        noise_fp = sum(1 for row in noise if row["status"] == "false_positive")
        cve_cases = {row["case"] for row in rows if row["label"] == "true"}
        top_true_cases = {row["case"] for row in top if row["label"] == "true"}
        lines += [
            "",
            f"- 按产品口径（每侧最多 3 条）会送模型 {len(top)} 条："
            f"判真 {top_conf}、判假 {top_fp}。",
            f"- {len(cve_cases)} 个命中 CVE 的案例中，"
            f"{len(top_true_cases)} 个的 top-3 包含 true 候选。",
            f"- top-3 中与本题无关/待复核 {len(noise)} 条，模型只拒了 {noise_fp} 条。",
        ]

    lines += [
        "",
        "## 读法",
        "",
        "- 命中 CVE 行比例低，说明规则层在真实 CVE 上召回不足；这是扫描层问题，不是模型问题。",
        "- `true` 只是弱正例：命中改动行附近不代表命中了该 CVE 的根因，正式使用前仍需复核。",
        "- `review_fixed` 是修复版仍被规则命中的候选：要么规则误报，要么修复不完整，必须人工判定。",
        "- 模型判真多不等于规则精确：1.5B 在真实代码上很少判否，主要靠 `MAX_FINDINGS` 限制展示条数。",
        "- 本报告只读源码，不执行样本；标签未复核前不得写进对外基线。",
        "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="扫描真实 CVE 修复对并生成标注表")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--jsonl", type=Path, default=DEFAULT_JSONL)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--run", type=Path, default=DEFAULT_RUN)
    parser.add_argument("--near", type=int, default=2)
    parser.add_argument(
        "--max-findings", type=int, default=50, help="每文件最多保留多少候选；0 表示全部"
    )
    parser.add_argument("--judge", action="store_true", help="同时调用本地小模型判定")
    args = parser.parse_args(argv)

    if not args.manifest.exists():
        print(f"找不到清单：{args.manifest}（先跑 fetch_cases.py）", file=sys.stderr)
        return 2
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    cases = manifest.get("cases") or []
    if not cases:
        print("清单为空", file=sys.stderr)
        return 1

    rules_dir = Path(default_rules_dir())
    scanner = Scanner(rules_dir=str(rules_dir), scan_dir=str(ROOT / "data" / "tmp"))
    judge = None
    model = None
    if args.judge:
        from codescan.llm import OllamaClient

        client = OllamaClient()
        # 冷启动要加载模型（数秒），不预热会把前几条判定拖成超时并触发熔断，
        # 整轮都变成 degraded。
        client.warmup()
        judge = client.judge
        model = client.model

    started = time.perf_counter()
    rows: list[dict] = []
    hit_cases = 0
    for case in cases:
        case_rows, cve_hit = scan_case(
            case,
            corpus=args.corpus,
            scanner=scanner,
            judge=judge,
            near=max(0, args.near),
            max_findings=args.max_findings,
        )
        rows.extend(case_rows)
        hit_cases += int(cve_hit)

    summary = summarize(cases, rows)
    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rules_sha256": _rules_digest(rules_dir),
        "model": model,
        "cases": len(cases),
        "cve_hit_cases": hit_cases,
        "candidates": len(rows),
    }
    args.jsonl.parent.mkdir(parents=True, exist_ok=True)
    with args.jsonl.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    args.report.write_text(
        render_report(summary, len(cases), len(rows), meta, rows), encoding="utf-8"
    )
    meta["duration_ms"] = round((time.perf_counter() - started) * 1000)
    args.run.write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"案例 {len(cases)} 条，命中 CVE 行 {hit_cases} 条，候选 {len(rows)} 条；"
        f"标注 {args.jsonl}，报告 {args.report}"
    )
    return 0 if rows else 1


if __name__ == "__main__":
    raise SystemExit(main())
