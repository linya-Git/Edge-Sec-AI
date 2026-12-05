"""真实 CVE 候选的人工复核工作流：生成复核表、合并两名复核者的结论。

背景：`annotations.jsonl` 里的标签是自动口径，`true` 也只是“命中改动行附近”的
弱正例。正式把标签当基准前，至少要有两名独立复核者逐条判定，分歧由第三人仲裁。
本工具只做表格与统计，不替人做判断，也不把源码写进仓库。

产物（默认都在 `bench/real/review/`，已在 `.gitignore` 中排除）：
- `packet-<n>.csv`：给第 n 名复核者的表格，候选顺序按种子打乱；
- `merged.json`：合并后的逐条结论与一致性统计，只含 id/标签/判定，不含源码。

判定口径（填在 `verdict` 列）：
- `real`：确认是真实漏洞；
- `false_positive`：规则误报；
- `policy`：按项目口径仍要报（演示值、占位符、常量路径等），但不是可利用漏洞；
- `unsure`：无法判定，需要第三人。

用法：
    python3 bench/real/review.py build --out bench/real/review
    python3 bench/real/review.py merge --out bench/real/review/merged.json \\
        bench/real/review/packet-1.csv bench/real/review/packet-2.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.ingest.redact import redact_quoted  # noqa: E402

VERDICTS = ("real", "false_positive", "policy", "unsure")
COLUMNS = (
    "id",
    "order",
    "case",
    "side",
    "line",
    "end_line",
    "rule_id",
    "vuln_type",
    "expected_type",
    "auto_label",
    "snippet",
    "verdict",
    "note",
)

DEFAULT_ANNOTATIONS = ROOT / "bench" / "real" / "annotations.jsonl"
DEFAULT_MANIFEST = ROOT / "bench" / "real" / "manifest.json"
DEFAULT_CORPUS = ROOT / "bench" / "real" / "corpus"
DEFAULT_OUT = ROOT / "bench" / "real" / "review"


def candidate_id(row: dict) -> str:
    """稳定 id：与行号无关，规则重排后仍能对上同一条候选。"""
    return f"{row['case']}|{row['side']}|{row['index']}"


def mask_snippet(vuln_type: str, snippet: str) -> str:
    """硬编码凭证的引号内容掩码后再给人看，避免复核表外流真实口令。"""
    if vuln_type == "硬编码凭证":
        return redact_quoted(snippet)
    return snippet


def packet_rows(
    rows: list[dict],
    snippets: dict[tuple[str, str, int], dict],
    *,
    reviewer: int,
    seed: int = 20261130,
) -> list[dict]:
    """生成一名复核者的候选顺序；不同复核者顺序不同，同一人复跑顺序一致。"""
    ordered = list(rows)
    random.Random(f"{seed}:{reviewer}").shuffle(ordered)
    out = []
    for position, row in enumerate(ordered, start=1):
        key = (row["case"], row["side"], row["index"])
        finding = snippets.get(key) or {}
        out.append(
            {
                "id": candidate_id(row),
                "order": position,
                "case": row["case"],
                "side": row["side"],
                "line": row["line"],
                "end_line": row["end_line"],
                "rule_id": row["rule_id"],
                "vuln_type": row["vuln_type"],
                "expected_type": row["expected_type"],
                "auto_label": row["label"],
                "snippet": mask_snippet(row["vuln_type"], finding.get("snippet", "")),
                "verdict": "",
                "note": "",
            }
        )
    return out


def write_packet(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig 让 Excel 直接识别中文；newline="" 交给 csv 模块处理换行。
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def read_packet(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    for row in rows:
        for field in ("order", "line", "end_line"):
            try:
                row[field] = int(row[field])
            except (KeyError, TypeError, ValueError):
                pass
    return rows


def _clean_verdict(value: str | None) -> str:
    text = (value or "").strip().lower()
    return text if text in VERDICTS else ""


def merge_packets(packets: dict[str, list[dict]]) -> dict:
    """合并多份复核表：逐条给出判定、一致性和待仲裁列表。

    只输出 id、自动标签与判定，不输出源码片段。
    """
    per_id: dict[str, dict] = {}
    for source, rows in packets.items():
        for row in rows:
            item = per_id.setdefault(
                row["id"],
                {
                    "id": row["id"],
                    "case": row.get("case", ""),
                    "side": row.get("side", ""),
                    "auto_label": row.get("auto_label", ""),
                    "verdicts": {},
                },
            )
            item["verdicts"][source] = _clean_verdict(row.get("verdict"))

    sources = list(packets)
    verdict_counts = {source: {v: 0 for v in VERDICTS} for source in sources}
    auto_counts: dict[str, dict] = {}
    agree = disagree = incomplete = 0
    disputes: list[str] = []

    for item in per_id.values():
        values = [item["verdicts"].get(source, "") for source in sources]
        for source, value in zip(sources, values):
            if value:
                verdict_counts[source][value] += 1
        if any(not value for value in values):
            item["agreement"] = "incomplete"
            incomplete += 1
        elif len(set(values)) == 1:
            item["agreement"] = "agree"
            agree += 1
        else:
            item["agreement"] = "disagree"
            disagree += 1
            disputes.append(item["id"])
        bucket = auto_counts.setdefault(
            item["auto_label"],
            {"n": 0, "agree": 0, "disagree": 0, "incomplete": 0, "verdicts": {}},
        )
        bucket["n"] += 1
        bucket[item["agreement"]] += 1
        if item["agreement"] == "agree":
            verdict = values[0]
            bucket["verdicts"][verdict] = bucket["verdicts"].get(verdict, 0) + 1

    candidates = sorted(per_id.values(), key=lambda item: item["id"])
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "reviewers": sources,
        "summary": {
            "candidates": len(candidates),
            "agree": agree,
            "disagree": disagree,
            "incomplete": incomplete,
            "verdicts": verdict_counts,
            "by_auto_label": auto_counts,
        },
        "disputes": disputes,
        "candidates": candidates,
    }


def _snippets(
    cases: list[dict], corpus: Path, max_findings: int = 50
) -> dict[tuple[str, str, int], dict]:
    """重新扫描语料，取回标注对应的片段；标注与当前规则不一致时报错。"""
    from codescan.scanner import Scanner

    scanner = Scanner(
        rules_dir=str(ROOT / "data" / "rules"), scan_dir=str(ROOT / "data" / "tmp")
    )
    out: dict[tuple[str, str, int], dict] = {}
    for case in cases:
        case_dir = corpus / case["id"]
        for side in ("vulnerable", "fixed"):
            path = case_dir / f"{side}.py"
            if not path.exists():
                continue
            findings, _ = scanner.scan(path.read_text(encoding="utf-8"))
            selected = findings if max_findings <= 0 else findings[:max_findings]
            for position, finding in enumerate(selected, start=1):
                out[(case["id"], side, position)] = {
                    "snippet": finding.snippet,
                    "message": finding.message,
                }
    return out


def build(args) -> int:
    if not args.annotations.exists():
        print(f"找不到标注：{args.annotations}（先跑 scan_cases.py）", file=sys.stderr)
        return 2
    rows = [
        json.loads(line)
        for line in args.annotations.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    cases = manifest.get("cases") or []
    if not rows or not cases:
        print("标注或清单为空", file=sys.stderr)
        return 1

    started = time.perf_counter()
    snippets = _snippets(cases, args.corpus, max_findings=args.max_findings)
    missing = [
        candidate_id(row)
        for row in rows
        if (row["case"], row["side"], row["index"]) not in snippets
    ]
    if missing:
        print(
            f"{len(missing)} 条标注在当前规则下找不到对应片段（规则或语料已变），"
            f"先重跑 bench/real/scan_cases.py。示例：{missing[0]}",
            file=sys.stderr,
        )
        return 2

    args.out.mkdir(parents=True, exist_ok=True)
    for reviewer in range(1, args.reviewers + 1):
        packet = packet_rows(rows, snippets, reviewer=reviewer, seed=args.seed)
        path = args.out / f"packet-{reviewer}.csv"
        write_packet(path, packet)
        print(f"复核表 {reviewer}：{path}（{len(packet)} 条）")
    print(f"耗时 {round((time.perf_counter() - started) * 1000)} ms")
    return 0


def merge(args) -> int:
    packets = {}
    for path in args.packets:
        packets[path.name] = read_packet(path)
    merged = merge_packets(packets)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(merged, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    summary = merged["summary"]
    print(
        f"候选 {summary['candidates']} 条：一致 {summary['agree']}、"
        f"分歧 {summary['disagree']}、未完成 {summary['incomplete']}；"
        f"输出 {args.out}"
    )
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="真实 CVE 候选人工复核工作流")
    sub = parser.add_subparsers(dest="command", required=True)

    builder = sub.add_parser("build", help="生成复核表")
    builder.add_argument("--annotations", type=Path, default=DEFAULT_ANNOTATIONS)
    builder.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    builder.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    builder.add_argument("--out", type=Path, default=DEFAULT_OUT)
    builder.add_argument("--reviewers", type=int, default=2)
    builder.add_argument("--seed", type=int, default=20261130)
    builder.add_argument("--max-findings", type=int, default=50)
    builder.set_defaults(func=build)

    merger = sub.add_parser("merge", help="合并复核表")
    merger.add_argument("packets", type=Path, nargs="+")
    merger.add_argument("--out", type=Path, default=DEFAULT_OUT / "merged.json")
    merger.set_defaults(func=merge)

    args = parser.parse_args(argv)
    if getattr(args, "reviewers", 1) < 1:
        print("--reviewers 至少为 1", file=sys.stderr)
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
