"""确定性案件工作流子命令（从 engine/main.py 抽出，行为不变）。"""
from __future__ import annotations

import argparse
import json
import sys
import time
from engine.audit import build_audit
from engine.casework import TraceError, replay, run_case, write_traces
from engine.cli.common import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, CASE_SUBCOMMAND
from engine.cli.factory import _load_input, _build_pipeline
from engine.config import ConfigError, in_budget, load
from engine.ingest.ingest import Deduper


def build_case_parser() -> argparse.ArgumentParser:
    """案件工作流 `case` 子命令；默认 cpu 后端，确保无模型也能工作。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai case",
        description="确定性案件工作流：单条告警→case+模板摘要+trace（只读，干跑，不接模型）。",
    )
    parser.add_argument(CASE_SUBCOMMAND, help="字面量 case")
    parser.add_argument("input", nargs="?", help="告警文件（JSON/JSONL/文本），- 表示 stdin")
    parser.add_argument("--replay", metavar="TRACE", help="回放 trace 文件（不重新研判）")
    parser.add_argument("--trace", metavar="PATH", help="把本次 case 写成 JSONL trace")
    parser.add_argument("--profile", choices=("dev", "edge", "prod"), help="运行 profile")
    parser.add_argument(
        "--backend", choices=("cpu", "ollama", "rknn", "gbdt"),
        help="研判后端（默认 cpu；case 默认不调模型）",
    )
    parser.add_argument("--rules-dir", help="规则目录（*.json）")
    parser.add_argument("--dedupe-seconds", type=float, default=None, help="窗口内重复告警抑制")
    parser.add_argument("--json", action="store_true", help="输出 case JSON（每行一条）")
    return parser


def _print_case(case, as_json: bool) -> None:
    if as_json:
        print(json.dumps(case.to_dict(), ensure_ascii=False), flush=True)
        return
    print(case.summary.text, flush=True)
    print(flush=True)


def _run_case(argv: list[str]) -> int:
    """确定性案件工作流：单批告警 → case + 模板摘要 + 可选 trace / 回放。"""
    args = build_case_parser().parse_args(argv)

    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        try:
            report = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {report.checked} 条，匹配 {report.matched} 条，"
                  f"跳过 {len(report.skipped)} 条", flush=True)
            for item in report.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in report.skipped:
                print(f"  跳过：{item}", flush=True)
            if report.ok and not report.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if report.ok else EXIT_FINDINGS

    if not args.input:
        print("错误：需要指定告警文件（或 --replay <trace>）", file=sys.stderr)
        return EXIT_USAGE

    overrides: dict[str, str] = {"MODEL_BACKEND": args.backend or "cpu"}
    if args.profile:
        overrides["EDGE_PROFILE"] = args.profile
    try:
        config = load(overrides)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    pipeline = _build_pipeline(config, args.rules_dir)
    audit = build_audit()

    t_ingest = time.monotonic()
    payload = _load_input(args.input)
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    alerts, suppressed = pipeline.prepare_payload(payload, deduper)
    ingest_ms = int((time.monotonic() - t_ingest) * 1000)
    if not in_budget("ingest", ingest_ms):
        print(f"警告：ingest 阶段超预算：{ingest_ms}ms", file=sys.stderr)

    events = pipeline.process_alerts(alerts)
    cases = [run_case(event) for event in events]

    if args.trace:
        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE

    for case in cases:
        _print_case(case, args.json)

    audit.record(
        "case",
        mode="case",
        total=len(cases),
        confirmed=sum(c.adjudication.get("verdict") == "attack" for c in cases),
        dropped=sum(c.adjudication.get("verdict") == "benign" for c in cases),
        backend=config.backend,
        outcome="ok",
    )
    if suppressed:
        print(f"抑制重复告警：{suppressed} 条", file=sys.stderr)
    attacks = sum(c.adjudication.get("verdict") == "attack" for c in cases)
    return EXIT_FINDINGS if attacks else EXIT_OK
