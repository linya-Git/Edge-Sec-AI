"""防御研判线单批入口：参数解析、输入/授权校验、契约输出与事件呈现。

常驻尾随在 `cli/follow.py`，两者共用 `cli/present.py` 的输出与策略标注。
"""
from __future__ import annotations

import argparse
import sys
import time

from engine.audit import build_audit
from engine.cli.common import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE
from engine.cli.contracts_output import (
    _write_contracts_report,
    _write_contracts_store,
)
from engine.cli.factory import _load_input, _build_pipeline
from engine.cli.follow import run_follow
from engine.cli.present import (
    count_policy,
    gate_event,
    new_policy_counts,
    print_event,
)
from engine.config import ConfigError, in_budget, load
from engine.ingest.ingest import Deduper


def build_parser() -> argparse.ArgumentParser:
    """防御研判线告警研判的解析器（无子命令时走这里，保持既有用法）。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai",
        description="边缘威胁研判引擎：防御研判线告警研判（默认）/ 代码漏洞线扫描（scan）。",
    )
    parser.add_argument("input", nargs="?", help="告警文件（JSON/JSONL/文本），- 表示 stdin")
    parser.add_argument("--follow", action="store_true", help="常驻尾随日志，持续研判新增行（Ctrl-C 退出）")
    parser.add_argument("--from-start", action="store_true", help="（--follow）先补扫文件已有内容，再盯新增")
    parser.add_argument("--batch-lines", type=int, help="（--follow）攒够多少行立即研判（默认随 profile）")
    parser.add_argument("--batch-seconds", type=float, help="（--follow）最多等多少秒研判一批（默认随 profile）")
    parser.add_argument("--profile", choices=("dev", "edge", "prod"), help="运行 profile")
    parser.add_argument("--backend", choices=("cpu", "ollama", "rknn", "gbdt"), help="研判后端")
    parser.add_argument("--json", action="store_true", help="输出 NDJSON 事件")
    parser.add_argument(
        "--contracts",
        action="store_true",
        help="在事件中附带 V1.0 契约对象（Asset/Evidence/Finding/Verdict，需配合 --json）",
    )
    parser.add_argument(
        "--contracts-report",
        metavar="PATH",
        help="把本批契约报告（只读 Markdown）写到指定路径；已存在需 --force",
    )
    parser.add_argument(
        "--contracts-store",
        metavar="PATH",
        help="把本批契约对象（NDJSON，仅元数据与证据 ID）写到指定路径；已存在需 --force",
    )
    parser.add_argument(
        "--assets",
        metavar="PATH",
        help="资产清单（JSON/NDJSON），用于 --contracts-report 显示资产名",
    )
    parser.add_argument(
        "--authorization",
        metavar="PATH",
        help="授权 JSON；提供后对每条处置计划做策略判定并附在事件里（只判断不执行）",
    )
    parser.add_argument("--force", action="store_true", help="覆盖已存在的 --contracts-report/--contracts-store 文件")
    parser.add_argument("--dedupe-seconds", type=float, default=None, help="窗口内重复告警抑制")
    parser.add_argument("--rules-dir", help="规则目录（*.json）")
    return parser


def _run_alert(argv: list[str]) -> int:
    """防御研判线：告警研判（原有 run() 逻辑，保持既有用法不变）。"""
    args = build_parser().parse_args(argv)

    overrides: dict[str, str] = {}
    if args.profile:
        overrides["EDGE_PROFILE"] = args.profile
    if args.backend:
        overrides["MODEL_BACKEND"] = args.backend
    try:
        config = load(overrides or None)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    if not args.input:
        print("错误：需要指定告警文件（或 - 表示 stdin）", file=sys.stderr)
        return EXIT_USAGE

    pipeline = _build_pipeline(config, args.rules_dir)
    audit = build_audit()

    authorization = None
    if args.authorization:
        from engine.jsonio import read_json_object
        from engine.policy.cli import authorization_from_dict

        try:
            authorization = authorization_from_dict(read_json_object(args.authorization))
        except (ValueError, OSError) as exc:
            print(f"错误：无法读取授权：{exc}", file=sys.stderr)
            return EXIT_USAGE

    if args.follow:
        if args.contracts_report or args.contracts_store or args.assets:
            print(
                "错误：--follow 暂不支持 --contracts-report / --contracts-store / --assets",
                file=sys.stderr,
            )
            return EXIT_USAGE
        return run_follow(args, config, pipeline, audit, authorization)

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

    if args.contracts_report:
        error = _write_contracts_report(events, pipeline, args, authorization, audit)
        if error:
            return error

    if args.contracts_store:
        error = _write_contracts_store(events, pipeline, args, authorization)
        if error:
            return error

    t_present = time.monotonic()
    policy_counts = new_policy_counts()
    for event in events:
        policy = gate_event(event, authorization)
        count_policy(policy_counts, policy)
        print_event(
            event,
            args.json,
            pipeline.contracts_for(event) if args.contracts else None,
            policy,
        )
    present_ms = int((time.monotonic() - t_present) * 1000)
    if not in_budget("present", present_ms):
        print(f"警告：present 阶段超预算：{present_ms}ms", file=sys.stderr)

    if authorization is not None:
        audit.record(
            "policy_check",
            total=sum(policy_counts.values()),
            allowed=policy_counts["allowed"],
            needs_approval=policy_counts["needs_approval"],
            denied=policy_counts["denied"],
            backend=config.backend,
            outcome="ok",
        )

    audit.record(
        "triage",
        total=len(events),
        confirmed=sum(e.adjudication["verdict"] == "attack" for e in events),
        dropped=sum(e.adjudication["verdict"] == "benign" for e in events),
        suppressed=suppressed,
        backend=config.backend,
        outcome="ok",
    )

    verdicts = {event.adjudication["verdict"] for event in events}
    if suppressed:
        print(f"抑制重复告警：{suppressed} 条", file=sys.stderr)
    if "attack" in verdicts:
        return EXIT_FINDINGS
    return EXIT_OK
