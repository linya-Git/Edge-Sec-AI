"""防御研判线：告警批处理、常驻尾随与契约输出（从 engine/main.py 抽出）。"""
from __future__ import annotations

import argparse
import json
import sys
import time
from engine.audit import build_audit
from engine.cli.common import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE
from engine.cli.contracts_output import (
    _contract_objects,
    _plan_contracts,
    _write_contracts_report,
    _write_contracts_store,
)
from engine.cli.factory import _load_input, _build_pipeline
from engine.config import ConfigError, in_budget, load
from engine.ingest.ingest import Deduper
from engine.ingest.tailer import LogFollower
from pathlib import Path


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


def _print_event(event, as_json: bool, contracts: dict | None = None,
                 policy=None) -> None:
    if as_json:
        data = event.to_dict()
        if contracts:
            data["contracts"] = contracts
        if policy is not None:
            data["policy"] = policy.to_dict()
        print(json.dumps(data, ensure_ascii=False), flush=True)
        return
    print(f"[{event.alert.source}] {event.adjudication['verdict']} "
          f"· {event.adjudication['category'] or '—'} "
          f"· {event.adjudication['backend']} "
          f"· {event.adjudication['latency_ms']}ms", flush=True)
    if event.plan["action"] not in ("none", "create_ticket"):
        print(f"  处置建议：{event.plan['label']} ({event.plan['level']})", flush=True)
        for cmd in event.plan["commands"]:
            print(f"    干跑：{cmd}", flush=True)
    if policy is not None:
        print(f"    策略：{policy.status}", flush=True)
        for reason in policy.reasons:
            print(f"      - {reason}", flush=True)


def _run_follow(args, config, pipeline, audit, authorization=None) -> int:
    """常驻尾随：盯日志新增行，逐批研判并输出事件（Ctrl-C 退出）。"""
    path = Path(args.input)
    if not path.is_file():
        print(f"错误：日志文件不存在：{path}", file=sys.stderr)
        return EXIT_USAGE

    batch_lines = args.batch_lines or config.batch_lines
    batch_seconds = args.batch_seconds if args.batch_seconds is not None else config.batch_seconds
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    stats = {"batches": 0, "events": 0, "suppressed": 0, "attack": False}

    def handle(lines: list[str]) -> None:
        payload = "\n".join(lines)
        try:
            events, suppressed = pipeline.process_deduped(payload, deduper)
        except Exception as exc:  # 预期外异常不能打断常驻监控
            print(f"错误：本批研判失败，已跳过（{exc}）", file=sys.stderr)
            audit.record(
                "follow_batch",
                lines=len(lines),
                events=0,
                suppressed=0,
                backend=config.backend,
                outcome="error",
            )
            return
        stats["batches"] += 1
        stats["events"] += len(events)
        stats["suppressed"] += suppressed
        policy_counts = {"allowed": 0, "needs_approval": 0, "denied": 0}
        for event in events:
            policy = None
            if authorization is not None and event.plan["action"] != "none":
                from engine.policy import gate_plan

                policy = gate_plan(event.plan, authorization)
                policy_counts[policy.status] = policy_counts.get(policy.status, 0) + 1
            _print_event(
                event, args.json,
                pipeline.contracts_for(event) if args.contracts else None,
                policy,
            )
            if event.adjudication["verdict"] == "attack":
                stats["attack"] = True
        batch_fields = {}
        if authorization is not None:
            batch_fields = {
                "allowed": policy_counts["allowed"],
                "needs_approval": policy_counts["needs_approval"],
                "denied": policy_counts["denied"],
            }
        audit.record(
            "follow_batch",
            lines=len(lines),
            events=len(events),
            suppressed=suppressed,
            backend=config.backend,
            outcome="ok",
            **batch_fields,
        )

    follower = LogFollower(
        path,
        from_start=args.from_start,
        batch_lines=batch_lines,
        batch_seconds=batch_seconds,
    )
    print(f"开始尾随：{path}（Ctrl-C 退出）", file=sys.stderr)
    try:
        follower.follow(handle)
    except KeyboardInterrupt:
        print(file=sys.stderr)
        print(f"已停止。研判 {stats['batches']} 批 / {stats['events']} 条事件；"
              f"抑制重复 {stats['suppressed']} 条。", file=sys.stderr)
        audit.record(
            "follow_stop",
            batches=stats["batches"],
            events=stats["events"],
            suppressed=stats["suppressed"],
            outcome="ok",
        )
        return EXIT_FINDINGS if stats["attack"] else EXIT_OK
    finally:
        follower.close()
    return EXIT_FINDINGS if stats["attack"] else EXIT_OK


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
        return _run_follow(args, config, pipeline, audit, authorization)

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
    policy_counts = {"allowed": 0, "needs_approval": 0, "denied": 0}
    for event in events:
        policy = None
        if authorization is not None and event.plan["action"] != "none":
            from engine.policy import gate_plan

            policy = gate_plan(event.plan, authorization)
            policy_counts[policy.status] = policy_counts.get(policy.status, 0) + 1
        _print_event(
            event, args.json,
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
