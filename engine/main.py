"""CLI 入口：代码漏洞线扫描（`scan`）、确定性案件工作流（`case`）或防御研判线（默认）。

防御研判线：采集→检测→研判→处置（干跑），只读分析，不执行任何处置命令。
      用法不变：python -m engine.main alerts.jsonl [--follow]
代码漏洞线：粗筛→判定→修复模板，输出报告（首个参数为 scan），只读扫描，不执行被扫代码。
      用法：python -m engine.main scan <目录> [--out ...]
案件工作流：单条告警→case 装配→模板摘要→可选 trace（首个参数为 case，不接模型）。
      用法：python -m engine.main case <告警文件> [--trace out.jsonl]
            python -m engine.main case --replay out.jsonl
策略校验：授权 + 结构化任务判定（首个参数为 policy，只判断、不执行）。
      用法：python -m engine.main policy check --authorization auth.json --task task.json

退出码：0 成功；1 有疑似攻击/确认告警或回放不一致；2 参数/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .adjudicate.adjudicator import RuleFirstAdjudicator, build_backend
from .audit import build_audit
from .casework import TraceError, replay, run_case, write_traces
from .config import ConfigError, in_budget, load
from .detect.detector import Detector
from .ingest.ingest import Deduper
from .ingest.tailer import LogFollower
from .pipeline import Pipeline

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

# 代码漏洞线子命令字面量：argv 首个参数是它时转给 codescan 目录扫描。
# 用首参分派而不是 argparse subparsers，是为不破坏防御研判线既有用法
# （input 是可选位置参数，subparser 会把防御研判线的文件名当成子命令）。
SCAN_SUBCOMMAND = "scan"
CASE_SUBCOMMAND = "case"
POLICY_SUBCOMMAND = "policy"


def _is_scan(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == SCAN_SUBCOMMAND


def _is_case(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == CASE_SUBCOMMAND


def _is_policy(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == POLICY_SUBCOMMAND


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


def build_scan_parser() -> argparse.ArgumentParser:
    """代码漏洞线 `scan` 子命令的解析器；参数与 scripts/scan_dir.py 同步。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai scan",
        description="代码漏洞扫描：粗筛→模型判定→修复模板（代码漏洞线）。",
    )
    from scripts.scan_dir import (
        DEFAULT_MAX_FILES,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_TOTAL_BYTES,
    )
    parser.add_argument(SCAN_SUBCOMMAND, help="字面量 scan")
    parser.add_argument("target", help="要扫描的目录")
    parser.add_argument("--out", help="报告路径（默认写到当前目录）")
    parser.add_argument(
        "--format", choices=("md", "json", "html", "sarif"),
        help="报告格式（默认按 --out 后缀，未知后缀用 md）",
    )
    parser.add_argument("--collect-only", action="store_true", help="只列出将扫描的文件，不分析")
    parser.add_argument("--no-llm", action="store_true", help="不调用模型，候选标为降级")
    parser.add_argument("--explain", action="store_true", help="为确认项生成模型建议（较慢）")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="有确认告警时退出码为 1；给了 --baseline 时只对新增确认项失败",
    )
    parser.add_argument("--baseline", metavar="PATH", help="基线文件：已确认条目视为已知")
    parser.add_argument("--write-baseline", metavar="PATH", help="把本次确认项写成基线")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的报告")
    parser.add_argument("--quiet", action="store_true", help="不打印逐文件进度")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="最多扫描文件数（默认 200）")
    parser.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES, help="单文件字节上限（默认 200000）")
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES, help="全部文件字节上限（默认 20000000）")
    parser.add_argument("--max-findings", type=int, default=3, help="单文件最多研判条数")
    return parser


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


def _load_input(arg: str | None) -> str:
    if arg is None or arg == "-":
        return sys.stdin.read()
    path = Path(arg)
    if not path.is_file():
        print(f"错误：文件不存在：{path}", file=sys.stderr)
        raise _InputError(str(path))
    return path.read_text(encoding="utf-8", errors="replace")


class _InputError(Exception):
    """输入文件不可用；由 run() 统一转成 EXIT_USAGE。"""


def _build_pipeline(config, rules_dir):
    """按配置装配管线；单批与 follow 共用。"""
    detector = Detector.from_dir(Path(rules_dir)) if rules_dir else Detector()
    backend = build_backend(
        backend=config.backend,
        base_url=config.ollama_base_url,
        model=config.ollama_model,
        num_ctx=config.max_context,
        model_path=str(config.model_path),
        timeout_s=config.adjudicate_timeout_ms / 1000,  # 把预算真正传给后端
        gbdt_model_path=str(config.gbdt_model_path) if config.gbdt_model_path else None,
        gbdt_threshold=config.gbdt_threshold,
    )
    adjudicator = RuleFirstAdjudicator(
        detector=detector,
        backend=backend,
        timeout_ms=config.adjudicate_timeout_ms,
    )
    return Pipeline(detector=detector, adjudicator=adjudicator, config=config)


def _contract_objects(events, pipeline):
    """把事件映射成已校验的契约对象；未命中规则的事件跳过。

    契约对象按内容派生 ID，内容相同的重复事件是同一对象，按 ID 去重（保留首个），
    避免同一 Finding/Evidence 在报告和存储里重复出现；同 ID 但内容冲突视为错误。
    """
    from engine.contracts import Asset, Evidence, Finding, Verdict

    assets: dict[str, object] = {}
    evidences: dict[str, object] = {}
    findings: dict[str, object] = {}
    verdicts: dict[str, object] = {}
    for event in events:
        contracts = pipeline.contracts_for(event)
        if not contracts:
            continue
        asset = Asset.from_dict(contracts["asset"])
        evidence = Evidence.from_dict(contracts["evidence"])
        finding = Finding.from_dict(contracts["finding"])
        verdict = Verdict.from_dict(contracts["verdict"])
        for index, obj, key in (
            (assets, asset, asset.asset_id),
            (evidences, evidence, evidence.evidence_id),
            (findings, finding, finding.finding_id),
            (verdicts, verdict, verdict.finding_id),
        ):
            existing = index.get(key)
            if existing is not None:
                if existing != obj:
                    raise ValueError(f"契约对象 ID 冲突：{key} 对应多个不同对象")
                continue
            index[key] = obj
    return (
        list(assets.values()),
        list(evidences.values()),
        list(findings.values()),
        list(verdicts.values()),
    )


def _plan_contracts(events, pipeline, authorization=None):
    """把本批非空处置计划映射成 Plan 契约；给了授权就同时返回 plan_id→策略状态。"""
    from engine.contracts.adapter import build_plan

    plans: dict[str, object] = {}
    decisions: dict[str, str] = {}
    for event in events:
        if event.plan["action"] == "none":
            continue
        contracts = pipeline.contracts_for(event)
        if not contracts:
            continue
        plan = build_plan(event.plan, finding_id=contracts["finding"]["finding_id"])
        existing = plans.get(plan.plan_id)
        if existing is not None:
            if existing != plan:
                raise ValueError(f"处置计划 ID 冲突：{plan.plan_id} 对应多个不同对象")
        else:
            plans[plan.plan_id] = plan
        if authorization is not None:
            from engine.policy import gate_plan

            decisions[plan.plan_id] = gate_plan(event.plan, authorization)
    return list(plans.values()), decisions


def _write_contracts_store(events, pipeline, args, authorization=None) -> int:
    """把本批契约对象写成 NDJSON（仅元数据与证据 ID）。"""
    from pathlib import Path

    from engine.contracts.store import dump_contracts

    path = Path(args.contracts_store)
    if path.is_symlink():
        print(f"错误：拒绝写入符号链接：{path}", file=sys.stderr)
        return EXIT_USAGE
    if path.exists() and not args.force:
        print(f"错误：契约存储已存在：{path}（用 --force 覆盖）", file=sys.stderr)
        return EXIT_USAGE

    assets, evidences, findings, verdicts = _contract_objects(events, pipeline)
    plans, decisions = _plan_contracts(events, pipeline, authorization)
    from engine.contracts.adapter import build_policy_decision

    policies = [
        build_policy_decision(
            plan_id,
            status=decision.status,
            approval_level=decision.approval_level,
            reasons=decision.reasons,
        )
        for plan_id, decision in decisions.items()
    ]
    try:
        path = dump_contracts(
            args.contracts_store,
            assets=assets,
            evidences=evidences,
            findings=findings,
            verdicts=verdicts,
            plans=plans,
            policies=policies,
            force=args.force,
        )
    except (ValueError, OSError) as exc:
        print(f"错误：无法写契约存储：{exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"契约存储：{path}", flush=True)
    return 0


def _write_contracts_report(events, pipeline, args, authorization=None, audit=None) -> int:
    """把本批契约对象写成只读 Markdown；只含元数据与证据 ID。"""
    from datetime import datetime
    from pathlib import Path

    from engine.contracts.reporting import render_markdown
    from engine.evidence import build_evidence_book
    from engine.findings import build_ledger

    assets, evidences, findings, verdicts = _contract_objects(events, pipeline)
    ledger = build_ledger(
        assets=assets, evidences=evidences, findings=findings, verdicts=verdicts
    )
    evidence_book = build_evidence_book(evidences=evidences, findings=findings)
    plans, plan_decisions = _plan_contracts(events, pipeline, authorization)
    asset_names = None
    if args.assets:
        from engine.connectors import load_assets

        try:
            inventory = load_assets(args.assets)
        except (ValueError, OSError) as exc:
            print(f"错误：无法读取资产清单：{exc}", file=sys.stderr)
            return EXIT_USAGE
        asset_names = {item.asset_id: item.name or item.asset_id for item in inventory}
    text = render_markdown(
        findings,
        verdicts,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ledger=ledger,
        evidence_book=evidence_book,
        asset_names=asset_names,
        plans=plans,
        plan_decisions={plan_id: decision.status for plan_id, decision in plan_decisions.items()} or None,
    )
    path = Path(args.contracts_report)
    try:
        if path.is_symlink():
            print(f"错误：拒绝写入符号链接：{path}", file=sys.stderr)
            return EXIT_USAGE
        if path.exists() and not args.force:
            print(
                f"错误：契约报告已存在：{path}（用 --force 覆盖）", file=sys.stderr
            )
            return EXIT_USAGE
        import os

        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        flags |= os.O_TRUNC if args.force else os.O_EXCL
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, flags, 0o640)
        try:
            os.fchmod(fd, 0o640)
            payload = text.encode("utf-8")
            while payload:
                payload = payload[os.write(fd, payload):]
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"错误：无法写契约报告：{exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"契约报告：{path}", flush=True)
    if audit is not None:
        # 只落元数据计数，不记 Finding/证据正文或原文。
        audit.record(
            "contracts_report",
            findings=len(findings),
            plans=len(plans),
            ledger_inconsistent=len(ledger.inconsistencies),
            evidence_inconsistent=len(evidence_book.inconsistencies),
            outcome="ok",
        )
    return 0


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


def run(argv: list[str] | None = None) -> int:
    # argv=None 时 argparse 自己读 sys.argv[1:]；分派只在 argv 显式传入时做，
    # 否则把 sys.argv[1:] 传进来统一处理。
    argv = argv if argv is not None else sys.argv[1:]
    if _is_scan(argv):
        return _run_scan(argv)
    if _is_case(argv):
        return _run_case(argv)
    if _is_policy(argv):
        return _run_policy(argv)
    return _run_alert(argv)


def _run_policy(argv: list[str]) -> int:
    """策略层：把 policy 子命令参数转给 engine.policy.cli。"""
    from engine.policy.cli import run as policy_run
    return policy_run(argv)


def _run_scan(argv: list[str]) -> int:
    """代码漏洞线：把 scan 子命令参数转给 codescan 的目录扫描。"""
    args = build_scan_parser().parse_args(argv)
    from scripts.scan_dir import run as scan_run
    return scan_run(args)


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
        from engine.policy.cli import _read_json, authorization_from_dict

        try:
            authorization = authorization_from_dict(_read_json(args.authorization))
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


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except _InputError as exc:
        print(f"错误：无法读取输入：{exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        return EXIT_OK
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
