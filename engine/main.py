"""CLI 入口：单批研判（stdin/文件）或常驻尾随（--follow）。

只读分析 + 干跑处置计划；不执行任何处置命令。
退出码：0 成功；1 有疑似攻击；2 参数/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .adjudicate.adjudicator import RuleFirstAdjudicator, build_backend
from .audit import build_audit
from .config import ConfigError, load
from .detect.detector import Detector
from .ingest.ingest import Deduper
from .ingest.tailer import LogFollower
from .pipeline import Pipeline

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="edge-secai",
        description="边缘威胁研判引擎：采集→检测→研判→处置（干跑），不执行。",
    )
    parser.add_argument("input", nargs="?", help="告警文件（JSON/JSONL/文本），- 表示 stdin")
    parser.add_argument("--follow", action="store_true", help="常驻尾随日志，持续研判新增行（Ctrl-C 退出）")
    parser.add_argument("--from-start", action="store_true", help="（--follow）先补扫文件已有内容，再盯新增")
    parser.add_argument("--batch-lines", type=int, help="（--follow）攒够多少行立即研判（默认随 profile）")
    parser.add_argument("--batch-seconds", type=float, help="（--follow）最多等多少秒研判一批（默认随 profile）")
    parser.add_argument("--profile", choices=("dev", "edge", "prod"), help="运行 profile")
    parser.add_argument("--backend", choices=("cpu", "ollama", "rknn"), help="研判后端")
    parser.add_argument("--json", action="store_true", help="输出 NDJSON 事件")
    parser.add_argument("--dedupe-seconds", type=float, default=None, help="窗口内重复告警抑制")
    parser.add_argument("--rules-dir", help="规则目录（*.json）")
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
    )
    adjudicator = RuleFirstAdjudicator(
        detector=detector,
        backend=backend,
        timeout_ms=config.adjudicate_timeout_ms,
    )
    return Pipeline(detector=detector, adjudicator=adjudicator, config=config)


def _print_event(event, as_json: bool) -> None:
    if as_json:
        print(json.dumps(event.to_dict(), ensure_ascii=False), flush=True)
        return
    print(f"[{event.alert.source}] {event.adjudication['verdict']} "
          f"· {event.adjudication['category'] or '—'} "
          f"· {event.adjudication['backend']} "
          f"· {event.adjudication['latency_ms']}ms", flush=True)
    if event.plan["action"] not in ("none", "create_ticket"):
        print(f"  处置建议：{event.plan['label']} ({event.plan['level']})", flush=True)
        for cmd in event.plan["commands"]:
            print(f"    干跑：{cmd}", flush=True)


def _run_follow(args, config, pipeline, audit) -> int:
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
        events, suppressed = pipeline.process_deduped(payload, deduper)
        stats["batches"] += 1
        stats["events"] += len(events)
        stats["suppressed"] += suppressed
        for event in events:
            _print_event(event, args.json)
            if event.adjudication["verdict"] == "attack":
                stats["attack"] = True
        audit.record(
            "follow_batch",
            lines=len(lines),
            events=len(events),
            suppressed=suppressed,
            backend=config.backend,
            outcome="ok",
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


def run(argv: list[str] | None = None) -> int:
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

    if args.follow:
        return _run_follow(args, config, pipeline, audit)

    payload = _load_input(args.input)
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    events, suppressed = pipeline.process_deduped(payload, deduper)
    for event in events:
        _print_event(event, args.json)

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
