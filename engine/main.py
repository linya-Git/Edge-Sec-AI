"""CLI 入口：单批研判（stdin/文件）或常驻尾随（--follow）。

只读分析 + 干跑处置计划；不执行任何处置命令。
退出码：0 成功；1 有疑似攻击；2 参数/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adjudicate.adjudicator import RuleFirstAdjudicator, build_backend
from .config import ConfigError, load
from .detect.detector import Detector
from .ingest.ingest import Deduper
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
    parser.add_argument("--follow", action="store_true", help="常驻尾随日志（M2 实现）")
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


def run(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.follow:
        print("错误：--follow 常驻尾随在 M2 实现；当前只支持单批研判", file=sys.stderr)
        return EXIT_USAGE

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

    detector = Detector.from_dir(Path(args.rules_dir)) if args.rules_dir else Detector()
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
    pipeline = Pipeline(detector=detector, adjudicator=adjudicator, config=config)

    payload = _load_input(args.input)
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    events, suppressed = pipeline.process_deduped(payload, deduper)
    for event in events:
        if args.json:
            print(json.dumps(event.to_dict(), ensure_ascii=False))
        else:
            print(f"[{event.alert.source}] {event.adjudication['verdict']} "
                  f"· {event.adjudication['category'] or '—'} "
                  f"· {event.adjudication['backend']} "
                  f"· {event.adjudication['latency_ms']}ms")
            if event.plan["action"] not in ("none", "create_ticket"):
                print(f"  处置建议：{event.plan['label']} ({event.plan['level']})")
                for cmd in event.plan["commands"]:
                    print(f"    干跑：{cmd}")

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
