"""常驻尾随：盯日志新增行、逐批研判、按批写审计（Ctrl-C 退出）。

从 `cli/alert.py` 拆出。行为与拆分前一致：预期外异常只跳过当前批并记 error 审计，
不打断常驻监控；退出码有攻击事件为 1，否则 0。
"""
from __future__ import annotations

import sys
from pathlib import Path

from engine.cli.common import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE
from engine.cli.present import (
    count_policy,
    gate_event,
    new_policy_counts,
    print_event,
)
from engine.ingest.ingest import Deduper
from engine.ingest.tailer import LogFollower


def run_follow(args, config, pipeline, audit, authorization=None) -> int:
    """常驻尾随：盯日志新增行，逐批研判并输出事件（Ctrl-C 退出）。"""
    path = Path(args.input)
    if not path.is_file():
        print(f"错误：日志文件不存在：{path}", file=sys.stderr)
        return EXIT_USAGE

    batch_lines = args.batch_lines or config.batch_lines
    batch_seconds = (
        args.batch_seconds if args.batch_seconds is not None else config.batch_seconds
    )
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
        print(
            f"已停止。研判 {stats['batches']} 批 / {stats['events']} 条事件；"
            f"抑制重复 {stats['suppressed']} 条。",
            file=sys.stderr,
        )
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