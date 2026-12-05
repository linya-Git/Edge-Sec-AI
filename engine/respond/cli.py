"""处置审批 CLI：对已提交的处置计划做批准/拒绝/执行(干跑)/回滚。

本模块只做状态查询与流转，不生成、不执行任何命令——处置命令文本已经在
生成计划时产出（见 response.py）。"execute" 在这里只是把状态流转到
executed，并把计划里早已生成好的干跑命令/人工步骤原样打印出来，提醒操作者
真正的执行仍需走院内系统适配器与书面授权流程。

用法示例：
    python3 -m engine.respond.cli submit plan.json
    python3 -m engine.respond.cli list
    python3 -m engine.respond.cli approve <plan_id>
    python3 -m engine.respond.cli execute <plan_id>
    python3 -m engine.respond.cli rollback <plan_id>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .response import ActionPlan
from .store import PlanNotFound, PlanStore


def _print_summary(record: dict) -> None:
    plan = record["plan"]
    print(
        f"[{record['id']}] 状态={record['status']}  动作={plan['label']}  "
        f"目标={plan['target'] or '无'}  风险={plan['risk']}（{plan['level']}）"
    )


def _render_detail(record: dict) -> str:
    plan = record["plan"]
    lines = [
        f"计划 {record['id']}（状态：{record['status']}）",
        f"- 动作：{plan['label']}（{plan['level']}，风险：{plan['risk']}）",
        f"- 目标：{plan['target'] or '无'}",
        f"- 依据：{plan['reason']}",
        f"- 影响面：{plan['blast_radius']}",
    ]
    if plan.get("evidence"):
        lines.append("- 证据：" + "；".join(plan["evidence"]))
    if plan.get("commands"):
        lines.append("- 干跑命令（不执行）：")
        lines.extend(f"  - `{cmd}`" for cmd in plan["commands"])
    if plan.get("manual_steps"):
        lines.append("- 人工步骤：" + "；".join(plan["manual_steps"]))
    if plan.get("rollback"):
        lines.append(f"- 回滚：`{plan['rollback']}`")
    lines.append("- 历史：" + "；".join(f"{h['event']}→{h['status']}" for h in record["history"]))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="edge-secai-approve",
        description="处置计划审批（干跑，不执行任何命令）",
    )
    parser.add_argument("--store-dir", default="data/plans", help="计划存储目录")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_submit = sub.add_parser("submit", help="提交一个处置计划（ActionPlan.to_dict() 格式的 JSON）")
    p_submit.add_argument("plan_file", help="JSON 文件路径，- 表示 stdin")

    p_list = sub.add_parser("list", help="列出计划")
    p_list.add_argument(
        "--status", default="pending",
        choices=("pending", "approved", "rejected", "executed", "rolled_back", "all"),
    )

    p_show = sub.add_parser("show", help="查看某计划详情")
    p_show.add_argument("plan_id")

    for name in ("approve", "reject", "execute", "rollback"):
        p = sub.add_parser(name, help=f"对计划执行 {name} 审批事件")
        p.add_argument("plan_id")
        p.add_argument("--actor", default="", help="操作人标识（写入历史，不落审计原文）")

    return parser


def run(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = PlanStore(args.store_dir)

    try:
        if args.cmd == "submit":
            raw = sys.stdin.read() if args.plan_file == "-" else Path(args.plan_file).read_text(encoding="utf-8")
            data = json.loads(raw)
            plan = ActionPlan(**{k: v for k, v in data.items() if k != "status"})
            plan_id = store.submit(plan)
            print(f"已提交：{plan_id}（状态：pending）")
            return 0

        if args.cmd == "list":
            status = None if args.status == "all" else args.status
            records = store.list_by_status(status)
            if not records:
                print("（空）")
            for record in records:
                _print_summary(record)
            return 0

        if args.cmd == "show":
            record = store.load(args.plan_id)
            print(_render_detail(record))
            return 0

        record = store.decide(args.plan_id, args.cmd, actor=args.actor)
        _print_summary(record)
        if args.cmd == "execute":
            print("（仍为干跑：以上计划中的命令/步骤未被执行，真正执行需走院内系统适配器与书面授权流程）")
        return 0
    except PlanNotFound:
        print(f"错误：找不到计划 {getattr(args, 'plan_id', '')}", file=sys.stderr)
        return 2
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"错误：无法读取计划文件：{exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    return run(argv)


if __name__ == "__main__":
    sys.exit(main())
