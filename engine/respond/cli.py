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
from dataclasses import fields as dataclass_fields
from pathlib import Path

from .response import (
    ACTIONS,
    LEVEL_AUTO,
    LEVEL_ADVICE,
    RISKS,
    ActionPlan,
    InvalidTarget,
    validate_target,
)
from .store import PlanNotFound, PlanStore

_REQUIRED = {
    "action", "label", "target", "reason", "evidence", "confidence",
    "risk", "level", "requires_approval", "reversible", "blast_radius",
}
_STR_FIELDS = {
    "action", "label", "target", "reason", "confidence", "risk", "level",
    "blast_radius", "rollback", "note",
}
_LIST_FIELDS = {"evidence", "commands", "manual_steps"}
_BOOL_FIELDS = {"requires_approval", "reversible", "dry_run"}
_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def _plan_from_dict(data: object) -> ActionPlan:
    """校验 submit 的 JSON：字段、动作、等级、风险与目标必须自洽。

    只接受干跑计划；L1 处置不得降级为免审批，L0/L2 不得携带目标或命令。
    """
    if not isinstance(data, dict):
        raise ValueError("计划 JSON 必须是对象")
    allowed = {field.name for field in dataclass_fields(ActionPlan)}
    unknown = set(data) - allowed
    if unknown:
        raise ValueError(f"未知计划字段：{', '.join(sorted(unknown))}")
    missing = _REQUIRED - set(data)
    if missing:
        raise ValueError(f"缺少计划字段：{', '.join(sorted(missing))}")
    for name in _STR_FIELDS & set(data):
        if not isinstance(data[name], str):
            raise ValueError(f"字段 {name} 必须是字符串")
    for name in _LIST_FIELDS & set(data):
        value = data[name]
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"字段 {name} 必须是字符串列表")
    for name in _BOOL_FIELDS & set(data):
        if not isinstance(data[name], bool):
            raise ValueError(f"字段 {name} 必须是布尔值")
    if data.get("status", "pending") != "pending":
        raise ValueError("submit 只能提交 pending 计划")

    plan = ActionPlan(**{key: value for key, value in data.items() if key != "status"})
    if not plan.dry_run:
        raise ValueError("只接受干跑计划（dry_run=True）")
    if plan.action == "none":
        if plan.level != LEVEL_ADVICE or plan.risk != "low" or plan.requires_approval:
            raise ValueError("none 动作必须是 L0/low 且免审批")
        if plan.target or plan.commands or plan.rollback:
            raise ValueError("none 动作不得携带目标或命令")
        return plan

    spec = ACTIONS.get(plan.action)
    if spec is None:
        raise ValueError(f"未知处置动作：{plan.action}")
    if plan.level != spec.level:
        raise ValueError(f"处置等级与动作不符：{plan.action} 应为 {spec.level}")
    if plan.risk not in RISKS:
        raise ValueError(f"未知风险等级：{plan.risk}")
    if _RISK_ORDER[plan.risk] < _RISK_ORDER[spec.risk]:
        raise ValueError(f"风险等级不得低于动作基线：{plan.action} 至少 {spec.risk}")
    if spec.level != LEVEL_AUTO and not plan.requires_approval:
        raise ValueError("处置动作必须经人工确认，不能提交免审批计划")
    if spec.target_kind == "none":
        if plan.target:
            raise ValueError(f"{plan.action} 不接受目标")
        if plan.commands or plan.rollback:
            raise ValueError(f"{plan.action} 不得携带命令")
    elif plan.target:
        try:
            plan.target = validate_target(spec.target_kind, plan.target)
        except InvalidTarget as exc:
            raise ValueError(str(exc)) from exc
    for command in plan.commands:
        if any(char in command for char in ("\x00", "\n", "\r")):
            raise ValueError("命令文本必须是单行且不含 NUL")
        if len(command) > 2000:
            raise ValueError("命令文本过长")
    return plan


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
            plan = _plan_from_dict(data)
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
