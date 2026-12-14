"""策略层 CLI：`policy check` 读取授权与结构化任务 JSON，输出确定性判定。

只读、离线：不调用任何扫描工具，也不执行任务；退出码 0=allowed，1=不允许
（needs_approval 或 denied），2=参数/IO/格式错误。
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from engine.policy.authorization import Authorization
from engine.policy.evaluator import TaskRequest, evaluate_plan_action, evaluate_task

_AUTH_FIELDS = {"assets", "tools", "window_start", "window_end", "allow_exploit", "networks"}
_TASK_FIELDS = {"tool", "asset_id", "action_class", "risk", "dry_run"}
_PLAN_FIELDS = {
    "action",
    "target",
    "risk",
    "command_text",
    "rollback",
    "requires_approval",
    "level",
    "schema_version",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="edge-secai policy",
        description="策略层：校验结构化任务是否落在授权范围内（只判断，不执行）。",
    )
    parser.add_argument("policy", help="字面量 policy")
    sub = parser.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check", help="校验一个结构化任务")
    check.add_argument(
        "--authorization", required=True, metavar="PATH",
        help="授权 JSON 文件路径（- 表示 stdin）",
    )
    check.add_argument("--task", required=True, metavar="PATH", help="任务 JSON 文件路径")
    check.add_argument(
        "--now", metavar="ISO8601",
        help="评估时刻（带时区；默认当前 UTC），用于时间窗判定",
    )
    check.add_argument("--json", action="store_true", help="输出 JSON（默认人类可读）")
    check_plan = sub.add_parser("check-plan", help="校验一条干跑处置动作")
    check_plan.add_argument("--authorization", required=True, metavar="PATH", help="授权 JSON 文件路径")
    check_plan.add_argument("--plan", required=True, metavar="PATH", help="处置动作 JSON 文件路径")
    check_plan.add_argument("--json", action="store_true", help="输出 JSON（默认人类可读）")
    return parser


def _read_json(path: str) -> dict:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 解析失败（{path}）：{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON 根必须是对象（{path}）")
    return data


def _check_fields(data: dict, allowed: set[str], label: str) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ValueError(f"{label} 含未知字段：{', '.join(sorted(unknown))}")


def authorization_from_dict(data: dict) -> Authorization:
    _check_fields(data, _AUTH_FIELDS, "授权")
    for name in ("assets", "tools"):
        if name not in data:
            raise ValueError(f"授权缺少字段：{name}")
    assets = data["assets"]
    tools = data["tools"]
    if not isinstance(assets, list) or not all(isinstance(item, str) for item in assets):
        raise ValueError("authorization.assets 必须是字符串数组")
    if not isinstance(tools, list) or not all(isinstance(item, str) for item in tools):
        raise ValueError("authorization.tools 必须是字符串数组")
    networks = data.get("networks", ())
    if isinstance(networks, list):
        networks = tuple(networks)
    elif not isinstance(networks, tuple):
        raise ValueError("authorization.networks 必须是字符串数组")
    return Authorization(
        assets=tuple(assets),
        tools=tuple(tools),
        window_start=data.get("window_start", ""),
        window_end=data.get("window_end", ""),
        allow_exploit=data.get("allow_exploit", False),
        networks=networks,
    )


def task_from_dict(data: dict) -> TaskRequest:
    _check_fields(data, _TASK_FIELDS, "任务")
    for name in ("tool", "asset_id"):
        if name not in data:
            raise ValueError(f"任务缺少字段：{name}")
    return TaskRequest(
        tool=data["tool"],
        asset_id=data["asset_id"],
        action_class=data.get("action_class", "read_only"),
        risk=data.get("risk", "low"),
        dry_run=data.get("dry_run", True),
    )


def _parse_now(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"--now 必须是 ISO-8601 时间戳：{value!r}") from exc
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        raise ValueError("--now 必须带时区偏移")
    return parsed


def plan_action_from_dict(data: dict):
    from engine.contracts.plan import PlanAction

    _check_fields(data, _PLAN_FIELDS, "处置动作")
    if "action" not in data:
        raise ValueError("处置动作缺少字段：action")
    return PlanAction(**data)


def _emit(decision, as_json: bool) -> int:
    if as_json:
        print(json.dumps(decision.to_dict(), ensure_ascii=False))
    else:
        print(f"判定：{decision.status}  审批等级={decision.approval_level}")
        for reason in decision.reasons:
            print(f"- {reason}")
    return 0 if decision.status == "allowed" else 1


def run(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        authorization = authorization_from_dict(_read_json(args.authorization))
        if args.cmd == "check-plan":
            action = plan_action_from_dict(_read_json(args.plan))
            decision = evaluate_plan_action(action, authorization)
        else:
            task = task_from_dict(_read_json(args.task))
            decision = evaluate_task(task, authorization, now=_parse_now(args.now))
    except (ValueError, OSError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    return _emit(decision, args.json)
