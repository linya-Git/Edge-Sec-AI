"""处置计划门禁：把 respond 层的干跑计划映射成 PlanAction 并交给策略层判定。

只做判断，不改计划、不执行；未配置授权时调用方不应调用本模块。
"""
from __future__ import annotations

from engine.contracts.plan import APPROVAL_LEVELS, PlanAction
from engine.policy.authorization import Authorization
from engine.policy.evaluator import Decision, evaluate_plan_action


def gate_plan(plan, authorization: Authorization) -> Decision:
    """对一条 ActionPlan 字典给出策略判定；字段不合法直接拒绝。"""
    if not isinstance(plan, dict):
        raise ValueError("plan 必须是字典（ActionPlan.to_dict()）")
    if not isinstance(authorization, Authorization):
        raise ValueError("authorization 必须是 Authorization")
    action = str(plan.get("action") or "")
    if not action:
        raise ValueError("处置计划缺少 action")
    level = str(plan.get("level") or "L1")
    requires_approval = bool(plan.get("requires_approval", True))

    if not requires_approval:
        return Decision(True, "allowed", (), level if level in APPROVAL_LEVELS else "L0")

    commands = plan.get("commands") or []
    command_text = str(commands[0]) if commands else ""
    try:
        contract_action = PlanAction(
            action=action,
            target=str(plan.get("target") or ""),
            risk=str(plan.get("risk") or "medium"),
            command_text=command_text,
            rollback=str(plan.get("rollback") or ""),
            requires_approval=True,
            level=level,
        )
    except ValueError as exc:
        return Decision(False, "denied", (f"处置计划字段不合法：{exc}",), "L0")
    return evaluate_plan_action(contract_action, authorization)
