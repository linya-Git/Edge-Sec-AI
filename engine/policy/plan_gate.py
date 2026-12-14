"""处置计划门禁：把 respond 层的干跑计划映射成 PlanAction 并交给策略层判定。

只做判断，不改计划、不执行；未配置授权时调用方不应调用本模块。
"""
from __future__ import annotations

from engine.contracts.plan import PlanAction
from engine.policy.authorization import Authorization
from engine.policy.evaluator import Decision, evaluate_plan_action


def gate_plan(plan, authorization: Authorization) -> Decision:
    """对一条 ActionPlan 字典给出策略判定；字段不合法一律拒绝（失败即拒绝）。

    免审批不等于“放过”：仍要把动作交给 PlanAction 契约校验，只有契约允许的免审批
    动作（L0 留痕 / L2 工单、通知）才会放行；伪造 ``requires_approval=False`` 的
    高危动作会被契约拒绝。
    """
    if not isinstance(plan, dict):
        raise ValueError("plan 必须是字典（ActionPlan.to_dict()）")
    if not isinstance(authorization, Authorization):
        raise ValueError("authorization 必须是 Authorization")
    action = str(plan.get("action") or "")
    if not action:
        raise ValueError("处置计划缺少 action")
    level = str(plan.get("level") or "L1")
    raw_requires = plan.get("requires_approval", True)
    if not isinstance(raw_requires, bool):
        # 非布尔值无法可靠判断是否需要人工确认，按最坏情况拒绝处置。
        return Decision(
            False, "denied", ("requires_approval 非布尔值，拒绝处置",), "L0"
        )
    requires_approval = raw_requires

    commands = plan.get("commands") or []
    command_text = str(commands[0]) if commands else ""
    target = str(plan.get("target") or "")
    rollback = str(plan.get("rollback") or "")
    if not requires_approval:
        # 契约规定免审批动作不得携带命令或目标；丢弃后由 PlanAction 校验动作本身
        # 是否确属免审批动作（如 block_ip 即便伪造免审批也会被拒）。
        target = ""
        command_text = ""
        rollback = ""
    try:
        contract_action = PlanAction(
            action=action,
            target=target,
            risk=str(plan.get("risk") or "medium"),
            command_text=command_text,
            rollback=rollback,
            requires_approval=requires_approval,
            level=level,
        )
    except ValueError as exc:
        return Decision(False, "denied", (f"处置计划字段不合法：{exc}",), "L0")
    return evaluate_plan_action(contract_action, authorization)
