"""策略层：校验结构化任务是否落在授权内，产出放行 / 需审批 / 拒绝的确定性结论。

设计边界：
- 只做判断，不调用工具、不执行命令；
- 只接受 dry-run（只读或不落地的任务），任何要求执行的动作一律拒绝；
- 目标、工具、时间窗、动作分级、风险逐项校验，违反项一次性列全。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from engine.contracts.plan import APPROVAL_LEVELS, RISK_LEVELS, PlanAction

from engine.policy.authorization import Authorization as _Auth

ACTION_CLASSES = ("read_only", "non_destructive", "exploit")
DECISION_STATUSES = ("allowed", "needs_approval", "denied")


@dataclass(frozen=True)
class TaskRequest:
    """上层（含 LLM）提交的结构化任务：只描述意图，不携带可执行命令。"""

    tool: str
    asset_id: str
    action_class: str = "read_only"
    risk: str = "low"
    dry_run: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.tool, str) or not self.tool:
            raise ValueError("TaskRequest.tool 不能为空")
        if not isinstance(self.asset_id, str) or not self.asset_id:
            raise ValueError("TaskRequest.asset_id 不能为空")
        if self.action_class not in ACTION_CLASSES:
            raise ValueError(f"未知动作分级：{self.action_class}")
        if self.risk not in RISK_LEVELS:
            raise ValueError(f"未知风险级别：{self.risk}")
        if not isinstance(self.dry_run, bool):
            raise ValueError("TaskRequest.dry_run 必须是布尔值")

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "asset_id": self.asset_id,
            "action_class": self.action_class,
            "risk": self.risk,
            "dry_run": self.dry_run,
        }


@dataclass(frozen=True)
class Decision:
    allowed: bool
    status: str
    reasons: tuple[str, ...] = ()
    approval_level: str = "L0"

    def __post_init__(self) -> None:
        if self.status not in DECISION_STATUSES:
            raise ValueError(f"未知判定状态：{self.status}")
        if self.approval_level not in APPROVAL_LEVELS:
            raise ValueError(f"未知处置等级：{self.approval_level}")
        if not isinstance(self.reasons, tuple) or not all(
            isinstance(reason, str) for reason in self.reasons
        ):
            raise ValueError("Decision.reasons 必须是字符串元组")
        if self.allowed and self.status != "allowed":
            raise ValueError("allowed 与 status 不一致")

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "status": self.status,
            "reasons": list(self.reasons),
            "approval_level": self.approval_level,
        }


def evaluate_task(
    task: TaskRequest,
    authorization: _Auth,
    *,
    now: datetime | None = None,
) -> Decision:
    """按授权范围与动作分级给出确定性判定。"""
    if not isinstance(task, TaskRequest):
        raise ValueError("task 必须是 TaskRequest")
    if not isinstance(authorization, _Auth):
        raise ValueError("authorization 必须是 Authorization")
    if now is None:
        now = datetime.now(timezone.utc)

    violations: list[str] = []
    if not task.dry_run:
        violations.append("策略层不执行任何动作，只接受干跑/只读任务（dry_run=True）")
    if not authorization.authorizes_tool(task.tool):
        violations.append(f"工具不在白名单：{task.tool}")
    if not authorization.authorizes_asset(task.asset_id):
        violations.append(f"目标不在授权资产范围：{task.asset_id}")
    if not authorization.covers(now):
        violations.append("当前时间不在授权时间窗内")
    if task.action_class == "exploit" and not authorization.allow_exploit:
        violations.append("利用类任务未获授权（需显式 allow_exploit）")

    if violations:
        return Decision(False, "denied", tuple(violations), "L0")

    if task.action_class == "read_only" and task.risk != "high":
        return Decision(True, "allowed", (), "L0")

    if task.risk == "high" and task.action_class == "read_only":
        reason = "高风险任务需 L1 人工确认"
    elif task.action_class == "exploit":
        reason = "利用类任务需 L1 人工确认"
    else:
        reason = "非破坏性任务需 L1 人工确认"
    return Decision(False, "needs_approval", (reason,), "L1")


def evaluate_plan_action(action, authorization: _Auth) -> Decision:
    """判定一条干跑处置动作：免审批动作放行，L1 目标 IP 需在授权网段内。"""
    if not isinstance(action, PlanAction):
        raise ValueError("action 必须是 PlanAction")
    if not isinstance(authorization, _Auth):
        raise ValueError("authorization 必须是 Authorization")
    if not action.requires_approval:
        level = action.level if action.level in APPROVAL_LEVELS else "L0"
        return Decision(True, "allowed", (), level)
    target = action.target.strip()
    if target:
        in_scope = authorization.ip_in_scope(target)
        if in_scope is False:
            return Decision(
                False, "denied", (f"目标 IP 不在授权网段：{target}",), "L0"
            )
        if in_scope is None:
            return Decision(
                False,
                "needs_approval",
                (f"目标不是 IP，无法自动核对归属，需人工确认：{target}",),
                "L1",
            )
    return Decision(False, "needs_approval", ("处置动作需 L1 人工确认",), "L1")
