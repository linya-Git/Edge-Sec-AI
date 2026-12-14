"""Plan 契约：处置计划只表达干跑动作与人工确认，不执行任何命令。

两条硬约束写进结构里：
- `dry_run` 只允许 True（处置不执行，只出命令文本）；
- 仅无命令的 `none` (L0) 与 `create_ticket/notify` (L2) 可免审批；
  其它动作必须 L1 人工确认。L2 只表示低风险通知/工单，不代表自动执行处置。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.verdict import validate_schema_version, validate_timestamp

RISK_LEVELS = ("low", "medium", "high")
APPROVAL_LEVELS = ("L0", "L1", "L2")
_UNAPPROVED_ACTIONS = {"L0": frozenset({"none"}), "L2": frozenset({"create_ticket", "notify"})}


def make_plan_id(*, finding_id: str, actions) -> str:
    """内容派生处置计划 ID：同一 finding 与同一动作集得到同一 ID。"""
    payload = json.dumps(
        [
            finding_id,
            [
                [action.action, action.target, action.command_text, action.level, action.risk]
                for action in actions
            ],
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return "plan-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class PlanAction:
    action: str
    target: str = ""
    risk: str = "medium"
    command_text: str = ""
    rollback: str = ""
    requires_approval: bool = True
    level: str = "L1"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.action:
            raise ValueError("PlanAction.action 不能为空")
        if self.risk not in RISK_LEVELS:
            raise ValueError(f"未知风险级别：{self.risk}")
        if self.level not in APPROVAL_LEVELS:
            raise ValueError(f"未知处置等级：{self.level}")
        if not isinstance(self.requires_approval, bool):
            raise ValueError("PlanAction.requires_approval 必须是布尔值")
        if not self.requires_approval and (
            self.action not in _UNAPPROVED_ACTIONS.get(self.level, ())
            or self.command_text or self.rollback or self.target
        ):
            raise ValueError("免审批只允许无命令、无目标的 L0 留痕或 L2 工单/通知")
        if self.level != "L1" and self.requires_approval:
            raise ValueError("L0/L2 的免审批动作必须显式标记 requires_approval=False")
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "PlanAction":
        return from_dict(cls, data)


@dataclass(frozen=True)
class Plan:
    plan_id: str
    finding_id: str
    actions: tuple[PlanAction, ...] = ()
    approval_level: str = "L1"
    dry_run: bool = True
    timestamp: str = ""
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.plan_id:
            raise ValueError("Plan.plan_id 不能为空")
        if not self.finding_id:
            raise ValueError("Plan.finding_id 不能为空")
        if not isinstance(self.dry_run, bool):
            raise ValueError("Plan.dry_run 必须是布尔值")
        if not self.dry_run:
            raise ValueError("V1.0 只出干跑计划（dry_run=True），不执行处置")
        if self.approval_level not in APPROVAL_LEVELS:
            raise ValueError(f"未知处置等级：{self.approval_level}")
        validate_timestamp(self.timestamp, field="Plan.timestamp")
        if not isinstance(self.actions, tuple):
            raise ValueError("Plan.actions 必须是 tuple")
        if any(not isinstance(action, PlanAction) or action.level != self.approval_level
               for action in self.actions):
            raise ValueError("Plan.actions 必须与 Plan.approval_level 的等级一致")
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Plan":
        return from_dict(cls, data)