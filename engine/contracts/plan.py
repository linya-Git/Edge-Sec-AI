"""Plan 契约：处置计划只表达干跑动作与人工确认，不执行任何命令。

两条硬约束写进结构里：
- `dry_run` 只允许 True（处置不执行，只出命令文本）；
- 每个动作 `requires_approval` 只允许 True（默认 L1 人工确认）。
"""
from __future__ import annotations

from dataclasses import dataclass

from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.verdict import validate_schema_version

RISK_LEVELS = ("low", "medium", "high")
APPROVAL_LEVELS = ("L1",)


@dataclass(frozen=True)
class PlanAction:
    action: str
    target: str = ""
    risk: str = "medium"
    command_text: str = ""
    rollback: str = ""
    requires_approval: bool = True
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.action:
            raise ValueError("PlanAction.action 不能为空")
        if self.risk not in RISK_LEVELS:
            raise ValueError(f"未知风险级别：{self.risk}")
        if not self.requires_approval:
            raise ValueError("V1.0 不做全自动：动作必须经人工确认")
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
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.plan_id:
            raise ValueError("Plan.plan_id 不能为空")
        if not self.finding_id:
            raise ValueError("Plan.finding_id 不能为空")
        if not self.dry_run:
            raise ValueError("V1.0 只出干跑计划（dry_run=True），不执行处置")
        if self.approval_level not in APPROVAL_LEVELS:
            raise ValueError(f"V1.0 只允许 L1 人工确认：{self.approval_level}")
        if not isinstance(self.actions, tuple):
            raise ValueError("Plan.actions 必须是 tuple")
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Plan":
        return from_dict(cls, data)