"""策略判定契约：记录策略层对某条处置计划的放行结论（只元数据）。

挂在 plan_id 上，只表达 allowed / needs_approval / denied 与原因摘要，
不携带命令文本或告警原文，便于审计与回放。
"""
from __future__ import annotations

from dataclasses import dataclass

from engine.contracts.plan import APPROVAL_LEVELS
from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.verdict import validate_schema_version

POLICY_STATUSES = ("allowed", "needs_approval", "denied")


@dataclass(frozen=True)
class PolicyDecision:
    plan_id: str
    status: str
    approval_level: str = "L0"
    reasons: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.plan_id:
            raise ValueError("PolicyDecision.plan_id 不能为空")
        if self.status not in POLICY_STATUSES:
            raise ValueError(f"未知策略状态：{self.status}")
        if self.approval_level not in APPROVAL_LEVELS:
            raise ValueError(f"未知处置等级：{self.approval_level}")
        if not isinstance(self.reasons, tuple) or not all(
            isinstance(reason, str) for reason in self.reasons
        ):
            raise ValueError("PolicyDecision.reasons 必须是字符串元组")
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "PolicyDecision":
        return from_dict(cls, data)
