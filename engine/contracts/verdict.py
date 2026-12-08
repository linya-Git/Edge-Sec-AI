"""契约层词汇：判定结论与验证状态。

判定词表沿用研判层既有取值（attack / benign / unknown），验证状态沿用
AGENTS.md 的证据分级口径（CONFIRMED / LIKELY / ...），避免第二套说法。
"""
from __future__ import annotations

from dataclasses import dataclass

from engine.contracts.schema import SCHEMA_VERSION

VERDICTS = ("attack", "benign", "unknown")
VERIFICATION_STATUSES = (
    "CONFIRMED",
    "LIKELY",
    "UNCONFIRMED",
    "NOT_AFFECTED",
    "UNKNOWN",
)


def validate_schema_version(value: str) -> None:
    if value != SCHEMA_VERSION:
        raise ValueError(f"契约版本不匹配：{value}，期望 {SCHEMA_VERSION}")


def validate_verification_status(value: str) -> None:
    if value not in VERIFICATION_STATUSES:
        raise ValueError(f"未知验证状态：{value}")


@dataclass(frozen=True)
class Verdict:
    """对某条 Finding 的研判结论；只表达判断，不携带处置动作。"""

    verdict: str
    confidence: str
    category: str = ""
    reason: str = ""
    verification_status: str = "UNKNOWN"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"未知判定：{self.verdict}")
        validate_verification_status(self.verification_status)
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        from engine.contracts.serde import to_dict

        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Verdict":
        from engine.contracts.serde import from_dict

        return from_dict(cls, data)