"""契约层词汇与共享校验：判定、置信度、严重级别、验证状态、时间戳。

词表尽量沿用既有层的取值（研判层 attack/benign/unknown、置信度 high/medium/low、
证据分级 CONFIRMED/LIKELY/...），避免第二套说法。时间戳统一要求带时区的
ISO-8601（或 `Z` 后缀），空串表示未填写。
"""
from __future__ import annotations

from datetime import datetime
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
CONFIDENCE_LEVELS = ("high", "medium", "low", "unknown")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
CRITICALITY_LEVELS = ("critical", "high", "medium", "low", "unknown")


def validate_schema_version(value: str) -> None:
    if value != SCHEMA_VERSION:
        raise ValueError(f"契约版本不匹配：{value}，期望 {SCHEMA_VERSION}")


def validate_verification_status(value: str) -> None:
    if value not in VERIFICATION_STATUSES:
        raise ValueError(f"未知验证状态：{value}")


def validate_confidence(value: str) -> None:
    if value not in CONFIDENCE_LEVELS:
        raise ValueError(f"未知置信度：{value}，允许值：{CONFIDENCE_LEVELS}")


def validate_severity(value: str) -> None:
    if value not in SEVERITIES:
        raise ValueError(f"未知严重级别：{value}，允许值：{SEVERITIES}")


def validate_criticality(value: str) -> None:
    if value not in CRITICALITY_LEVELS:
        raise ValueError(f"未知资产关键度：{value}，允许值：{CRITICALITY_LEVELS}")


def validate_timestamp(value: str, *, field: str = "timestamp") -> None:
    """时间戳必须是带时区的 ISO-8601（允许 `Z` 后缀）；空串表示未填写。"""
    if not value:
        return
    text = value
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(
            f"{field} 必须是 ISO-8601 时间戳（带时区）：{value!r}"
        ) from exc
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        raise ValueError(f"{field} 必须带时区偏移：{value!r}")


@dataclass(frozen=True)
class Verdict:
    """对某条 Finding 的研判结论；必须挂到 finding_id，只表达判断不携带处置。"""

    finding_id: str
    verdict: str
    confidence: str
    category: str = ""
    reason: str = ""
    verification_status: str = "UNKNOWN"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.finding_id:
            raise ValueError("Verdict.finding_id 不能为空：研判必须挂到具体 Finding")
        if self.verdict not in VERDICTS:
            raise ValueError(f"未知判定：{self.verdict}")
        validate_confidence(self.confidence)
        validate_verification_status(self.verification_status)
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        from engine.contracts.serde import to_dict

        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Verdict":
        from engine.contracts.serde import from_dict

        return from_dict(cls, data)
