"""证据契约：每条证据必须能追到工具、版本、规则版本与输入哈希。

契约里只放脱敏截断预览（≤400 字），不放告警/日志原文或患者数据；正文留在
受控证据文件，审计只落元数据。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.verdict import (
    validate_schema_version,
    validate_timestamp,
    validate_verification_status,
)

PREVIEW_LIMIT = 400


def make_evidence_id(
    *, source: str, kind: str, tool: str, tool_version: str, input_hash: str
) -> str:
    payload = json.dumps(
        [source, kind, tool, tool_version, input_hash],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return "ev-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    source: str
    kind: str
    tool: str
    tool_version: str
    input_hash: str
    summary: str = ""
    rule_version: str = ""
    timestamp: str = ""
    verification_status: str = "UNKNOWN"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in (
            "evidence_id",
            "source",
            "kind",
            "tool",
            "tool_version",
            "input_hash",
        ):
            if not getattr(self, name):
                raise ValueError(f"Evidence.{name} 不能为空")
        if len(self.summary) > PREVIEW_LIMIT:
            raise ValueError(
                f"Evidence.summary 是脱敏截断预览，不得超过 {PREVIEW_LIMIT} 字"
            )
        validate_verification_status(self.verification_status)
        validate_timestamp(self.timestamp, field="Evidence.timestamp")
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Evidence":
        return from_dict(cls, data)