"""Finding 契约：一条可复核的风险结论，必须带证据引用与验证状态。

`finding_id` 由内容派生（资产、来源、类别、证据 ID），同一输入得到同一 ID；
证据正文不在这里，只在 `evidence` 里列 evidence_id。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from engine.contracts.schema import SCHEMA_VERSION
from engine.contracts.serde import from_dict, to_dict
from engine.contracts.verdict import (
    validate_confidence,
    validate_schema_version,
    validate_severity,
    validate_timestamp,
    validate_verification_status,
)


def make_finding_id(
    *,
    asset_id: str,
    source: str,
    category: str,
    cve: str = "",
    severity: str = "",
    evidence: tuple[str, ...] = (),
) -> str:
    """内容派生 ID：同一资产/来源/类别/CVE/严重级别/证据集得到同一 ID。

    severity 与 cve 参与派生：同一条候选在验证后升/降级或补上 CVE 时，
    会得到新 ID——这符合「结论变了就是新结论」，避免旧 ID 掩盖状态变化。
    """
    payload = json.dumps(
        [asset_id, source, category, cve, severity, list(evidence)],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return "finding-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Finding:
    finding_id: str
    asset_id: str
    source: str
    category: str
    cve: str
    severity: str
    evidence: tuple[str, ...]
    confidence: str = ""
    timestamp: str = ""
    verification_status: str = "UNKNOWN"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("finding_id", "asset_id", "source", "category"):
            if not getattr(self, name):
                raise ValueError(f"Finding.{name} 不能为空")
        if not isinstance(self.evidence, tuple):
            raise ValueError("Finding.evidence 必须是 tuple")
        if not self.evidence:
            raise ValueError("Finding.evidence 不能为空：没有证据就没有结论")
        if any(not isinstance(item, str) or not item for item in self.evidence):
            raise ValueError("Finding.evidence 只能包含非空字符串 evidence_id")
        if self.severity:
            validate_severity(self.severity)
        if self.confidence:
            validate_confidence(self.confidence)
        validate_verification_status(self.verification_status)
        validate_timestamp(self.timestamp, field="Finding.timestamp")
        validate_schema_version(self.schema_version)

    def to_dict(self) -> dict:
        return to_dict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return from_dict(cls, data)