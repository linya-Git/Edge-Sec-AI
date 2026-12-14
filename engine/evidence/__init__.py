"""V1.0 证据层：证据 ID 完整性、验证状态聚合与证据优先校验（只读、确定性）。"""
from engine.evidence.book import (
    PRECEDENCE,
    EvidenceBook,
    FindingEvidenceView,
    aggregate_status,
    build_evidence_book,
)

__all__ = [
    "PRECEDENCE",
    "EvidenceBook",
    "FindingEvidenceView",
    "aggregate_status",
    "build_evidence_book",
]
