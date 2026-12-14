"""V1.0 findings 层：引用完整性、去重、跨源关联与证据优先检查（只读、确定性）。"""
from engine.findings.ledger import FindingLedger, SourceGroup, build_ledger

__all__ = ["FindingLedger", "SourceGroup", "build_ledger"]
