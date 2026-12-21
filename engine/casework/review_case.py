"""人工评审记录的确定性案件装配：只读、元数据、无处置。

口径：
- 输入是一条已校验的 `ReviewRecord`，不重新检测、不改写任何 `verification_status`；
- 案件载荷只含评审元数据（评审人、时间、决定、控制项/发现 ID、标准），
  不含评审备注（note）与任何告警/日志/清单原文；
- 研判固定 unknown（评审记录是人工决定登记，不是新的攻击判定），
  计划固定无动作（L0，dry_run）；不生成命令、不执行；
- 只读策略检查在装配前过 `PolicyGate`，拒绝时不带证据并记 `policy_denied`；
- 产出沿用 `casework` 的 `Case` 与 trace 格式，可直接用 `case --replay` 回放。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Optional

from engine.casework.case import Case, Evidence, make_case_id
from engine.casework.summary import summarize_case
from engine.casework.tools import ToolCall
from engine.ingest.ingest import Alert
from engine.policy import AuthorizationRegistry, PolicyGate, PolicyRequest

REVIEW_BACKEND = "human-review"
REVIEW_TOOL = "review_record"
_EVIDENCE_KEYS = (
    "schema_version", "kind", "reviewer", "reviewed_at", "decision",
    "control_id", "finding_id", "standard",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _target(record) -> str:
    return record.control_id if record.kind == "mapping_review" \
        else record.finding_id


def _label(record) -> str:
    if record.kind == "mapping_review":
        return f"映射评审 控制项 {record.control_id}"
    return f"发现评审 发现 {record.finding_id}"


def _preview(record) -> str:
    return (
        f"人工评审（{_label(record)}）→ 决定 {record.decision}"
        f"（评审人 {record.reviewer} @ {record.reviewed_at}）"
    )


def _sanitized(record) -> dict:
    """评审记录的可入载荷字段：显式排除自由文本备注。"""
    return {key: getattr(record, key) for key in _EVIDENCE_KEYS
            if getattr(record, key)}


def run_review_case(
    record,
    *,
    index: int = 0,
    policy: Optional[PolicyGate] = None,
) -> Case:
    """单条人工评审记录 → 确定性 Case（元数据、模板摘要、不调模型）。"""
    gate = policy or PolicyGate(AuthorizationRegistry())
    target = _target(record)
    decision = gate.check(PolicyRequest(
        asset_id=target, side_effect="read-only", tier="read-only"))
    preview = _preview(record)
    data = _sanitized(record)
    alert = Alert(
        index=index,
        source="review",
        severity="info",
        timestamp=record.reviewed_at,
        message=preview,
        raw=json.dumps(data, ensure_ascii=False, sort_keys=True),
    )
    evidence: list[Evidence] = []
    calls: list[ToolCall] = []
    failures: list[str] = []
    evidence_id = "ev-" + _sha256_text(json.dumps(
        data, ensure_ascii=False, sort_keys=True))[:16]
    if decision.allowed:
        evidence.append(Evidence(
            evidence_id=evidence_id,
            source_tool=REVIEW_TOOL,
            summary=(
                f"{_label(record)} → {record.decision}；"
                f"评审人 {record.reviewer} @ {record.reviewed_at}；"
                "只做人工决定登记，不改写检测结论"
            ),
            data=data,
            unavailable=False,
        ))
        calls.append(ToolCall(
            name=REVIEW_TOOL, arguments={}, ok=True,
            evidence_id=evidence_id, details=("read-only",),
        ))
    else:
        calls.append(ToolCall(
            name=REVIEW_TOOL, arguments={}, ok=False,
            error="policy_denied", details=("policy_denied",),
        ))
        failures.append(f"{REVIEW_TOOL}:policy_denied")
    plan = {
        "action": "none",
        "label": "仅登记人工评审",
        "target": target,
        "level": "L0",
        "risk": "low",
        "reversible": True,
        "requires_approval": False,
        "dry_run": True,
    }
    shell = Case(
        case_id=make_case_id(alert),
        alert=alert,
        alert_preview=preview,
        detection={
            "rule": record.kind,
            "category": "人工评审记录",
            "reason": "人工评审记录只做状态登记，不改写检测结论",
            "severity": "info",
        },
        adjudication={
            "verdict": "unknown",
            "confidence": "low",
            "category": "人工评审记录",
            "backend": REVIEW_BACKEND,
            "degraded": False,
        },
        plan=plan,
        evidence=tuple(evidence),
        tool_calls=tuple(calls),
        summary=None,  # type: ignore[arg-type] - 下面替换为模板摘要
        failures=tuple(failures),
        contracts=None,
    )
    note = ("人工评审记录只做状态登记，不改写检测结论，不触发处置；不执行。"
            if not failures else "工具失败：" + "、".join(failures))
    summary = summarize_case(shell, None, note=note)
    return replace(shell, summary=summary)


__all__ = [
    "REVIEW_BACKEND",
    "REVIEW_TOOL",
    "run_review_case",
]
