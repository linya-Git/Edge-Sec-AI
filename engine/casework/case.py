"""案件装配：把一条告警的检测、研判、干跑计划与只读工具证据收成一个 Case。

Phase A 不接模型：核心工具按固定顺序调用，证据落 evidence_id；工具失败显式记入
failures 并写进摘要，不静默丢。Case 的可序列化载荷（trace）不存告警全文或 raw：
只存元数据、`sha256`、脱敏截断预览（≤400 字）与证据摘要。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import Optional

from engine.casework.summary import (
    Summary,
    SummaryBackend,
    summarize_case,
)
from engine.casework.tools import (
    CodeFindingProvider,
    ToolBox,
    ToolCall,
    ToolResult,
)
from engine.ingest.ingest import Alert
from engine.policy import AuthorizationRegistry, PolicyGate, PolicyRequest
from engine.redact import redact_quoted

CORE_TOOLS = ("get_alert_context", "get_detection", "get_plan_preview")
_ADJUDICATION_KEYS = (
    "verdict", "confidence", "category", "backend", "latency_ms",
    "degraded", "score",
)
_PLAN_KEYS = (
    "action", "label", "target", "level", "risk", "reversible",
    "requires_approval", "dry_run",
)
_DETECTION_KEYS = ("rule", "category", "reason", "severity")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def canonical_digest(payload: dict) -> str:
    """对可序列化载荷做稳定摘要；键排序、紧凑分隔，保证回放可复算。"""
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))
    return _sha256_text(body)


def _preview(message: str) -> str:
    text = " ".join(redact_quoted(message or "").split())
    return text if len(text) <= 400 else text[:400] + "…"


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    source_tool: str
    summary: str
    data: dict = field(default_factory=dict)
    unavailable: bool = False

    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "source_tool": self.source_tool,
            "summary": self.summary,
            "data": dict(self.data),
            "unavailable": self.unavailable,
        }


@dataclass(frozen=True)
class Case:
    case_id: str
    alert: Alert
    alert_preview: str
    detection: Optional[dict]
    adjudication: dict
    plan: dict
    evidence: tuple[Evidence, ...]
    tool_calls: tuple[ToolCall, ...]
    summary: Summary
    failures: tuple[str, ...] = ()
    contracts: Optional[dict] = None

    def alert_meta(self) -> dict:
        return {
            "source": self.alert.source,
            "severity": self.alert.severity,
            "timestamp": self.alert.timestamp,
        }

    def payload(self) -> dict:
        """trace/JSON 载荷：只有元数据、摘要值与证据，不含告警原文。"""
        return {
            "case_id": self.case_id,
            "alert": {
                "index": self.alert.index,
                "source": self.alert.source,
                "severity": self.alert.severity,
                "timestamp": self.alert.timestamp,
                "preview": self.alert_preview,
                "message_sha256": _sha256_text(self.alert.message or ""),
                "message_chars": len(self.alert.message or ""),
                "raw_sha256": _sha256_text(self.alert.raw or ""),
            },
            "detection": ({k: self.detection.get(k)
                           for k in _DETECTION_KEYS}
                          if self.detection else None),
            "adjudication": {k: self.adjudication.get(k)
                             for k in _ADJUDICATION_KEYS},
            "plan": {k: self.plan.get(k) for k in _PLAN_KEYS},
            "tool_calls": [call.to_dict() for call in self.tool_calls],
            "evidence": [item.to_dict() for item in self.evidence],
            "failures": list(self.failures),
            **({"contracts": self.contracts} if self.contracts is not None else {}),
        }

    def to_dict(self) -> dict:
        return {**self.payload(), "summary": self.summary.to_dict()}


def case_id_from_meta(meta: dict) -> str:
    """从 trace 载荷的告警元数据复算 case_id，供回放校验。"""
    seed = {
        "index": meta.get("index"),
        "source": meta.get("source") or "",
        "severity": meta.get("severity") or "",
        "timestamp": meta.get("timestamp") or "",
        "message_sha256": meta.get("message_sha256") or "",
        "raw_sha256": meta.get("raw_sha256") or "",
    }
    return "case-" + canonical_digest(seed)[:16]


def make_case_id(alert: Alert) -> str:
    """内容派生、可复算：同一告警得到同一 case_id；原文只参与摘要。"""
    return case_id_from_meta({
        "index": alert.index,
        "source": alert.source,
        "severity": alert.severity,
        "timestamp": alert.timestamp,
        "message_sha256": _sha256_text(alert.message or ""),
        "raw_sha256": _sha256_text(alert.raw or ""),
    })


def _evidence(result: ToolResult, tool: str) -> Optional[Evidence]:
    if not result.ok or not result.evidence_id:
        return None
    return Evidence(
        evidence_id=result.evidence_id,
        source_tool=tool,
        summary=result.summary,
        data=dict(result.data),
        unavailable=result.unavailable,
    )


def run_case(
    event,
    *,
    code_provider: Optional[CodeFindingProvider] = None,
    summary_backend: Optional[SummaryBackend] = None,
    policy: Optional[PolicyGate] = None,
    asset_id: Optional[str] = None,
) -> Case:
    """单条 Event → 确定性案件；默认模板摘要，不调用模型。

    核心工具调用先过策略门（read-only）；拒绝时不执行工具、记入 failures。
    """
    alert: Alert = event.alert
    gate = policy or PolicyGate(AuthorizationRegistry())
    target_asset = asset_id or alert.source or "unknown"
    box = ToolBox(alert, event.detection, event.plan,
                  code_provider=code_provider)
    calls: list[ToolCall] = []
    evidence: list[Evidence] = []
    failures: list[str] = []

    for name in CORE_TOOLS:
        decision = gate.check(PolicyRequest(
            asset_id=target_asset, side_effect="read-only", tier="read-only"))
        if not decision.allowed:
            calls.append(ToolCall(
                name=name, arguments={}, ok=False,
                error="policy_denied", details=("policy_denied",),
            ))
            failures.append(f"{name}:policy_denied")
            continue
        result = box.call(name, {})
        calls.append(ToolCall(
            name=name, arguments={}, ok=result.ok,
            evidence_id=result.evidence_id, error=result.error,
            details=result.details,
        ))
        item = _evidence(result, name)
        if item is None:
            detail = result.error or "no_evidence"
            failures.append(f"{name}:{detail}")
            continue
        evidence.append(item)

    detection = event.detection if event.detection else None
    get_contracts = getattr(event, "contracts", None)
    contracts = get_contracts().to_dict() if callable(get_contracts) else None
    shell = Case(
        case_id=make_case_id(alert),
        alert=alert,
        alert_preview=_preview(alert.message or ""),
        detection=detection,
        adjudication=dict(event.adjudication or {}),
        plan=dict(event.plan or {}),
        evidence=tuple(evidence),
        tool_calls=tuple(calls),
        summary=Summary(text=""),
        failures=tuple(failures),
        contracts=contracts,
    )
    note = ""
    if failures:
        note = "工具失败：" + "、".join(failures)
    summary = summarize_case(shell, summary_backend, note=note)
    return replace(shell, summary=summary)