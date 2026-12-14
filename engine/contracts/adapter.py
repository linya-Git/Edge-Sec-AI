"""适配层：把既有「采集 → 检测 → 研判」输出映射进 V1.0 契约结构。

只做字段映射与脱敏，不改变既有管线行为；调用方显式调用本模块才产出契约对象，
未接入的路径照旧跑旧结构（最小切片、可回退）。

映射口径：
- 一条规则命中 → 一条 `Evidence`（kind=rule_hit，工具/版本/输入哈希可追溯）；
- 检测类别 + 证据 → 一条 `Finding`（内容派生 ID，severity 走受控词表）；
- 研判结论 → 一条 `Verdict`（挂到 finding_id，只表达判断）。
证据摘要先做凭证掩码并截断到 400 字，避免告警/日志原文或口令进契约。
"""
from __future__ import annotations

import hashlib
from types import SimpleNamespace

from engine.contracts.asset import Asset
from engine.contracts.evidence import PREVIEW_LIMIT, Evidence, make_evidence_id
from engine.contracts.finding import Finding, make_finding_id
from engine.contracts.plan import Plan, PlanAction, make_plan_id
from engine.contracts.policy_decision import PolicyDecision
from engine.contracts.verdict import (
    CONFIDENCE_LEVELS,
    VERDICTS,
    Verdict,
    validate_timestamp,
)
from engine.ingest.ingest import mask_secrets

# 检测/采集层的级别 → 契约严重级别词表。
_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "error": "high",
    "warn": "medium",
    "warning": "medium",
    "unknown": "unknown",
}


def _severity(value: object) -> str:
    return _SEVERITY_MAP.get(str(value or "").strip().lower(), "unknown")


def _confidence(value: object) -> str:
    text = str(value or "").strip().lower()
    return text if text in CONFIDENCE_LEVELS else "unknown"


def _timestamp(value: object) -> str:
    """告警时间可能是任意格式；不合规就留空，不把脏值带进契约。"""
    text = str(value or "")
    try:
        validate_timestamp(text, field="timestamp")
    except ValueError:
        return ""
    return text


def _input_hash(alert) -> str:
    raw = f"{getattr(alert, 'message', '')}\n{getattr(alert, 'raw', '')}"
    return "sha256:" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def build_evidence(alert, detection, *, tool: str = "rules", tool_version: str = "") -> Evidence:
    """规则命中 → Evidence（摘要脱敏截断，正文不入契约）。"""
    reason = getattr(detection, "reason", "") or getattr(detection, "category", "")
    summary = mask_secrets(str(reason))[:PREVIEW_LIMIT]
    version = tool_version or str(getattr(detection, "rule", "") or "unknown")
    input_hash = _input_hash(alert)
    return Evidence(
        evidence_id=make_evidence_id(
            source="detect", kind="rule_hit", tool=tool,
            tool_version=version, input_hash=input_hash,
        ),
        source="detect",
        kind="rule_hit",
        tool=tool,
        tool_version=version,
        input_hash=input_hash,
        summary=summary,
        rule_version=version,
        timestamp=_timestamp(getattr(alert, "timestamp", "")),
        verification_status="UNCONFIRMED",
    )


def default_asset(alert) -> Asset:
    """按告警来源派生资产；真实资产清单接入前的最小占位。"""
    source = str(getattr(alert, "source", "") or "unknown")
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:12]
    return Asset(asset_id=f"asset-{digest}", kind="host", name=source)


def build_finding(
    alert,
    detection,
    evidence: Evidence,
    *,
    asset: Asset | None = None,
    cve: str = "",
    confidence: str = "medium",
) -> Finding:
    asset = asset or default_asset(alert)
    severity = _severity(getattr(detection, "severity", ""))
    category = str(getattr(detection, "category", "") or "未分类")
    evidence_ids = (evidence.evidence_id,)
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source="detect",
            category=category,
            cve=cve,
            severity=severity,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source="detect",
        category=category,
        cve=cve,
        severity=severity,
        evidence=evidence_ids,
        confidence=_confidence(confidence),
        timestamp=_timestamp(getattr(alert, "timestamp", "")),
        verification_status="UNKNOWN",
    )


def build_verdict(finding: Finding, adjudication=None) -> Verdict:
    """研判结论 → Verdict；没有研判时给 unknown，不假装判过。"""
    verdict = str(getattr(adjudication, "verdict", "") or "")
    if verdict not in VERDICTS:
        verdict = "unknown"
    reason = mask_secrets(str(getattr(adjudication, "summary", "") or ""))[:PREVIEW_LIMIT]
    category = str(getattr(adjudication, "category", "") or finding.category)
    return Verdict(
        finding_id=finding.finding_id,
        verdict=verdict,
        confidence=_confidence(getattr(adjudication, "confidence", "")),
        category=category,
        reason=reason,
    )


def contract_from_alert(alert, detection, adjudication=None, *, asset: Asset | None = None,
                        cve: str = "") -> tuple[Asset, Evidence, Finding, Verdict]:
    """一条告警 → (Asset, Evidence, Finding, Verdict) 的最小契约输出。"""
    asset = asset or default_asset(alert)
    evidence = build_evidence(alert, detection)
    finding = build_finding(alert, detection, evidence, asset=asset, cve=cve)
    verdict = build_verdict(finding, adjudication)
    return asset, evidence, finding, verdict


def _as_object(value):
    """事件里的 detection/adjudication 是 dict；转成属性访问对象。"""
    if value is None:
        return None
    if isinstance(value, dict):
        return SimpleNamespace(**value)
    return value


_EMPTY_DETECTION = SimpleNamespace(category="", reason="", severity="", rule="")


def contract_from_event(alert, detection, adjudication) -> tuple[Asset, Evidence, Finding, Verdict]:
    """从管线事件的三段 dict 生成契约对象（检测缺失时按未分类处理）。"""
    det = _as_object(detection) or _EMPTY_DETECTION
    adj = _as_object(adjudication)
    return contract_from_alert(alert, det, adj)


def build_plan(plan: dict, *, finding_id: str, timestamp: str = "") -> Plan:
    """把 respond 层的干跑计划 dict 映射成 Plan 契约（只表达动作，不执行）。"""
    if not isinstance(plan, dict):
        raise ValueError("plan 必须是字典（ActionPlan.to_dict()）")
    if not finding_id:
        raise ValueError("Plan 必须挂到 finding_id")
    action = str(plan.get("action") or "")
    if not action:
        raise ValueError("处置计划缺少 action")
    level = str(plan.get("level") or "L1")
    requires_approval = bool(plan.get("requires_approval", True))
    target = str(plan.get("target") or "")
    commands = plan.get("commands") or []
    command_text = str(commands[0]) if commands else ""
    rollback = str(plan.get("rollback") or "")
    if not requires_approval:
        # 契约规定免审批动作不得携带命令或目标；这里是唯一可能丢信息的地方。
        target = ""
        command_text = ""
        rollback = ""
    contract_action = PlanAction(
        action=action,
        target=target,
        risk=str(plan.get("risk") or "medium"),
        command_text=command_text,
        rollback=rollback,
        requires_approval=requires_approval,
        level=level,
    )
    plan_id = make_plan_id(finding_id=finding_id, actions=(contract_action,))
    return Plan(
        plan_id=plan_id,
        finding_id=finding_id,
        actions=(contract_action,),
        approval_level=level,
        timestamp=timestamp,
    )


def build_policy_decision(plan_id: str, *, status: str, approval_level: str = "L0",
                          reasons=()) -> PolicyDecision:
    """把策略层判定映射成可持久化的 PolicyDecision（只元数据）。"""
    return PolicyDecision(
        plan_id=plan_id,
        status=status,
        approval_level=approval_level,
        reasons=tuple(str(reason) for reason in reasons),
    )


__all__ = [
    "build_evidence",
    "build_finding",
    "build_plan",
    "build_policy_decision",
    "build_verdict",
    "contract_from_alert",
    "contract_from_event",
    "default_asset",
]
