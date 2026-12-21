"""云配置规则命中的确定性案件装配：只读、元数据、干跑工单。

口径：
- 输入是一条规则命中 `CloudFinding` 与可选 `CloudResource`，不重新检测；
- 案件载荷只含资源元数据、规则命中依据、契约对象与证据摘要，不含快照原文行；
- 规则命中视为 attack 研判（confidence=low），Finding 仍固定 UNCONFIRMED，
  Plan 只是干跑工单建议（L1 人工确认），不生成命令、不执行；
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
from engine.contracts.cloud import cloud_contracts
from engine.ingest.ingest import Alert
from engine.policy import AuthorizationRegistry, PolicyGate, PolicyRequest

CLOUD_BACKEND = "cloud-rules"
_EVIDENCE_KEYS = (
    "source", "kind", "tool", "tool_version", "input_hash",
    "rule_version", "timestamp", "verification_status",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _preview(finding, resource) -> str:
    target = (
        f"{finding.provider}/{finding.account_id or '-'}/{finding.resource_id}"
    )
    if finding.resource_type:
        target += f"（{finding.resource_type}）"
    if resource is not None:
        raw = json.dumps(resource.to_dict(), ensure_ascii=False, sort_keys=True)
    else:
        raw = json.dumps([finding.resource_key], ensure_ascii=False)
    return (
        f"云资源 {target} · 规则 {finding.rule_id}："
        f"{finding.reason}（{finding.evidence}）",
        raw,
    )


def run_cloud_case(
    finding,
    *,
    rule_version: str,
    resource=None,
    index: int = 0,
    policy: Optional[PolicyGate] = None,
    asset=None,
    observation_ev=None,
) -> Case:
    """单条云配置规则命中 → 确定性 Case（元数据、模板摘要、不调模型）。"""
    gate = policy or PolicyGate(AuthorizationRegistry())
    decision = gate.check(PolicyRequest(
        asset_id=finding.resource_id, side_effect="read-only", tier="read-only"))
    contracts = cloud_contracts(
        finding, rule_version=rule_version, resource=resource,
        asset=asset, observation_ev=observation_ev,
    )
    preview, raw = _preview(finding, resource)
    timestamp = resource.observed_at if resource is not None else ""
    alert = Alert(
        index=index,
        source="cloud",
        severity=finding.severity,
        timestamp=timestamp,
        message=preview,
        raw=raw,
    )
    evidence: list[Evidence] = []
    calls: list[ToolCall] = []
    failures: list[str] = []
    rule_ev_id = contracts["evidence"][1]["evidence_id"]
    if decision.allowed:
        for item in contracts["evidence"]:
            evidence.append(Evidence(
                evidence_id=item["evidence_id"],
                source_tool=item.get("tool") or "cloud",
                summary=item.get("summary") or "",
                data={key: item[key] for key in _EVIDENCE_KEYS if key in item},
                unavailable=False,
            ))
        calls.append(ToolCall(
            name="cloud_rules", arguments={}, ok=True,
            evidence_id=rule_ev_id, details=("read-only",),
        ))
    else:
        calls.append(ToolCall(
            name="cloud_rules", arguments={}, ok=False,
            error="policy_denied", details=("policy_denied",),
        ))
        failures.append("cloud_rules:policy_denied")
    plan = {
        "action": "create_ticket",
        "label": "人工复核工单",
        "target": finding.resource_id,
        "level": "L1",
        "risk": "low",
        "reversible": True,
        "requires_approval": True,
        "dry_run": True,
    }
    shell = Case(
        case_id=make_case_id(alert),
        alert=alert,
        alert_preview=preview,
        detection={
            "rule": finding.rule_id,
            "category": finding.category,
            "reason": finding.reason,
            "severity": finding.severity,
        },
        adjudication={
            "verdict": "attack",
            "confidence": "low",
            "category": finding.category,
            "backend": CLOUD_BACKEND,
            "degraded": False,
        },
        plan=plan,
        evidence=tuple(evidence),
        tool_calls=tuple(calls),
        summary=None,  # type: ignore[arg-type] - 下面替换为模板摘要
        failures=tuple(failures),
        contracts=contracts,
    )
    note = "规则命中为离线云配置快照候选，需人工复核；不调用云 API、不改配置。" if not failures \
        else "工具失败：" + "、".join(failures)
    summary = summarize_case(shell, None, note=note)
    return replace(shell, summary=summary)


__all__ = [
    "CLOUD_BACKEND",
    "run_cloud_case",
]
