"""被动发现规则命中的确定性案件装配：只读、元数据、干跑工单。

口径：
- 输入是一条 `DeviceObservation` 与一个规则命中 `InventoryFinding`，不重新检测；
- 案件载荷只含设备元数据、规则命中依据、契约对象与证据摘要，不含快照原文行；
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
from engine.contracts.inventory import (
    device_asset,
    inventory_contracts,
    observation_evidence,
)
from engine.ingest.ingest import Alert
from engine.policy import AuthorizationRegistry, PolicyGate, PolicyRequest

INVENTORY_BACKEND = "inventory-rules"
_EVIDENCE_KEYS = (
    "source", "kind", "tool", "tool_version", "input_hash",
    "rule_version", "timestamp", "verification_status",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _preview(observation, finding) -> str:
    label = observation.device_class or "未知设备"
    return (
        f"设备 {observation.ip} {label} · 规则 {finding.rule_id}："
        f"{finding.reason}（{finding.evidence}）"
    )


def run_inventory_case(
    observation,
    finding,
    *,
    rule_version: str,
    index: int = 0,
    policy: Optional[PolicyGate] = None,
    asset=None,
    observation_ev=None,
) -> Case:
    """单条被动发现规则命中 → 确定性 Case（元数据、模板摘要、不调模型）。"""
    gate = policy or PolicyGate(AuthorizationRegistry())
    decision = gate.check(PolicyRequest(
        asset_id=observation.ip, side_effect="read-only", tier="read-only"))
    contracts = inventory_contracts(
        observation, finding, rule_version=rule_version,
        asset=asset, observation_ev=observation_ev,
    )
    preview = _preview(observation, finding)
    alert = Alert(
        index=index,
        source="inventory",
        severity=finding.severity,
        timestamp=observation.observed_at,
        message=preview,
        raw=json.dumps(observation.to_dict(), ensure_ascii=False, sort_keys=True),
    )
    evidence: list[Evidence] = []
    calls: list[ToolCall] = []
    failures: list[str] = []
    rule_ev_id = contracts["evidence"][1]["evidence_id"]
    if decision.allowed:
        for item in contracts["evidence"]:
            evidence.append(Evidence(
                evidence_id=item["evidence_id"],
                source_tool=item.get("tool") or "inventory",
                summary=item.get("summary") or "",
                data={key: item[key] for key in _EVIDENCE_KEYS if key in item},
                unavailable=False,
            ))
        calls.append(ToolCall(
            name="inventory_rules", arguments={}, ok=True,
            evidence_id=rule_ev_id, details=("read-only",),
        ))
    else:
        calls.append(ToolCall(
            name="inventory_rules", arguments={}, ok=False,
            error="policy_denied", details=("policy_denied",),
        ))
        failures.append("inventory_rules:policy_denied")
    plan = {
        "action": "create_ticket",
        "label": "人工复核工单",
        "target": observation.ip,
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
            "backend": INVENTORY_BACKEND,
            "degraded": False,
        },
        plan=plan,
        evidence=tuple(evidence),
        tool_calls=tuple(calls),
        summary=None,  # type: ignore[arg-type] - 下面替换为模板摘要
        failures=tuple(failures),
        contracts=contracts,
    )
    note = "规则命中为被动发现候选，需人工复核；不主动探测。" if not failures \
        else "工具失败：" + "、".join(failures)
    summary = summarize_case(shell, None, note=note)
    return replace(shell, summary=summary)


__all__ = [
    "INVENTORY_BACKEND",
    "run_inventory_case",
]
