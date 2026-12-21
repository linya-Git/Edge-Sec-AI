"""网络流规则命中的确定性案件装配：只读、元数据、干跑工单。

口径：
- 输入是一条规则命中 `FlowFinding`（单流发现带 `flow`，聚合发现带 `src_ports`），不重新检测；
- 案件载荷只含流元数据、规则命中依据、契约对象与证据摘要，不含快照原文行；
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
from engine.contracts.flows import flow_contracts
from engine.ingest.ingest import Alert
from engine.policy import AuthorizationRegistry, PolicyGate, PolicyRequest

FLOW_BACKEND = "flow-rules"
_EVIDENCE_KEYS = (
    "source", "kind", "tool", "tool_version", "input_hash",
    "rule_version", "timestamp", "verification_status",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _preview(finding, flow) -> str:
    if flow is not None:
        target = f"{flow.src_ip}:{flow.src_port} → {flow.dst_ip}:{flow.dst_port}"
        raw = json.dumps(flow.to_dict(), ensure_ascii=False, sort_keys=True)
    else:
        target = f"源 {finding.src_ip}（聚合）"
        raw = json.dumps([finding.src_ip], ensure_ascii=False)
    return f"流 {target} · 规则 {finding.rule_id}：{finding.reason}（{finding.evidence}）", raw


def run_flow_case(
    finding,
    *,
    rule_version: str,
    flow=None,
    src_ports=(),
    index: int = 0,
    policy: Optional[PolicyGate] = None,
) -> Case:
    """单条网络流规则命中 → 确定性 Case（元数据、模板摘要、不调模型）。"""
    gate = policy or PolicyGate(AuthorizationRegistry())
    target_asset = flow.dst_ip if flow is not None else finding.src_ip
    decision = gate.check(PolicyRequest(
        asset_id=target_asset, side_effect="read-only", tier="read-only"))
    contracts = flow_contracts(
        finding, rule_version=rule_version, flow=flow, src_ports=src_ports)
    preview, raw = _preview(finding, flow)
    timestamp = flow.observed_at if flow is not None else ""
    alert = Alert(
        index=index,
        source="flow",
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
                source_tool=item.get("tool") or "flow",
                summary=item.get("summary") or "",
                data={key: item[key] for key in _EVIDENCE_KEYS if key in item},
                unavailable=False,
            ))
        calls.append(ToolCall(
            name="flow_rules", arguments={}, ok=True,
            evidence_id=rule_ev_id, details=("read-only",),
        ))
    else:
        calls.append(ToolCall(
            name="flow_rules", arguments={}, ok=False,
            error="policy_denied", details=("policy_denied",),
        ))
        failures.append("flow_rules:policy_denied")
    plan = {
        "action": "create_ticket",
        "label": "人工复核工单",
        "target": target_asset,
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
            "backend": FLOW_BACKEND,
            "degraded": False,
        },
        plan=plan,
        evidence=tuple(evidence),
        tool_calls=tuple(calls),
        summary=None,  # type: ignore[arg-type] - 下面替换为模板摘要
        failures=tuple(failures),
        contracts=contracts,
    )
    note = "规则命中为离线流快照候选，需人工复核；不抓包、不主动探测。" if not failures \
        else "工具失败：" + "、".join(failures)
    summary = summarize_case(shell, None, note=note)
    return replace(shell, summary=summary)


__all__ = [
    "FLOW_BACKEND",
    "run_flow_case",
]
