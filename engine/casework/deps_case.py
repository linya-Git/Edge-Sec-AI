"""依赖清单规则命中的确定性案件装配：只读、元数据、干跑工单。

口径：
- 输入是一条规则命中 `DependencyFinding` 与对应清单条目，不重新检测；
- 案件载荷只含清单相对路径、依赖元数据、规则命中依据、契约对象与证据摘要，不含清单原文行；
- 规则命中视为 attack 研判（confidence=low），Finding 仍固定 UNCONFIRMED，
  Plan 只是干跑工单建议（L1 人工确认），不生成命令、不执行；
- 只读策略检查在装配前过 `PolicyGate`，拒绝时不带证据并记 `policy_denied`；
- 产出沿用 `casework` 的 `Case` 与 trace 格式，可直接用 `case --replay` 回放；
- 离线通告命中另有 `run_advisory_case`（工具 `advisory_match`），同样只放元数据，
  备注明确“版本区间匹配候选，不确认漏洞”。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Optional

from engine.casework.case import Case, Evidence, make_case_id
from engine.casework.summary import summarize_case
from engine.casework.tools import ToolCall
from engine.contracts.deps import advisory_deps_contracts, deps_contracts
from engine.ingest.ingest import Alert
from engine.policy import AuthorizationRegistry, PolicyGate, PolicyRequest

DEPS_BACKEND = "deps-rules"
ADVISORY_BACKEND = "advisory-match"
_EVIDENCE_KEYS = (
    "source", "kind", "tool", "tool_version", "input_hash",
    "rule_version", "timestamp", "verification_status",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _preview(finding, source_entries) -> str:
    target = (f"{finding.ecosystem}/{finding.name}"
              if finding.ecosystem else finding.source)
    items = [entry.to_dict() for entry in (source_entries or ())]
    raw = json.dumps(items, ensure_ascii=False, sort_keys=True)
    return (
        f"清单 {finding.source}（{target}）· 规则 {finding.rule_id}："
        f"{finding.reason}（{finding.evidence}）",
        raw,
    )


def run_deps_case(
    finding,
    *,
    rule_version: str,
    source_entries=(),
    index: int = 0,
    policy: Optional[PolicyGate] = None,
    asset=None,
    observation_ev=None,
) -> Case:
    """单条依赖清单规则命中 → 确定性 Case（元数据、模板摘要、不调模型）。"""
    gate = policy or PolicyGate(AuthorizationRegistry())
    decision = gate.check(PolicyRequest(
        asset_id=finding.source, side_effect="read-only", tier="read-only"))
    contracts = deps_contracts(
        finding, rule_version=rule_version, source_entries=source_entries,
        asset=asset, observation_ev=observation_ev,
    )
    preview, raw = _preview(finding, source_entries)
    timestamp = ""
    alert = Alert(
        index=index,
        source="deps",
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
                source_tool=item.get("tool") or "deps",
                summary=item.get("summary") or "",
                data={key: item[key] for key in _EVIDENCE_KEYS if key in item},
                unavailable=False,
            ))
        calls.append(ToolCall(
            name="deps_rules", arguments={}, ok=True,
            evidence_id=rule_ev_id, details=("read-only",),
        ))
    else:
        calls.append(ToolCall(
            name="deps_rules", arguments={}, ok=False,
            error="policy_denied", details=("policy_denied",),
        ))
        failures.append("deps_rules:policy_denied")
    plan = {
        "action": "create_ticket",
        "label": "人工复核工单",
        "target": finding.source,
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
            "backend": DEPS_BACKEND,
            "degraded": False,
        },
        plan=plan,
        evidence=tuple(evidence),
        tool_calls=tuple(calls),
        summary=None,  # type: ignore[arg-type] - 下面替换为模板摘要
        failures=tuple(failures),
        contracts=contracts,
    )
    note = "规则命中为离线依赖清单候选，需人工复核；不联网、不执行、不判定已知漏洞。" if not failures \
        else "工具失败：" + "、".join(failures)
    summary = summarize_case(shell, None, note=note)
    return replace(shell, summary=summary)


def _advisory_preview(match, source_entries) -> str:
    items = [entry.to_dict() for entry in (source_entries or ())]
    raw = json.dumps(items, ensure_ascii=False, sort_keys=True)
    target = f"{match.ecosystem}/{match.name} {match.version}"
    return (
        f"清单 {match.source}（{target}）· 通告 {match.advisory_id}："
        f"{match.reason}（{match.evidence}）",
        raw,
    )


def run_advisory_case(
    match,
    *,
    source_entries=(),
    index: int = 0,
    policy: Optional[PolicyGate] = None,
    asset=None,
    observation_ev=None,
) -> Case:
    """单条离线通告匹配 → 确定性 Case（元数据、模板摘要、不调模型）。"""
    gate = policy or PolicyGate(AuthorizationRegistry())
    decision = gate.check(PolicyRequest(
        asset_id=match.source, side_effect="read-only", tier="read-only"))
    contracts = advisory_deps_contracts(
        match, source_entries=source_entries,
        asset=asset, observation_ev=observation_ev,
    )
    preview, raw = _advisory_preview(match, source_entries)
    alert = Alert(
        index=index,
        source="deps",
        severity=match.severity,
        timestamp="",
        message=preview,
        raw=raw,
    )
    evidence: list[Evidence] = []
    calls: list[ToolCall] = []
    failures: list[str] = []
    advisory_ev_id = contracts["evidence"][1]["evidence_id"]
    if decision.allowed:
        for item in contracts["evidence"]:
            evidence.append(Evidence(
                evidence_id=item["evidence_id"],
                source_tool=item.get("tool") or "advisories",
                summary=item.get("summary") or "",
                data={key: item[key] for key in _EVIDENCE_KEYS if key in item},
                unavailable=False,
            ))
        calls.append(ToolCall(
            name="advisory_match", arguments={}, ok=True,
            evidence_id=advisory_ev_id, details=("read-only",),
        ))
    else:
        calls.append(ToolCall(
            name="advisory_match", arguments={}, ok=False,
            error="policy_denied", details=("policy_denied",),
        ))
        failures.append("advisory_match:policy_denied")
    plan = {
        "action": "create_ticket",
        "label": "人工复核工单",
        "target": match.source,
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
            "rule": match.rule_id,
            "category": match.category,
            "reason": match.reason,
            "severity": match.severity,
        },
        adjudication={
            "verdict": "attack",
            "confidence": "low",
            "category": match.category,
            "backend": ADVISORY_BACKEND,
            "degraded": False,
        },
        plan=plan,
        evidence=tuple(evidence),
        tool_calls=tuple(calls),
        summary=None,  # type: ignore[arg-type] - 下面替换为模板摘要
        failures=tuple(failures),
        contracts=contracts,
    )
    note = ("离线通告命中为版本区间匹配候选，需人工核对；不联网、不执行、"
            "不确认漏洞。") if not failures \
        else "工具失败：" + "、".join(failures)
    summary = summarize_case(shell, None, note=note)
    return replace(shell, summary=summary)


__all__ = [
    "ADVISORY_BACKEND",
    "DEPS_BACKEND",
    "run_advisory_case",
    "run_deps_case",
]
