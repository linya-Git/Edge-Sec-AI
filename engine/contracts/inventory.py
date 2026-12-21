"""被动设备观测与规则发现 → V1.0 契约对象的映射层。

口径：
- 一条观测对应一个设备 Asset（按 IP 内容派生，同一设备跨快照稳定）；
- 证据分两条：观测证据（元数据摘要 + 内容哈希）与规则命中证据（规则 ID、
  依据、规则指纹），都不含原文（快照本身也只有结构化元数据）；
- Finding 固定 `UNCONFIRMED`：被动观测与规则命中不等于漏洞存在；
- Plan 只给干跑工单建议（`create_ticket`，L1 人工确认），不生成命令、不执行。
"""
from __future__ import annotations

import hashlib
import json
from typing import Optional

from engine.contracts import (
    SCHEMA_VERSION,
    Asset,
    Evidence,
    Finding,
    Plan,
    PlanAction,
    Verdict,
    make_evidence_id,
    make_finding_id,
)
from engine.contracts.mapping import PREVIEW_LIMIT, _clip, _sha256_text

INVENTORY_SOURCE = "inventory"
INVENTORY_CONFIDENCE = "low"


def device_asset(observation) -> Asset:
    """设备资产：按 IP 内容派生，同一设备跨快照得到同一 asset_id。"""
    identifiers = (observation.ip,)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(identifiers, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="device",
        name=observation.device_class or observation.ip,
        identifiers=identifiers,
    )


def observation_evidence(observation) -> Evidence:
    """被动观测证据：只写设备元数据摘要与内容哈希。"""
    payload = json.dumps(
        observation.to_dict(), ensure_ascii=False, sort_keys=True,
        separators=(",", ":"),
    )
    ports = ",".join(str(port) for port in observation.open_ports) or "无"
    protocols = ",".join(observation.protocols) or "无"
    summary = _clip(
        f"设备={observation.ip}；类别={observation.device_class or '未知'}；"
        f"厂商={observation.vendor or '未知'}；端口={ports}；协议={protocols}；"
        f"观测来源={observation.source}；观测时间={observation.observed_at}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=INVENTORY_SOURCE, kind="device_observation",
            input_hash=_sha256_text(payload),
        ),
        source=INVENTORY_SOURCE,
        kind="device_observation",
        tool="inventory",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp=observation.observed_at,
        verification_status="UNKNOWN",
    )


def rule_evidence(observation, finding, *, rule_version: str) -> Evidence:
    """规则命中证据：规则 ID、依据与规则指纹；不含原始快照行。"""
    payload = json.dumps(
        [observation.observation_id, finding.rule_id, finding.evidence],
        ensure_ascii=False, separators=(",", ":"),
    )
    summary = _clip(
        f"规则 {finding.rule_id} 命中；类别={finding.category}；"
        f"级别={finding.severity}；依据={finding.evidence}；"
        f"理由={finding.reason}；规则指纹={rule_version or '未知'}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source="detect", kind="inventory_rule_hit",
            input_hash=_sha256_text(payload),
        ),
        source="detect",
        kind="inventory_rule_hit",
        tool="inventory-rules",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        rule_version=rule_version,
        timestamp=observation.observed_at,
        verification_status="UNKNOWN",
    )


def inventory_finding(observation, finding, *, asset: Asset,
                      evidence_ids: tuple[str, ...]) -> Finding:
    """规则发现 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。"""
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=INVENTORY_SOURCE,
            category=finding.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=INVENTORY_SOURCE,
        category=finding.category,
        cve="",
        severity=finding.severity,
        evidence=evidence_ids,
        confidence=INVENTORY_CONFIDENCE,
        timestamp=observation.observed_at,
        verification_status="UNCONFIRMED",
    )


def inventory_plan(observation, finding, *, finding_id: str) -> Plan:
    """干跑工单建议：只登记人工复核，不生成命令、不执行。"""
    plan_id = "plan-" + hashlib.sha256(
        json.dumps(
            [finding_id, finding.rule_id, observation.ip],
            ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]
    return Plan(
        plan_id=plan_id,
        finding_id=finding_id,
        actions=(
            PlanAction(
                action="create_ticket",
                target=observation.ip,
                risk="low",
                command_text="",
                rollback="",
                requires_approval=True,
            ),
        ),
        approval_level="L1",
    )


def inventory_contracts(observation, finding, *, rule_version: str,
                        asset: Optional[Asset] = None,
                        observation_ev: Optional[Evidence] = None) -> dict:
    """单个规则发现 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    asset = asset or device_asset(observation)
    observation_ev = observation_ev or observation_evidence(observation)
    rule_ev = rule_evidence(observation, finding, rule_version=rule_version)
    evidence_ids = (observation_ev.evidence_id, rule_ev.evidence_id)
    contract_finding = inventory_finding(
        observation, finding, asset=asset, evidence_ids=evidence_ids)
    plan = inventory_plan(observation, finding, finding_id=contract_finding.finding_id)
    verdict = Verdict(
        verdict="attack",
        confidence=INVENTORY_CONFIDENCE,
        category=finding.category,
        reason=_clip(finding.reason),
    )
    return {
        "asset": asset.to_dict(),
        "evidence": [observation_ev.to_dict(), rule_ev.to_dict()],
        "verdict": verdict.to_dict(),
        "finding": contract_finding.to_dict(),
        "plan": plan.to_dict(),
    }


__all__ = [
    "INVENTORY_CONFIDENCE",
    "INVENTORY_SOURCE",
    "device_asset",
    "inventory_contracts",
    "inventory_finding",
    "inventory_plan",
    "observation_evidence",
    "rule_evidence",
]
