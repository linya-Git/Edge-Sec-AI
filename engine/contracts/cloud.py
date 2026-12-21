"""云配置规则发现 → V1.0 契约对象的映射层。

口径：
- 资产是云资源（按 provider/account_id/resource_id 内容派生，同一资源跨快照稳定）；
- 证据分两条：资源配置证据（元数据摘要 + 内容哈希）与规则命中证据（规则 ID、
  依据、规则指纹），都不含原始文件行；
- Finding 固定 `UNCONFIRMED`：离线导出快照规则命中不等于风险成立；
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

CLOUD_SOURCE = "cloud"
CLOUD_CONFIDENCE = "low"


def resource_asset(resource) -> Asset:
    """云资源资产：按 provider/account_id/resource_id 内容派生。"""
    identifiers = tuple(
        part for part in (resource.provider, resource.account_id, resource.resource_id)
        if part
    )
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(list(identifiers), ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="cloud_resource",
        name=resource.name or resource.resource_id,
        identifiers=identifiers,
    )


def resource_evidence(resource) -> Evidence:
    """云资源配置证据：只写资源元数据摘要与内容哈希。"""
    payload = json.dumps(
        resource.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    ports = ",".join(str(port) for port in resource.open_ports) or "无"
    summary = _clip(
        f"资源={resource.provider}/{resource.account_id or '-'}/{resource.resource_id}；"
        f"类型={resource.resource_type}；名称={resource.name or '未知'}；"
        f"区域={resource.region or '未知'}；公网={'是' if resource.public else '否'}；"
        f"加密={resource.encryption or '未知'}；端口={ports}；"
        f"观测来源={resource.source}；观测时间={resource.observed_at}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=CLOUD_SOURCE, kind="cloud_resource",
            input_hash=_sha256_text(payload),
        ),
        source=CLOUD_SOURCE,
        kind="cloud_resource",
        tool="cloud",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp=resource.observed_at,
        verification_status="UNKNOWN",
    )


def rule_evidence(finding, *, rule_version: str, timestamp: str) -> Evidence:
    """规则命中证据：规则 ID、依据与规则指纹；不含原始文件行。"""
    payload = json.dumps(
        [finding.resource_key, finding.rule_id, finding.evidence],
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
            source="detect", kind="cloud_rule_hit",
            input_hash=_sha256_text(payload),
        ),
        source="detect",
        kind="cloud_rule_hit",
        tool="cloud-rules",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        rule_version=rule_version,
        timestamp=timestamp,
        verification_status="UNKNOWN",
    )


def cloud_finding(finding, *, asset: Asset, evidence_ids: tuple[str, ...],
                  timestamp: str) -> Finding:
    """规则命中 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。"""
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=CLOUD_SOURCE,
            category=finding.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=CLOUD_SOURCE,
        category=finding.category,
        cve="",
        severity=finding.severity,
        evidence=evidence_ids,
        confidence=CLOUD_CONFIDENCE,
        timestamp=timestamp,
        verification_status="UNCONFIRMED",
    )


def cloud_plan(finding, *, finding_id: str, target: str) -> Plan:
    """干跑工单建议：只登记人工复核，不生成命令、不执行。"""
    plan_id = "plan-" + hashlib.sha256(
        json.dumps(
            [finding_id, finding.rule_id, target],
            ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]
    return Plan(
        plan_id=plan_id,
        finding_id=finding_id,
        actions=(
            PlanAction(
                action="create_ticket",
                target=target,
                risk="low",
                command_text="",
                rollback="",
                requires_approval=True,
            ),
        ),
        approval_level="L1",
    )


def cloud_contracts(finding, *, rule_version: str, resource=None,
                    asset: Optional[Asset] = None,
                    observation_ev: Optional[Evidence] = None) -> dict:
    """单条云配置规则发现 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    asset = asset or resource_asset(resource)
    observation_ev = observation_ev or resource_evidence(resource)
    timestamp = resource.observed_at
    rule_ev = rule_evidence(finding, rule_version=rule_version,
                            timestamp=timestamp)
    evidence_ids = (observation_ev.evidence_id, rule_ev.evidence_id)
    contract_finding = cloud_finding(
        finding, asset=asset, evidence_ids=evidence_ids, timestamp=timestamp)
    plan = cloud_plan(finding, finding_id=contract_finding.finding_id,
                      target=resource.resource_id)
    verdict = Verdict(
        verdict="attack",
        confidence=CLOUD_CONFIDENCE,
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
    "CLOUD_CONFIDENCE",
    "CLOUD_SOURCE",
    "cloud_contracts",
    "cloud_finding",
    "cloud_plan",
    "resource_asset",
    "resource_evidence",
    "rule_evidence",
]
