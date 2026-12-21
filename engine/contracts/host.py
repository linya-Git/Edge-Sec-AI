"""主机快照规则发现 → V1.0 契约对象的映射层。

口径：
- 资产是主机（按 hostname 内容派生，同一主机跨快照稳定）；
- 证据分两条：主机快照证据（元数据摘要 + 内容哈希）与规则命中证据（规则 ID、
  依据、规则指纹），都不含原始文件行；
- Finding 固定 `UNCONFIRMED`：离线快照规则命中不等于风险成立；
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

HOST_SOURCE = "host"
HOST_CONFIDENCE = "low"


def host_asset(snapshot) -> Asset:
    """主机资产：按 hostname 内容派生。"""
    identifiers = (snapshot.hostname,)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(list(identifiers), ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="host",
        name=snapshot.hostname,
        identifiers=identifiers,
    )


def snapshot_evidence(snapshot) -> Evidence:
    """主机快照证据：只写元数据摘要与内容哈希。"""
    payload = json.dumps(
        snapshot.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    listening = ",".join(
        f"{port}/{proto}@{bind}" for port, proto, bind in snapshot.listening
    ) or "无"
    services = ",".join(
        f"{name}({state})" for name, state in snapshot.services
    ) or "无"
    summary = _clip(
        f"主机={snapshot.hostname}；系统={snapshot.os or '未知'}；"
        f"内核={snapshot.kernel or '未知'}；架构={snapshot.arch or '未知'}；"
        f"监听={listening}；服务={services}；软件包数={len(snapshot.packages)}；"
        f"观测来源={snapshot.source}；观测时间={snapshot.observed_at}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=HOST_SOURCE, kind="host_snapshot",
            input_hash=_sha256_text(payload),
        ),
        source=HOST_SOURCE,
        kind="host_snapshot",
        tool="host",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp=snapshot.observed_at,
        verification_status="UNKNOWN",
    )


def rule_evidence(finding, *, rule_version: str, timestamp: str) -> Evidence:
    """规则命中证据：规则 ID、依据与规则指纹；不含原始文件行。"""
    payload = json.dumps(
        [finding.host_key, finding.rule_id, finding.evidence],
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
            source="detect", kind="host_rule_hit",
            input_hash=_sha256_text(payload),
        ),
        source="detect",
        kind="host_rule_hit",
        tool="host-rules",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        rule_version=rule_version,
        timestamp=timestamp,
        verification_status="UNKNOWN",
    )


def host_finding(finding, *, asset: Asset, evidence_ids: tuple[str, ...],
                 timestamp: str) -> Finding:
    """规则命中 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。"""
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=HOST_SOURCE,
            category=finding.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=HOST_SOURCE,
        category=finding.category,
        cve="",
        severity=finding.severity,
        evidence=evidence_ids,
        confidence=HOST_CONFIDENCE,
        timestamp=timestamp,
        verification_status="UNCONFIRMED",
    )


def host_plan(finding, *, finding_id: str, target: str) -> Plan:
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


def host_contracts(finding, *, rule_version: str, snapshot=None,
                   asset: Optional[Asset] = None,
                   observation_ev: Optional[Evidence] = None) -> dict:
    """单条主机快照规则发现 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    asset = asset or host_asset(snapshot)
    observation_ev = observation_ev or snapshot_evidence(snapshot)
    timestamp = snapshot.observed_at
    rule_ev = rule_evidence(finding, rule_version=rule_version,
                            timestamp=timestamp)
    evidence_ids = (observation_ev.evidence_id, rule_ev.evidence_id)
    contract_finding = host_finding(
        finding, asset=asset, evidence_ids=evidence_ids, timestamp=timestamp)
    plan = host_plan(finding, finding_id=contract_finding.finding_id,
                     target=snapshot.hostname)
    verdict = Verdict(
        verdict="attack",
        confidence=HOST_CONFIDENCE,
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
    "HOST_CONFIDENCE",
    "HOST_SOURCE",
    "host_asset",
    "host_contracts",
    "host_finding",
    "host_plan",
    "rule_evidence",
    "snapshot_evidence",
]
