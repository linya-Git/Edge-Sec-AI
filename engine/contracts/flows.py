"""网络流规则发现 → V1.0 契约对象的映射层。

口径：
- 单流发现的资产是目的主机（按 IP 内容派生）；聚合发现（端口探测）的资产是源主机；
- 证据分两条：流记录证据（元数据摘要 + 内容哈希）与规则命中证据（规则 ID、
  依据、规则指纹），聚合发现用聚合证据（源地址 + 不同目的端口集合哈希）；
- Finding 固定 `UNCONFIRMED`：离线流快照规则命中不等于攻击成立；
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

FLOW_SOURCE = "flow"
FLOW_CONFIDENCE = "low"


def _asset_for(ip: str) -> Asset:
    identifiers = (ip,)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(identifiers, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="host",
        name=ip,
        identifiers=identifiers,
    )


def flow_asset(flow) -> Asset:
    """单流发现：资产为目的主机（按 IP 内容派生）。"""
    return _asset_for(flow.dst_ip)


def aggregate_asset(src_ip: str) -> Asset:
    """聚合发现：资产为源主机（按 IP 内容派生）。"""
    return _asset_for(src_ip)


def flow_evidence(flow) -> Evidence:
    """流记录证据：只写流元数据摘要与内容哈希。"""
    payload = json.dumps(
        flow.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    summary = _clip(
        f"源={flow.src_ip}:{flow.src_port}；目的={flow.dst_ip}:{flow.dst_port}；"
        f"协议={flow.protocol}；字节={flow.bytes}；包={flow.packets}；"
        f"时长={flow.duration_ms}ms；观测来源={flow.source}；"
        f"观测时间={flow.observed_at}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=FLOW_SOURCE, kind="flow_record",
            input_hash=_sha256_text(payload),
        ),
        source=FLOW_SOURCE,
        kind="flow_record",
        tool="flow",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp=flow.observed_at,
        verification_status="UNKNOWN",
    )


def aggregate_evidence(src_ip: str, ports) -> Evidence:
    """聚合证据：源地址与不同目的端口集合，只写元数据摘要。"""
    ordered = sorted(set(ports))
    payload = json.dumps(
        [src_ip, ordered], ensure_ascii=False, separators=(",", ":"),
    )
    summary = _clip(
        f"源={src_ip}；不同目的端口={len(ordered)} 个；"
        f"端口={','.join(map(str, ordered))}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=FLOW_SOURCE, kind="flow_aggregate",
            input_hash=_sha256_text(payload),
        ),
        source=FLOW_SOURCE,
        kind="flow_aggregate",
        tool="flow",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        verification_status="UNKNOWN",
    )


def rule_evidence(finding, *, rule_version: str, timestamp: str) -> Evidence:
    """规则命中证据：规则 ID、依据与规则指纹；不含原始快照行。"""
    seed = finding.flow_id or f"src:{finding.src_ip}"
    payload = json.dumps(
        [seed, finding.rule_id, finding.evidence],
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
            source="detect", kind="flow_rule_hit",
            input_hash=_sha256_text(payload),
        ),
        source="detect",
        kind="flow_rule_hit",
        tool="flow-rules",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        rule_version=rule_version,
        timestamp=timestamp,
        verification_status="UNKNOWN",
    )


def flow_finding(finding, *, asset: Asset, evidence_ids: tuple[str, ...],
                 timestamp: str) -> Finding:
    """规则命中 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。"""
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=FLOW_SOURCE,
            category=finding.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=FLOW_SOURCE,
        category=finding.category,
        cve="",
        severity=finding.severity,
        evidence=evidence_ids,
        confidence=FLOW_CONFIDENCE,
        timestamp=timestamp,
        verification_status="UNCONFIRMED",
    )


def flow_plan(finding, *, finding_id: str, target: str) -> Plan:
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


def flow_contracts(finding, *, rule_version: str, flow=None,
                   src_ports=(), asset: Optional[Asset] = None,
                   observation_ev: Optional[Evidence] = None) -> dict:
    """单条流规则发现 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    if flow is not None:
        asset = asset or flow_asset(flow)
        observation_ev = observation_ev or flow_evidence(flow)
        timestamp = flow.observed_at
        target = flow.dst_ip
    else:
        asset = asset or aggregate_asset(finding.src_ip)
        observation_ev = observation_ev or aggregate_evidence(
            finding.src_ip, src_ports)
        timestamp = ""
        target = finding.src_ip
    rule_ev = rule_evidence(finding, rule_version=rule_version,
                            timestamp=timestamp)
    evidence_ids = (observation_ev.evidence_id, rule_ev.evidence_id)
    contract_finding = flow_finding(
        finding, asset=asset, evidence_ids=evidence_ids, timestamp=timestamp)
    plan = flow_plan(finding, finding_id=contract_finding.finding_id,
                     target=target)
    verdict = Verdict(
        verdict="attack",
        confidence=FLOW_CONFIDENCE,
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
    "FLOW_CONFIDENCE",
    "FLOW_SOURCE",
    "aggregate_asset",
    "aggregate_evidence",
    "flow_asset",
    "flow_contracts",
    "flow_evidence",
    "flow_finding",
    "flow_plan",
    "rule_evidence",
]
