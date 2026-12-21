"""身份/账号快照规则发现 → V1.0 契约对象的映射层。

口径：
- 资产是身份域（按 domain 内容派生，同一域跨快照稳定）；
- 证据分两条：身份快照证据（元数据摘要 + 内容哈希）与规则命中证据（规则 ID、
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

IDENTITY_SOURCE = "identity"
IDENTITY_CONFIDENCE = "low"


def identity_asset(snapshot) -> Asset:
    """身份域资产：按 domain 内容派生。"""
    identifiers = (snapshot.domain,)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(list(identifiers), ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="identity_domain",
        name=snapshot.domain,
        identifiers=identifiers,
    )


def snapshot_evidence(snapshot) -> Evidence:
    """身份快照证据：只写元数据摘要与内容哈希。"""
    payload = json.dumps(
        snapshot.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    enabled = sum(1 for user in snapshot.users if user.enabled)
    without_mfa = sum(
        1 for user in snapshot.users if user.enabled and not user.mfa
    )
    policy = snapshot.policy
    summary = _clip(
        f"身份域={snapshot.domain}；IdP={snapshot.idp or '未知'}；"
        f"账号数={len(snapshot.users)}（启用 {enabled}）；"
        f"启用且未开 MFA 账号数={without_mfa}；"
        f"策略：最小口令长度={policy.min_password_length}；"
        f"锁定阈值={policy.lockout_threshold}；"
        f"MFA 要求={'是' if policy.mfa_required else '否'}；"
        f"口令最大有效期={policy.password_max_age_days} 天；"
        f"观测来源={snapshot.source}；观测时间={snapshot.observed_at}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=IDENTITY_SOURCE, kind="identity_snapshot",
            input_hash=_sha256_text(payload),
        ),
        source=IDENTITY_SOURCE,
        kind="identity_snapshot",
        tool="identity",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp=snapshot.observed_at,
        verification_status="UNKNOWN",
    )


def rule_evidence(finding, *, rule_version: str, timestamp: str) -> Evidence:
    """规则命中证据：规则 ID、依据与规则指纹；不含原始文件行。"""
    payload = json.dumps(
        [finding.identity_key, finding.rule_id, finding.evidence],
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
            source="detect", kind="identity_rule_hit",
            input_hash=_sha256_text(payload),
        ),
        source="detect",
        kind="identity_rule_hit",
        tool="identity-rules",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        rule_version=rule_version,
        timestamp=timestamp,
        verification_status="UNKNOWN",
    )


def identity_finding(finding, *, asset: Asset, evidence_ids: tuple[str, ...],
                     timestamp: str) -> Finding:
    """规则命中 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。"""
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=IDENTITY_SOURCE,
            category=finding.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=IDENTITY_SOURCE,
        category=finding.category,
        cve="",
        severity=finding.severity,
        evidence=evidence_ids,
        confidence=IDENTITY_CONFIDENCE,
        timestamp=timestamp,
        verification_status="UNCONFIRMED",
    )


def identity_plan(finding, *, finding_id: str, target: str) -> Plan:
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


def identity_contracts(finding, *, rule_version: str, snapshot=None,
                       asset: Optional[Asset] = None,
                       observation_ev: Optional[Evidence] = None) -> dict:
    """单条身份快照规则发现 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    asset = asset or identity_asset(snapshot)
    observation_ev = observation_ev or snapshot_evidence(snapshot)
    timestamp = snapshot.observed_at
    rule_ev = rule_evidence(finding, rule_version=rule_version,
                            timestamp=timestamp)
    evidence_ids = (observation_ev.evidence_id, rule_ev.evidence_id)
    contract_finding = identity_finding(
        finding, asset=asset, evidence_ids=evidence_ids, timestamp=timestamp)
    plan = identity_plan(finding, finding_id=contract_finding.finding_id,
                         target=snapshot.domain)
    verdict = Verdict(
        verdict="attack",
        confidence=IDENTITY_CONFIDENCE,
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
    "IDENTITY_CONFIDENCE",
    "IDENTITY_SOURCE",
    "identity_asset",
    "identity_contracts",
    "identity_finding",
    "identity_plan",
    "rule_evidence",
    "snapshot_evidence",
]
