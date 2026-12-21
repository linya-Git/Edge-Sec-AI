"""依赖清单规则发现 → V1.0 契约对象的映射层。

口径：
- 资产是依赖清单文件（按相对路径内容派生，同一相对路径跨运行稳定）；
- 证据分两条：清单观测证据（元数据摘要 + 内容哈希）与规则命中证据（规则 ID、
  依据、规则指纹），都不含清单原文行；
- 通告匹配证据单独一条（通告 ID、生态/包/锁定版本、受影响区间、通告来源与
  观测时间、修复版本），不含清单原文行；
- Finding 固定 `UNCONFIRMED`：配置卫生规则命中或离线通告版本区间匹配都不等于
  漏洞成立（版本字符串不等于漏洞存在）；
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

DEPS_SOURCE = "deps"
DEPS_CONFIDENCE = "low"


def manifest_asset(source: str) -> Asset:
    """依赖清单资产：按清单相对路径派生。"""
    identifiers = (source,)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(list(identifiers), ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="manifest",
        name=source,
        identifiers=identifiers,
    )


def manifest_evidence(entries, source: str) -> Evidence:
    """清单观测证据：只写依赖元数据摘要与内容哈希（不含清单原文行）。"""
    items = [entry.to_dict() for entry in entries]
    payload = json.dumps(
        {"source": source, "entries": items},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    packages = [entry for entry in entries if entry.kind == "package"]
    sources = [entry for entry in entries if entry.kind == "index"]
    ecosystems = ",".join(sorted({entry.ecosystem for entry in packages})) or "无"
    names = ",".join(entry.name for entry in packages[:20]) or "无"
    if len(packages) > 20:
        names += f" 等 {len(packages)} 个"
    summary = _clip(
        f"清单={source}；依赖数={len(packages)}；生态={ecosystems}；"
        f"依赖={names}；明文依赖源={len(sources)}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=DEPS_SOURCE, kind="dependency_manifest",
            input_hash=_sha256_text(payload),
        ),
        source=DEPS_SOURCE,
        kind="dependency_manifest",
        tool="deps",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp="",
        verification_status="UNKNOWN",
    )


def rule_evidence(finding, *, rule_version: str, timestamp: str = "") -> Evidence:
    """规则命中证据：规则 ID、依据与规则指纹；不含清单原文行。"""
    payload = json.dumps(
        [finding.source, finding.ecosystem, finding.name,
         finding.rule_id, finding.evidence],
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
            source="detect", kind="dependency_rule_hit",
            input_hash=_sha256_text(payload),
        ),
        source="detect",
        kind="dependency_rule_hit",
        tool="deps-rules",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        rule_version=rule_version,
        timestamp=timestamp,
        verification_status="UNKNOWN",
    )


def advisory_evidence(match, *, timestamp: str = "") -> Evidence:
    """离线通告匹配证据：通告 ID、锁定版本、区间、来源与观测时间；不含清单原文。"""
    payload = json.dumps(
        [match.source, match.ecosystem, match.name, match.version,
         match.advisory_id, match.affected, match.advisory_source,
         match.observed_at, match.fixed_version],
        ensure_ascii=False, separators=(",", ":"),
    )
    summary = _clip(
        f"通告 {match.advisory_id} 命中 {match.ecosystem}/{match.name} "
        f"{match.version}；受影响区间={match.affected}；"
        f"通告来源={match.advisory_source}；观测时间={match.observed_at}；"
        f"修复版本={match.fixed_version or '未给出'}；依据={match.evidence}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source="advisories", kind="dependency_advisory_match",
            input_hash=_sha256_text(payload),
        ),
        source="advisories",
        kind="dependency_advisory_match",
        tool="advisories",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp=timestamp,
        verification_status="UNKNOWN",
    )


def advisory_finding(match, *, asset: Asset, evidence_ids: tuple[str, ...],
                     timestamp: str = "") -> Finding:
    """通告匹配 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。

    `cve` 留空：通告 ID 不一定是经过核验的 CVE 编号，证据摘要里引用通告 ID。
    """
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=DEPS_SOURCE,
            category=match.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=DEPS_SOURCE,
        category=match.category,
        cve="",
        severity=match.severity,
        evidence=evidence_ids,
        confidence=DEPS_CONFIDENCE,
        timestamp=timestamp,
        verification_status="UNCONFIRMED",
    )


def advisory_deps_contracts(match, *, source_entries=(),
                            asset: Optional[Asset] = None,
                            observation_ev: Optional[Evidence] = None) -> dict:
    """单条离线通告匹配 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    asset = asset or manifest_asset(match.source)
    observation_ev = observation_ev or manifest_evidence(
        source_entries, match.source)
    advisory_ev = advisory_evidence(match)
    evidence_ids = (observation_ev.evidence_id, advisory_ev.evidence_id)
    contract_finding = advisory_finding(
        match, asset=asset, evidence_ids=evidence_ids)
    plan = deps_plan(match, finding_id=contract_finding.finding_id,
                     target=match.source)
    verdict = Verdict(
        verdict="attack",
        confidence=DEPS_CONFIDENCE,
        category=match.category,
        reason=_clip(f"{match.reason}（离线版本区间匹配，非漏洞确认）"),
    )
    return {
        "asset": asset.to_dict(),
        "evidence": [observation_ev.to_dict(), advisory_ev.to_dict()],
        "verdict": verdict.to_dict(),
        "finding": contract_finding.to_dict(),
        "plan": plan.to_dict(),
    }


def deps_finding(finding, *, asset: Asset, evidence_ids: tuple[str, ...],
                 timestamp: str = "") -> Finding:
    """规则命中 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。"""
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=DEPS_SOURCE,
            category=finding.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=DEPS_SOURCE,
        category=finding.category,
        cve="",
        severity=finding.severity,
        evidence=evidence_ids,
        confidence=DEPS_CONFIDENCE,
        timestamp=timestamp,
        verification_status="UNCONFIRMED",
    )


def deps_plan(finding, *, finding_id: str, target: str) -> Plan:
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


def deps_contracts(finding, *, rule_version: str, source_entries=(),
                   asset: Optional[Asset] = None,
                   observation_ev: Optional[Evidence] = None) -> dict:
    """单条依赖清单规则发现 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    asset = asset or manifest_asset(finding.source)
    observation_ev = observation_ev or manifest_evidence(
        source_entries, finding.source)
    rule_ev = rule_evidence(finding, rule_version=rule_version)
    evidence_ids = (observation_ev.evidence_id, rule_ev.evidence_id)
    contract_finding = deps_finding(
        finding, asset=asset, evidence_ids=evidence_ids)
    plan = deps_plan(finding, finding_id=contract_finding.finding_id,
                     target=finding.source)
    verdict = Verdict(
        verdict="attack",
        confidence=DEPS_CONFIDENCE,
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
    "DEPS_CONFIDENCE",
    "advisory_deps_contracts",
    "advisory_evidence",
    "advisory_finding",
    "DEPS_SOURCE",
    "deps_contracts",
    "deps_finding",
    "deps_plan",
    "manifest_asset",
    "manifest_evidence",
    "rule_evidence",
]
