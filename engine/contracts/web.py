"""Web 访问日志规则发现 → V1.0 契约对象的映射层。

口径：
- 单条记录发现的资产是 Web 主机（按 host 内容派生，缺省为 web）；聚合发现
  （同一源地址扫描）的资产是源主机；
- 证据分两条：访问记录证据（元数据摘要 + 内容哈希）与规则命中证据（规则 ID、
  依据、规则指纹），聚合发现用聚合证据（源地址 + 不同 404 路径集合哈希）；
- Finding 固定 `UNCONFIRMED`：离线访问日志规则命中不等于攻击成立；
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

WEB_SOURCE = "web"
WEB_CONFIDENCE = "low"


def web_asset(record) -> Asset:
    """单条记录发现：资产为 Web 主机（按 host 内容派生）。"""
    host = record.host or "web"
    identifiers = (host,)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            f"web_host|{json.dumps(list(identifiers), ensure_ascii=False)}"
            .encode("utf-8")
        ).hexdigest()[:16],
        kind="web_host",
        name=host,
        identifiers=identifiers,
    )


def aggregate_asset(src_ip: str) -> Asset:
    """聚合发现：资产为源主机（按 IP 内容派生）。"""
    identifiers = (src_ip,)
    return Asset(
        asset_id="asset-" + hashlib.sha256(
            json.dumps(identifiers, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        kind="host",
        name=src_ip,
        identifiers=identifiers,
    )


def access_evidence(record) -> Evidence:
    """访问记录证据：只写访问元数据摘要与内容哈希。"""
    payload = json.dumps(
        record.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    summary = _clip(
        f"源={record.src_ip}；方法={record.method}；主机={record.host or '-'}；"
        f"路径={record.path[:120]}；状态={record.status}；字节={record.resp_bytes}；"
        f"User-Agent={record.user_agent[:80] or '-'}；观测来源={record.source}；"
        f"观测时间={record.observed_at}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=WEB_SOURCE, kind="web_access",
            input_hash=_sha256_text(payload),
        ),
        source=WEB_SOURCE,
        kind="web_access",
        tool="web",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        timestamp=record.observed_at,
        verification_status="UNKNOWN",
    )


def aggregate_evidence(src_ip: str, paths) -> Evidence:
    """聚合证据：源地址与不同 404 路径集合，只写元数据摘要。"""
    ordered = sorted(set(paths))
    payload = json.dumps(
        [src_ip, ordered], ensure_ascii=False, separators=(",", ":"),
    )
    sample = ordered[0][:120] if ordered else "-"
    summary = _clip(
        f"源={src_ip}；不同 404 路径={len(ordered)} 个；示例路径={sample}",
        PREVIEW_LIMIT,
    )
    return Evidence(
        evidence_id=make_evidence_id(
            source=WEB_SOURCE, kind="web_aggregate",
            input_hash=_sha256_text(payload),
        ),
        source=WEB_SOURCE,
        kind="web_aggregate",
        tool="web",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        verification_status="UNKNOWN",
    )


def rule_evidence(finding, *, rule_version: str, timestamp: str) -> Evidence:
    """规则命中证据：规则 ID、依据与规则指纹；不含原始快照行。"""
    seed = finding.access_id or f"src:{finding.src_ip}"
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
            source="detect", kind="web_rule_hit",
            input_hash=_sha256_text(payload),
        ),
        source="detect",
        kind="web_rule_hit",
        tool="web-rules",
        tool_version=SCHEMA_VERSION,
        input_hash=_sha256_text(payload),
        summary=summary,
        rule_version=rule_version,
        timestamp=timestamp,
        verification_status="UNKNOWN",
    )


def web_finding(finding, *, asset: Asset, evidence_ids: tuple[str, ...],
                timestamp: str) -> Finding:
    """规则命中 → Finding 契约；必须引用非空证据，固定 UNCONFIRMED。"""
    return Finding(
        finding_id=make_finding_id(
            asset_id=asset.asset_id,
            source=WEB_SOURCE,
            category=finding.category,
            evidence=evidence_ids,
        ),
        asset_id=asset.asset_id,
        source=WEB_SOURCE,
        category=finding.category,
        cve="",
        severity=finding.severity,
        evidence=evidence_ids,
        confidence=WEB_CONFIDENCE,
        timestamp=timestamp,
        verification_status="UNCONFIRMED",
    )


def web_plan(finding, *, finding_id: str, target: str) -> Plan:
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


def web_contracts(finding, *, rule_version: str, record=None,
                  src_paths=(), asset: Optional[Asset] = None,
                  observation_ev: Optional[Evidence] = None) -> dict:
    """单条 Web 访问日志规则发现 → 契约 bundle（dict，可直接 JSON 序列化）。"""
    if record is not None:
        asset = asset or web_asset(record)
        observation_ev = observation_ev or access_evidence(record)
        timestamp = record.observed_at
        target = f"{record.host or '-'}{record.path}"
    else:
        asset = asset or aggregate_asset(finding.src_ip)
        observation_ev = observation_ev or aggregate_evidence(
            finding.src_ip, src_paths)
        timestamp = ""
        target = finding.src_ip
    rule_ev = rule_evidence(finding, rule_version=rule_version,
                            timestamp=timestamp)
    evidence_ids = (observation_ev.evidence_id, rule_ev.evidence_id)
    contract_finding = web_finding(
        finding, asset=asset, evidence_ids=evidence_ids, timestamp=timestamp)
    plan = web_plan(finding, finding_id=contract_finding.finding_id,
                    target=target)
    verdict = Verdict(
        verdict="attack",
        confidence=WEB_CONFIDENCE,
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
    "WEB_CONFIDENCE",
    "WEB_SOURCE",
    "access_evidence",
    "aggregate_asset",
    "aggregate_evidence",
    "rule_evidence",
    "web_asset",
    "web_contracts",
    "web_finding",
    "web_plan",
]
