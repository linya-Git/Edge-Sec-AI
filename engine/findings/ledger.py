"""V1.0 findings 账本：把 Asset/Evidence/Finding/Verdict 收成可校验、可关联的整体。

只做确定性校验与分组，不做检测、不调模型、不执行：
- 引用完整性：finding 指向的 asset / evidence 必须存在；verdict 必须挂到存在的 finding；
- 去重：相同 ID 且内容一致的对象合并，内容冲突则报错（同一 ID 不能对应两种事实）；
- 跨源关联：同一资产同一漏洞（CVE，否则按类别）来自多个来源时归为一组；
- 证据优先：CONFIRMED 的结论必须至少有一条 CONFIRMED 证据支撑，否则列入不一致清单。
"""
from __future__ import annotations

from dataclasses import dataclass

from engine.contracts import Asset, Evidence, Finding, Verdict


@dataclass(frozen=True)
class SourceGroup:
    """同一资产同一问题、来自多个来源的关联组。"""

    asset_id: str
    kind: str  # "cve" 或 "category"
    value: str
    sources: tuple[str, ...]
    finding_ids: tuple[str, ...]


def _index_unique(items, id_attr: str, label: str) -> dict:
    index: dict[str, object] = {}
    for item in items:
        key = getattr(item, id_attr)
        if key in index:
            if index[key] != item:
                raise ValueError(f"{label} ID 冲突：{key} 对应多个不同对象")
            continue
        index[key] = item
    return index


@dataclass(frozen=True)
class FindingLedger:
    assets: tuple[Asset, ...]
    evidences: tuple[Evidence, ...]
    findings: tuple[Finding, ...]
    verdicts: tuple[Verdict, ...]
    inconsistencies: tuple[str, ...] = ()

    def evidence_index(self) -> dict[str, Evidence]:
        return {item.evidence_id: item for item in self.evidences}

    def verdict_for(self, finding_id: str) -> Verdict | None:
        for verdict in self.verdicts:
            if verdict.finding_id == finding_id:
                return verdict
        return None

    def by_asset(self, asset_id: str) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.asset_id == asset_id)

    def multi_source_groups(self) -> tuple[SourceGroup, ...]:
        buckets: dict[tuple[str, str, str], list[Finding]] = {}
        for finding in self.findings:
            if finding.cve:
                key = (finding.asset_id, "cve", finding.cve)
            else:
                key = (finding.asset_id, "category", finding.category)
            buckets.setdefault(key, []).append(finding)
        groups: list[SourceGroup] = []
        for (asset_id, kind, value), items in buckets.items():
            sources = tuple(sorted({f.source for f in items}))
            if len(sources) < 2:
                continue
            groups.append(
                SourceGroup(
                    asset_id=asset_id,
                    kind=kind,
                    value=value,
                    sources=sources,
                    finding_ids=tuple(f.finding_id for f in items),
                )
            )
        return tuple(groups)


def _check_integrity(assets, evidences, findings, verdicts):
    asset_index = _index_unique(assets, "asset_id", "Asset")
    evidence_index = _index_unique(evidences, "evidence_id", "Evidence")
    finding_index = _index_unique(findings, "finding_id", "Finding")
    verdict_index = _index_unique(verdicts, "finding_id", "Verdict")

    for finding in finding_index.values():
        if asset_index and finding.asset_id not in asset_index:
            raise ValueError(f"Finding {finding.finding_id} 指向不存在的资产：{finding.asset_id}")
        for evidence_id in finding.evidence:
            if evidence_index and evidence_id not in evidence_index:
                raise ValueError(
                    f"Finding {finding.finding_id} 指向不存在的证据：{evidence_id}"
                )
    for finding_id in verdict_index:
        if finding_id not in finding_index:
            raise ValueError(f"Verdict 指向不存在的 Finding：{finding_id}")
    return asset_index, evidence_index, finding_index, verdict_index


def _collect_inconsistencies(evidence_index, finding_index, verdict_index):
    if not evidence_index:
        return ()
    messages: list[str] = []
    for finding in finding_index.values():
        verdict = verdict_index.get(finding.finding_id)
        claimed = finding.verification_status == "CONFIRMED" or (
            verdict is not None and verdict.verification_status == "CONFIRMED"
        )
        if not claimed:
            continue
        statuses = [
            evidence_index[eid].verification_status
            for eid in finding.evidence
            if eid in evidence_index
        ]
        if "CONFIRMED" not in statuses:
            messages.append(
                f"Finding {finding.finding_id} 标为 CONFIRMED，但没有 CONFIRMED 证据支撑"
            )
    return tuple(messages)


def build_ledger(*, assets=(), evidences=(), findings=(), verdicts=()) -> FindingLedger:
    assets = tuple(assets)
    evidences = tuple(evidences)
    findings = tuple(findings)
    verdicts = tuple(verdicts)
    for item in assets:
        if not isinstance(item, Asset):
            raise ValueError("assets 只能包含 Asset")
    for item in evidences:
        if not isinstance(item, Evidence):
            raise ValueError("evidences 只能包含 Evidence")
    for item in findings:
        if not isinstance(item, Finding):
            raise ValueError("findings 只能包含 Finding")
    for item in verdicts:
        if not isinstance(item, Verdict):
            raise ValueError("verdicts 只能包含 Verdict")

    asset_index, evidence_index, finding_index, verdict_index = _check_integrity(
        assets, evidences, findings, verdicts
    )
    inconsistencies = _collect_inconsistencies(
        evidence_index, finding_index, verdict_index
    )
    return FindingLedger(
        assets=tuple(asset_index.values()),
        evidences=tuple(evidence_index.values()),
        findings=tuple(finding_index.values()),
        verdicts=tuple(verdict_index.values()),
        inconsistencies=inconsistencies,
    )
