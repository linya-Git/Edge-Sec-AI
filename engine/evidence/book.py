"""证据层：校验证据 ID 与内容一致，并按证据聚合出结论的验证状态。

原则「证据优先于结论」：
- evidence_id 由来源/类型/工具/版本/输入哈希派生，ID 与内容对不上即拒绝；
- 一条 Finding 的验证状态由它引用的证据聚合得出，finding 自己的声明与之不符时列入不一致；
- 只读、确定性，不采集、不执行。
"""
from __future__ import annotations

from dataclasses import dataclass

from engine.contracts import Evidence, Finding, make_evidence_id

PRECEDENCE = ("CONFIRMED", "LIKELY", "UNCONFIRMED", "NOT_AFFECTED", "UNKNOWN")


def aggregate_status(statuses) -> str:
    """按证据验证状态聚合：CONFIRMED > LIKELY > UNCONFIRMED > NOT_AFFECTED > UNKNOWN。"""
    values = list(statuses)
    if not values:
        return "UNKNOWN"
    for status in ("CONFIRMED", "LIKELY", "UNCONFIRMED"):
        if status in values:
            return status
    if "NOT_AFFECTED" in values:
        return "NOT_AFFECTED"
    return "UNKNOWN"


@dataclass(frozen=True)
class FindingEvidenceView:
    finding_id: str
    evidence_ids: tuple[str, ...]
    status: str
    missing: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvidenceBook:
    evidences: tuple[Evidence, ...]
    views: tuple[FindingEvidenceView, ...]
    inconsistencies: tuple[str, ...] = ()

    def evidence_index(self) -> dict[str, Evidence]:
        return {item.evidence_id: item for item in self.evidences}

    def view_for(self, finding_id: str) -> FindingEvidenceView | None:
        for view in self.views:
            if view.finding_id == finding_id:
                return view
        return None


def _index_evidence(evidences):
    index: dict[str, Evidence] = {}
    for evidence in evidences:
        expected = make_evidence_id(
            source=evidence.source,
            kind=evidence.kind,
            tool=evidence.tool,
            tool_version=evidence.tool_version,
            input_hash=evidence.input_hash,
        )
        if evidence.evidence_id != expected:
            raise ValueError(
                f"证据 ID 与内容不一致：{evidence.evidence_id}（应为 {expected}）"
            )
        existing = index.get(evidence.evidence_id)
        if existing is not None:
            if existing != evidence:
                raise ValueError(f"证据 ID 冲突：{evidence.evidence_id} 对应多个不同对象")
            continue
        index[evidence.evidence_id] = evidence
    return index


def build_evidence_book(*, evidences=(), findings=()) -> EvidenceBook:
    evidences = tuple(evidences)
    findings = tuple(findings)
    for item in evidences:
        if not isinstance(item, Evidence):
            raise ValueError("evidences 只能包含 Evidence")
    for item in findings:
        if not isinstance(item, Finding):
            raise ValueError("findings 只能包含 Finding")

    index = _index_evidence(evidences)
    check_refs = bool(index)

    views: list[FindingEvidenceView] = []
    inconsistencies: list[str] = []
    for finding in findings:
        missing = tuple(
            evidence_id for evidence_id in finding.evidence if evidence_id not in index
        )
        if check_refs and missing:
            raise ValueError(
                f"Finding {finding.finding_id} 指向不存在的证据：{', '.join(missing)}"
            )
        statuses = [
            index[evidence_id].verification_status
            for evidence_id in finding.evidence
            if evidence_id in index
        ]
        derived = aggregate_status(statuses)
        views.append(
            FindingEvidenceView(
                finding_id=finding.finding_id,
                evidence_ids=tuple(finding.evidence),
                status=derived,
                missing=missing,
            )
        )
        claimed = finding.verification_status
        if claimed not in ("", "UNKNOWN") and derived != "UNKNOWN" and claimed != derived:
            inconsistencies.append(
                f"Finding {finding.finding_id} 声明 {claimed}，但证据聚合为 {derived}"
            )
    return EvidenceBook(
        evidences=tuple(index.values()),
        views=tuple(views),
        inconsistencies=tuple(inconsistencies),
    )
