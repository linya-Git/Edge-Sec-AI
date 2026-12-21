"""人工评审记录汇总与报告叠加（只读、元数据；不改检测结论）。

口径：
- 评审记录只登记人工决定（映射评审/发现评审），不回写、不覆盖检测
  `verification_status`，也不触发处置；
- 可选与一份报告 dict 叠加，算评审覆盖与合规控制项批准状态；
- 输出不含原文，Markdown 渲染对动态文本转义。
"""
from __future__ import annotations

from engine.connectors.reviews import FINDING_DECISIONS, MAPPING_DECISIONS


def _md(value) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _report_finding_ids(report: dict) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()

    def add(row: dict) -> None:
        fid = row.get("finding_id") if isinstance(row, dict) else None
        if isinstance(fid, str) and fid and fid not in seen:
            seen.add(fid)
            ids.append(fid)

    for row in report.get("findings") or []:
        add(row)
    for row in report.get("advisory_matches") or []:
        add(row)
    for domain in report.get("domains") or []:
        if not isinstance(domain, dict):
            continue
        for row in domain.get("rows") or []:
            add(row)
    return ids


def _report_control_ids(report: dict) -> list[str]:
    controls = (report.get("compliance") or {}).get("controls") or {}
    ids: list[str] = []
    for key in controls:
        control_id = str(key).split(" ", 1)[0]
        if control_id and control_id not in ids:
            ids.append(control_id)
    return sorted(ids)


def build_review_summary(records, report: dict | None = None) -> dict:
    """汇总评审记录；给定报告时叠加评审覆盖与控制项批准状态。"""
    ordered = sorted(tuple(records), key=lambda r: (r.kind, r.key))
    mapping = [r for r in ordered if r.kind == "mapping_review"]
    findings = [r for r in ordered if r.kind == "finding_review"]
    by_decision: dict[str, int] = {}
    for record in ordered:
        by_decision[record.decision] = by_decision.get(record.decision, 0) + 1
    summary = {
        "records": len(ordered),
        "mapping_reviews": len(mapping),
        "finding_reviews": len(findings),
        "by_decision": dict(sorted(by_decision.items())),
    }
    result = {
        "schema_version": "1.0",
        "note": "评审记录只登记人工决定，不改写检测结论的 verification_status，也不触发处置。",
        "summary": summary,
        "mapping_reviews": [r.to_dict() for r in mapping],
        "finding_reviews": [r.to_dict() for r in findings],
    }
    if report is not None:
        known_ids = _report_finding_ids(report)
        known = set(known_ids)
        review_by_id = {r.finding_id: r for r in findings}
        reviewed = [fid for fid in known_ids if fid in review_by_id]
        unreviewed = [fid for fid in known_ids if fid not in review_by_id]
        unknown = sorted(fid for fid in review_by_id if fid not in known)
        decisions: dict[str, int] = {}
        for fid in reviewed:
            decision = review_by_id[fid].decision
            decisions[decision] = decisions.get(decision, 0) + 1
        controls = _report_control_ids(report)
        approved_controls = {
            r.control_id for r in mapping if r.decision == "approved"
        }
        approved = [cid for cid in controls if cid in approved_controls]
        unapproved = [cid for cid in controls if cid not in approved_controls]
        result["review_coverage"] = {
            "findings_total": len(known_ids),
            "reviewed": len(reviewed),
            "unreviewed": len(unreviewed),
            "finding_decisions": dict(sorted(decisions.items())),
            "unknown_finding_ids": unknown,
            "compliance_controls": {
                "total": len(controls),
                "approved": approved,
                "unapproved": unapproved,
            },
        }
    return result


def render_review_markdown(summary: dict) -> str:
    """把评审汇总 dict 渲染成 Markdown（只含元数据，动态文本转义）。"""
    stats = summary.get("summary") or {}
    decisions = "、".join(
        f"{key}×{value}" for key, value in (stats.get("by_decision") or {}).items()
    ) or "—"
    lines = [
        "# Sec-AI 人工评审记录汇总",
        "",
        f"> {_md(summary.get('note'))}",
        "",
        "## 汇总",
        "",
        f"- 评审记录：{_md(stats.get('records', 0))} 条",
        f"- 映射评审：{_md(stats.get('mapping_reviews', 0))} 条",
        f"- 发现评审：{_md(stats.get('finding_reviews', 0))} 条",
        f"- 决定分布：{_md(decisions)}",
        "",
    ]
    coverage = summary.get("review_coverage")
    if coverage:
        controls = coverage.get("compliance_controls") or {}
        lines.extend([
            "## 评审覆盖",
            "",
            f"- 发现总数：{_md(coverage.get('findings_total', 0))} 条",
            f"- 已评审：{_md(coverage.get('reviewed', 0))} 条",
            f"- 未评审：{_md(coverage.get('unreviewed', 0))} 条",
            f"- 发现决定：{_md('、'.join(f'{k}×{v}' for k, v in (coverage.get('finding_decisions') or {}).items()) or '—')}",
            f"- 合规控制项：已批准 {_md(len(controls.get('approved') or []))}/"
            f"{_md(controls.get('total', 0))}",
            "",
        ])
        unknown = coverage.get("unknown_finding_ids") or []
        if unknown:
            lines.append(f"- 未知发现 ID：{_md('、'.join(unknown))}")
            lines.append("")
    lines.append("## 记录")
    lines.append("")
    records = list(summary.get("mapping_reviews") or []) + list(
        summary.get("finding_reviews") or [])
    if not records:
        lines.append("- 无记录")
    for record in records:
        target = record.get("control_id") if record.get("kind") == "mapping_review" \
            else record.get("finding_id")
        note = f"（{record.get('note')}）" if record.get("note") else ""
        lines.append(
            f"- {_md(record.get('kind'))} · {_md(target)} · "
            f"{_md(record.get('decision'))} · {_md(record.get('reviewer'))} · "
            f"{_md(record.get('reviewed_at'))}{_md(note)}"
        )
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "FINDING_DECISIONS",
    "MAPPING_DECISIONS",
    "build_review_summary",
    "render_review_markdown",
]
