"""契约层报告：把 Finding / Verdict 汇总成只读 Markdown。

只读展示，不生成补丁、不执行命令。报告里只有元数据与证据 ID，不含告警/日志
原文或患者数据；措辞统一「仅供参考，需人工复核」。
"""
from __future__ import annotations

from collections import Counter

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
VERIFICATION_ORDER = ("CONFIRMED", "LIKELY", "UNCONFIRMED", "NOT_AFFECTED", "UNKNOWN")
VERDICT_ORDER = ("attack", "benign", "unknown")
DISCLAIMER = "仅供参考，需人工复核。本报告只含元数据与证据 ID，不含告警/日志原文。"


def _as_dict(item) -> dict:
    return dict(item) if isinstance(item, dict) else item.to_dict()


def _ordered(counter: Counter, order) -> dict:
    out = {key: counter.get(key, 0) for key in order}
    for key, value in counter.items():
        if key not in out:
            out[key] = value
    return out


def summarize_findings(findings, verdicts=()) -> dict:
    """统计 Finding 与 Verdict；同时指出挂不到任何 Finding 的孤立研判。"""
    finding_items = [_as_dict(item) for item in findings]
    verdict_items = [_as_dict(item) for item in verdicts]
    finding_ids = {item.get("finding_id") for item in finding_items}

    severities = Counter(str(item.get("severity") or "unknown") for item in finding_items)
    verifications = Counter(
        str(item.get("verification_status") or "UNKNOWN") for item in finding_items
    )
    verdict_counts = Counter(str(item.get("verdict") or "unknown") for item in verdict_items)
    orphan = [
        item.get("finding_id")
        for item in verdict_items
        if item.get("finding_id") not in finding_ids
    ]
    return {
        "findings": len(finding_items),
        "verdicts": len(verdict_items),
        "by_severity": _ordered(severities, SEVERITY_ORDER),
        "by_verification": _ordered(verifications, VERIFICATION_ORDER),
        "by_verdict": _ordered(verdict_counts, VERDICT_ORDER),
        "orphan_verdicts": len(orphan),
    }


def _inline(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _verdict_by_finding(verdicts) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for item in verdicts:
        data = _as_dict(item)
        mapping[str(data.get("finding_id"))] = str(data.get("verdict") or "unknown")
    return mapping


def _ledger_sections(ledger) -> list[str]:
    """可选账本段落：多源关联与一致性；ledger 为 None 时不出。"""
    groups = ledger.multi_source_groups()
    out = ["## 跨源关联", ""]
    if groups:
        for group in groups:
            sources = "、".join(_inline(item) for item in group.sources)
            out.append(
                f"- `{_inline(group.asset_id)}` · {_inline(group.kind)}:"
                f"{_inline(group.value)} ← {sources}"
            )
    else:
        out.append("未发现同一资产同一问题的多来源结论。")
    out += ["", "## 一致性", ""]
    if ledger.inconsistencies:
        out += [f"- {_inline(message)}" for message in ledger.inconsistencies]
    else:
        out.append("未发现 CONFIRMED 结论缺少 CONFIRMED 证据的情况。")
    out.append("")
    return out


def _evidence_sections(book) -> list[str]:
    """可选证据段落：按证据聚合的结论状态与声明不符项。"""
    counts = Counter(view.status for view in book.views)
    line = " · ".join(
        f"{key} {counts[key]}" for key in VERIFICATION_ORDER if counts.get(key)
    ) or "—"
    out = ["## 证据聚合", "", f"- 结论状态（按证据）：{line}", ""]
    if book.inconsistencies:
        out.append("- 声明与证据不符：")
        out += [f"  - {_inline(message)}" for message in book.inconsistencies]
    else:
        out.append("- 声明与证据一致：未发现不符。")
    out.append("")
    return out


def _plan_section(plans, plan_decisions) -> list[str]:
    out = ["## 处置计划", ""]
    if not plans:
        out += ["本批无处置计划。", ""]
        return out
    out += [
        "| Plan | Finding | 动作 | 目标 | 等级 | 风险 | 策略 | 干跑 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for plan in plans:
        data = _as_dict(plan)
        actions = data.get("actions") or [{}]
        decisions = plan_decisions or {}
        status = decisions.get(str(data.get("plan_id")), "—")
        for action in actions:
            out.append(
                f"| `{_inline(data.get('plan_id'))}` "
                f"| `{_inline(data.get('finding_id'))}` "
                f"| {_inline(action.get('action') or '—')} "
                f"| {_inline(action.get('target') or '—')} "
                f"| {_inline(action.get('level') or '—')} "
                f"| {_inline(action.get('risk') or '—')} "
                f"| {_inline(status)} "
                f"| {'是' if data.get('dry_run') else '否'} |"
            )
    out.append("")
    return out


def render_markdown(
    findings,
    verdicts=(),
    *,
    generated_at: str = "",
    title: str = "Sec-AI 契约报告",
    ledger=None,
    evidence_book=None,
    asset_names=None,
    plans=None,
    plan_decisions=None,
) -> str:
    """渲染 Finding/Verdict 汇总；空列表给出明确「无结论」措辞。"""
    summary = summarize_findings(findings, verdicts)
    verdict_map = _verdict_by_finding(verdicts)
    severity_line = " · ".join(
        f"{key} {count}" for key, count in summary["by_severity"].items() if count
    ) or "—"
    verification_line = " · ".join(
        f"{key} {count}" for key, count in summary["by_verification"].items() if count
    ) or "—"
    verdict_line = " · ".join(
        f"{key} {count}" for key, count in summary["by_verdict"].items() if count
    ) or "—"

    out: list[str] = [
        f"# {_inline(title)}",
        "",
        f"> {DISCLAIMER}",
        "",
        "| 项 | 值 |",
        "| --- | --- |",
        f"| 生成时间 | {_inline(generated_at or '—')} |",
        f"| Finding 数 | {summary['findings']} |",
        f"| 研判结论 | {verdict_line} |",
        f"| 严重级别 | {severity_line} |",
        f"| 验证状态 | {verification_line} |",
        f"| 孤立研判 | {summary['orphan_verdicts']} |",
    ]
    matched = None
    if asset_names is not None:
        unique_assets = {
            str(_as_dict(item).get("asset_id")) for item in findings
        }
        matched = len(unique_assets & set(asset_names))
        out.append(f"| 资产清单 | {len(asset_names)} 项（匹配 {matched}） |")
    if plans is not None:
        out.append(f"| 处置计划 | {len(plans)} |")
    out.append("")
    if not findings:
        out += ["未记录任何 Finding；这不代表资产安全，只是本批没有结论。", ""]
        return "\n".join(out).rstrip() + "\n"

    if asset_names is not None and matched == 0:
        out += [
            "> 资产清单未匹配到任何派生资产：派生资产 ID 由告警来源生成，"
            "接入真实资产身份后才能与台账对齐，请勿据此判断资产归属。",
            "",
        ]

    out += [
        "## 明细",
        "",
        "| Finding | 资产 | 类别 | 级别 | 验证状态 | 研判 | 证据数 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    rank = {key: index for index, key in enumerate(SEVERITY_ORDER)}
    items = sorted(
        (_as_dict(item) for item in findings),
        key=lambda item: (
            rank.get(str(item.get("severity") or "unknown"), len(rank)),
            str(item.get("finding_id")),
        ),
    )
    for item in items:
        evidence = item.get("evidence") or []
        asset_id = str(item.get("asset_id"))
        asset_label = asset_names.get(asset_id) if asset_names else None
        asset_cell = f"{_inline(asset_label)} (`{_inline(asset_id)}`)" if asset_label else f"`{_inline(asset_id)}`"
        out.append(
            f"| `{_inline(item.get('finding_id'))}` "
            f"| {asset_cell} "
            f"| {_inline(item.get('category') or '—')} "
            f"| {_inline(item.get('severity') or 'unknown')} "
            f"| {_inline(item.get('verification_status') or 'UNKNOWN')} "
            f"| {_inline(verdict_map.get(str(item.get('finding_id')), '—'))} "
            f"| {len(evidence)} |"
        )
    out.append("")
    if ledger is not None:
        out += _ledger_sections(ledger)
    if evidence_book is not None:
        out += _evidence_sections(evidence_book)
    if plans is not None:
        out += _plan_section(plans, plan_decisions)
    if summary["orphan_verdicts"]:
        out += [f"> 有 {summary['orphan_verdicts']} 条研判结论挂不到任何 Finding，请核查。", ""]
    return "\n".join(out).rstrip() + "\n"


__all__ = [
    "DISCLAIMER",
    "SEVERITY_ORDER",
    "VERIFICATION_ORDER",
    "VERDICT_ORDER",
    "render_markdown",
    "summarize_findings",
]
