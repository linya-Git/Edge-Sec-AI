"""元数据报告：复用事件与 V1.0 契约对象生成 JSON/HTML 报告。

口径：
- 只从 `Event.contracts()` 取字段；告警原文不进报告，证据只带契约里的脱敏
  截断预览、哈希与 ID；
- 处置计划只展示干跑动作与审批要求，不执行、不生成新命令；
- HTML 自包含（内联样式、无外部资源），所有动态文本做 HTML 转义。
"""
from __future__ import annotations

import datetime as dt
import html
import json
from collections import Counter
from pathlib import Path

from .compliance import build_compliance

REPORT_SCHEMA_VERSION = "1.0"


def _event_row(event) -> dict:
    bundle = event.contracts()
    alert = event.alert
    adjudication = event.adjudication
    asset = bundle.asset.to_dict()
    contract_verdict = bundle.verdict.to_dict()
    evidence = [ev.to_dict() for ev in bundle.evidence]
    finding = bundle.finding.to_dict() if bundle.finding else None
    plan = None
    if bundle.plan:
        plan = {
            "plan_id": bundle.plan.plan_id,
            "finding_id": bundle.plan.finding_id,
            "approval_level": bundle.plan.approval_level,
            "dry_run": bundle.plan.dry_run,
            "actions": [
                {
                    "action": item.action,
                    "target": item.target,
                    "risk": item.risk,
                    "requires_approval": item.requires_approval,
                }
                for item in bundle.plan.actions
            ],
        }
    return {
        "alert": {
            "index": alert.index,
            "source": alert.source,
            "severity": alert.severity,
            "timestamp": alert.timestamp,
        },
        "asset": asset,
        "verdict": {
            "verdict": contract_verdict["verdict"],
            "confidence": contract_verdict["confidence"],
            "category": contract_verdict["category"],
            "reason": contract_verdict["reason"],
            "verification_status": contract_verdict["verification_status"],
            "backend": adjudication.get("backend"),
            "latency_ms": adjudication.get("latency_ms"),
            "degraded": bool(adjudication.get("degraded")),
        },
        "finding": finding,
        "plan": plan,
        "evidence": evidence,
    }


def build_report(events, *, generated_at: str | None = None,
                 detector=None) -> dict:
    """从一批 Event 生成元数据报告 dict（JSON 可序列化）。"""
    rows = [_event_row(event) for event in events]
    verdicts = Counter(row["verdict"]["verdict"] or "unknown" for row in rows)
    backends = Counter(row["verdict"]["backend"] or "unknown" for row in rows)
    actions = Counter(
        action["action"]
        for row in rows if row["plan"]
        for action in row["plan"]["actions"]
    )
    requires_approval = sum(
        1 for row in rows if row["plan"]
        for action in row["plan"]["actions"]
        if action["requires_approval"]
    )
    def _status_counts(values) -> dict:
        return dict(sorted(Counter(values).items()))

    verification = {
        "verdicts": _status_counts(
            row["verdict"]["verification_status"] or "UNKNOWN" for row in rows
        ),
        "findings": _status_counts(
            row["finding"]["verification_status"]
            for row in rows if row["finding"]
        ),
        "evidence": _status_counts(
            ev.get("verification_status") or "UNKNOWN"
            for row in rows for ev in row["evidence"]
        ),
    }
    summary = {
        "total": len(rows),
        "verdicts": {
            key: verdicts.get(key, 0)
            for key in ("attack", "benign", "unknown")
        },
        "backends": dict(sorted(backends.items())),
        "degraded": sum(1 for row in rows if row["verdict"]["degraded"]),
        "findings": sum(1 for row in rows if row["finding"]),
        "verification": verification,
        "plans": {
            "count": sum(1 for row in rows if row["plan"]),
            "dry_run_all": all(
                row["plan"]["dry_run"] for row in rows if row["plan"]
            ),
            "by_action": dict(sorted(actions.items())),
            "actions_requiring_approval": requires_approval,
        },
    }
    if detector is not None:
        summary["detector"] = {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        }
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": generated_at or dt.datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "disclaimer": "研判仅供参考，需人工复核；处置计划为干跑，不执行。",
        "summary": summary,
        "compliance": build_compliance(rows),
        "events": rows,
    }


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _status_text(counts: dict) -> str:
    return "、".join(f"{key}×{value}" for key, value in sorted((counts or {}).items())) or "—"


def render_html(report: dict) -> str:
    """把报告 dict 渲染成自包含 HTML（所有动态文本已转义）。"""
    summary = report.get("summary") or {}
    verdicts = summary.get("verdicts") or {}
    plans = summary.get("plans") or {}
    detector = summary.get("detector") or {}
    rows = []
    for row in report.get("events") or []:
        alert = row.get("alert") or {}
        asset = row.get("asset") or {}
        verdict = row.get("verdict") or {}
        finding = row.get("finding")
        plan = row.get("plan")
        evidence = row.get("evidence") or []
        verification = (
            (finding or {}).get("verification_status")
            or verdict.get("verification_status")
            or "—"
        )
        action_text = "、".join(
            f"{a.get('action')} → {a.get('target') or '—'}"
            for a in (plan or {}).get("actions", [])
        ) or "—"
        ev_ids = ", ".join(ev.get("evidence_id", "") for ev in evidence)
        rows.append(
            "<tr>"
            f"<td>{_esc(alert.get('index'))}</td>"
            f"<td>{_esc(alert.get('source'))}</td>"
            f"<td>{_esc(asset.get('asset_id') or '—')}</td>"
            f"<td>{_esc(alert.get('severity'))}</td>"
            f"<td class=\"v-{_esc(verdict.get('verdict'))}\">{_esc(verdict.get('verdict'))}</td>"
            f"<td>{_esc(verdict.get('category') or '—')}</td>"
            f"<td>{_esc(verdict.get('backend'))}</td>"
            f"<td>{_esc(finding.get('finding_id') if finding else '—')}</td>"
            f"<td>{_esc(verification)}</td>"
            f"<td>{_esc(plan.get('plan_id') if plan else '—')}</td>"
            f"<td>{_esc((plan or {}).get('approval_level') or '—')}</td>"
            f"<td>{_esc(action_text)}</td>"
            f"<td>{_esc(ev_ids)}</td>"
            "</tr>"
        )
    evidence_items = []
    for row in report.get("events") or []:
        alert = row.get("alert") or {}
        items = row.get("evidence") or []
        if not items:
            evidence_items.append(
                f"<li>#{_esc(alert.get('index'))} · 无证据</li>"
            )
            continue
        for ev in items:
            evidence_items.append(
                "<li>"
                f"#{_esc(alert.get('index'))} · {_esc(ev.get('evidence_id'))} · "
                f"{_esc(ev.get('kind'))} / {_esc(ev.get('tool'))} · "
                f"{_esc(ev.get('verification_status'))}："
                f"{_esc(ev.get('summary'))}"
                "</li>"
            )
    detector_line = ""
    if detector:
        detector_line = (
            f"<p class=\"meta\">检测规则：{_esc(detector.get('rule_count'))} 条 · "
            f"指纹 {_esc(detector.get('rules_fingerprint'))}</p>"
        )
    compliance = report.get("compliance") or {}
    compliance_items = []
    for title, entry in (compliance.get("controls") or {}).items():
        categories = "、".join(entry.get("categories") or [])
        compliance_items.append(
            f"<li>{_esc(title)}：{_esc(entry.get('count'))} 件"
            f"（{_esc(categories or '—')}）</li>"
        )
    if compliance.get("unmapped_categories"):
        compliance_items.append(
            "<li>未映射类别："
            f"{_esc('、'.join(compliance.get('unmapped_categories') or []))}</li>"
        )
    if not compliance_items:
        compliance_items.append("<li>无映射</li>")
    compliance_html = (
        "<h2>合规参考映射</h2>"
        f"<p class=\"meta\">{_esc(compliance.get('standard'))} · "
        f"{_esc(compliance.get('note'))}</p>"
        f"<ul class=\"evidence\">{''.join(compliance_items)}</ul>"
    )
    verification = summary.get("verification") or {}
    verification_line = (
        "<p class=\"meta\">验证状态："
        f"Verdict {_esc(_status_text(verification.get('verdicts') or {}))} · "
        f"Finding {_esc(_status_text(verification.get('findings') or {}))} · "
        f"Evidence {_esc(_status_text(verification.get('evidence') or {}))}</p>"
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Sec-AI 研判报告</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 24px; color: #1f2328; }}
h1 {{ font-size: 20px; }}
.meta {{ color: #57606a; font-size: 13px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; margin-top: 12px; }}
th, td {{ border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; }}
th {{ background: #f6f8fa; }}
.v-attack {{ color: #b42318; font-weight: 600; }}
.v-benign {{ color: #1a7f37; }}
.v-unknown {{ color: #9a6700; }}
.summary {{ display: flex; flex-wrap: wrap; gap: 16px; margin: 12px 0; }}
.card {{ border: 1px solid #d0d7de; border-radius: 6px; padding: 10px 14px; min-width: 140px; }}
.card b {{ display: block; font-size: 20px; }}
.note {{ color: #57606a; font-size: 12px; margin-top: 16px; }}
h2 {{ font-size: 16px; margin-top: 20px; }}
.evidence {{ font-size: 13px; line-height: 1.6; }}
</style>
</head>
<body>
<h1>Sec-AI 研判报告</h1>
<p class="meta">生成时间：{_esc(report.get('generated_at'))} · 报告 schema {_esc(report.get('report_schema_version'))}</p>
{detector_line}
{verification_line}
<div class="summary">
<div class="card">事件总数<b>{_esc(summary.get('total', 0))}</b></div>
<div class="card">attack<b>{_esc(verdicts.get('attack', 0))}</b></div>
<div class="card">benign<b>{_esc(verdicts.get('benign', 0))}</b></div>
<div class="card">unknown<b>{_esc(verdicts.get('unknown', 0))}</b></div>
<div class="card">Finding<b>{_esc(summary.get('findings', 0))}</b></div>
<div class="card">处置计划（干跑）<b>{_esc(plans.get('count', 0))}</b></div>
</div>
<table>
<thead><tr>
<th>#</th><th>来源</th><th>资产</th><th>级别</th><th>结论</th><th>类别</th><th>后端</th>
<th>Finding</th><th>验证状态</th><th>Plan</th><th>审批</th><th>干跑动作</th><th>证据 ID</th>
</tr></thead>
<tbody>
{''.join(rows) or '<tr><td colspan="13">无事件</td></tr>'}
</tbody>
</table>
{compliance_html}
<h2>证据摘要</h2>
<ul class="evidence">
{''.join(evidence_items)}
</ul>
<p class="note">{_esc(report.get('disclaimer'))} 报告只含元数据与契约证据摘要，不含告警原文。</p>
</body>
</html>
"""


def _md(value) -> str:
    """Markdown 表格单元格转义：去掉换行、转义竖线与 HTML 标签括号。"""
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    return (
        text.replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_markdown(report: dict) -> str:
    """把报告 dict 渲染成 Markdown（表格转义，不含告警原文）。"""
    summary = report.get("summary") or {}
    verdicts = summary.get("verdicts") or {}
    plans = summary.get("plans") or {}
    detector = summary.get("detector") or {}
    verification = summary.get("verification") or {}
    lines = [
        "# Sec-AI 研判报告",
        "",
        f"生成时间：{_md(report.get('generated_at'))} · "
        f"报告 schema {_md(report.get('report_schema_version'))}",
        "",
    ]
    if detector:
        lines.append(
            f"检测规则：{_md(detector.get('rule_count'))} 条 · "
            f"指纹 {_md(detector.get('rules_fingerprint'))}"
        )
        lines.append("")
    lines.extend([
        "## 汇总",
        "",
        f"- 事件总数：{_md(summary.get('total', 0))}",
        f"- attack：{_md(verdicts.get('attack', 0))} · "
        f"benign：{_md(verdicts.get('benign', 0))} · "
        f"unknown：{_md(verdicts.get('unknown', 0))}",
        f"- Finding：{_md(summary.get('findings', 0))} · "
        f"处置计划（干跑）：{_md(plans.get('count', 0))}",
        f"- 验证状态：Verdict {_md(_status_text(verification.get('verdicts') or {}))} · "
        f"Finding {_md(_status_text(verification.get('findings') or {}))} · "
        f"Evidence {_md(_status_text(verification.get('evidence') or {}))}",
        "",
        "## 事件",
        "",
        "| # | 来源 | 资产 | 级别 | 结论 | 类别 | 后端 | Finding | 验证状态 | "
        "Plan | 审批 | 干跑动作 | 证据 ID |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    rows = report.get("events") or []
    for row in rows:
        alert = row.get("alert") or {}
        asset = row.get("asset") or {}
        verdict = row.get("verdict") or {}
        finding = row.get("finding")
        plan = row.get("plan")
        evidence = row.get("evidence") or []
        verification = (
            (finding or {}).get("verification_status")
            or verdict.get("verification_status")
            or "—"
        )
        action_text = "、".join(
            f"{a.get('action')} → {a.get('target') or '—'}"
            for a in (plan or {}).get("actions", [])
        ) or "—"
        ev_ids = ", ".join(ev.get("evidence_id", "") for ev in evidence)
        cells = [
            alert.get("index"),
            alert.get("source"),
            asset.get("asset_id") or "—",
            alert.get("severity"),
            verdict.get("verdict"),
            verdict.get("category") or "—",
            verdict.get("backend"),
            finding.get("finding_id") if finding else "—",
            verification,
            plan.get("plan_id") if plan else "—",
            (plan or {}).get("approval_level") or "—",
            action_text,
            ev_ids,
        ]
        lines.append("| " + " | ".join(_md(cell) for cell in cells) + " |")
    if not rows:
        lines.append("| 无事件 |  |  |  |  |  |  |  |  |  |  |  |  |")
    compliance = report.get("compliance") or {}
    lines.extend([
        "",
        "## 合规参考映射",
        "",
        f"> {_md(compliance.get('standard'))} · {_md(compliance.get('note'))}",
        "",
    ])
    compliance_lines = 0
    for title, entry in (compliance.get("controls") or {}).items():
        categories = "、".join(entry.get("categories") or [])
        lines.append(
            f"- {_md(title)}：{_md(entry.get('count'))} 件"
            f"（{_md(categories or '—')}）"
        )
        compliance_lines += 1
    if compliance.get("unmapped_categories"):
        lines.append(
            "- 未映射类别："
            f"{_md('、'.join(compliance.get('unmapped_categories') or []))}"
        )
        compliance_lines += 1
    if not compliance_lines:
        lines.append("- 无映射")
    lines.extend(["", "## 证据摘要", ""])
    evidence_lines = 0
    for row in rows:
        alert = row.get("alert") or {}
        items = row.get("evidence") or []
        if not items:
            lines.append(f"- #{_md(alert.get('index'))} · 无证据")
            evidence_lines += 1
            continue
        for ev in items:
            lines.append(
                f"- #{_md(alert.get('index'))} · {_md(ev.get('evidence_id'))} · "
                f"{_md(ev.get('kind'))} / {_md(ev.get('tool'))} · "
                f"{_md(ev.get('verification_status'))}："
                f"{_md(ev.get('summary'))}"
            )
            evidence_lines += 1
    if not evidence_lines:
        lines.append("- 无证据")
    lines.extend([
        "",
        f"> {_md(report.get('disclaimer'))} "
        "报告只含元数据与契约证据摘要，不含告警原文。",
        "",
    ])
    return "\n".join(lines)
