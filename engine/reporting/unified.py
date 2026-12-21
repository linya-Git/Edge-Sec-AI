"""跨域统一报告：把多个域的检测报告 dict 汇总成一份统一报告（JSON/HTML/Markdown）。

口径：
- 输入是各域 `report` dict（各域子命令生成的 JSON 报告），
  只提取元数据字段（规则命中、依据、目标标识、验证状态、合规参考映射）；
- HTML 自包含（内联样式、无外部资源），所有动态文本做 HTML 转义；Markdown 表格转义；
- 合规参考映射按控制项合并计数，明确标注“参考映射，非合规结论”；
- 只读汇总，不重新检测、不执行，不含快照原始行。
"""
from __future__ import annotations

import html
import time

from engine.reporting.cloud import _target as _cloud_target
from engine.reporting.deps import _target as _deps_target
from engine.reporting.compliance import STANDARD, control_title
from engine.reporting.falco import _target as _falco_target
from engine.reporting.flows import _target as _flow_target
from engine.reporting.host import _target as _host_target
from engine.reporting.identity import _target as _identity_target
from engine.reporting.web import _target as _web_target

UNIFIED_DOMAINS = ("logs", "host", "identity", "inventory", "flow", "cloud", "web", "code", "deps", "falco")
DOMAIN_LABELS = {
    "logs": "主机/端点（日志研判）",
    "host": "主机快照检测",
    "identity": "身份/账号快照检测",
    "inventory": "被动设备发现（OT/医疗设备）",
    "flow": "网络流检测",
    "cloud": "云配置检测",
    "web": "Web 访问日志检测",
    "code": "代码/供应链（SAST）",
    "deps": "依赖清单检测",
    "falco": "运行时告警（Falco）",
}
DISCLAIMER = "跨域统一报告仅供参考，需人工复核；只读离线汇总，不执行处置。报告只含元数据。"


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _md(value) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _log_row(event: dict) -> dict | None:
    """把日志研判事件（带契约 Finding）转成统一报告行；无 Finding 返回 None。"""
    finding = event.get("finding") or {}
    if not finding:
        return None
    event = event or {}
    verdict = event.get("verdict") or {}
    alert = event.get("alert") or {}
    asset = event.get("asset") or {}
    identifiers = asset.get("identifiers") or []
    target = "/".join(str(part) for part in identifiers) or asset.get("name") or "-"
    summaries = [
        ev.get("summary") or ""
        for ev in event.get("evidence") or [] if ev.get("summary")
    ]
    evidence = "；".join(summaries)
    if len(evidence) > 160:
        evidence = evidence[:160] + "…"
    return {
        "finding_id": finding.get("finding_id"),
        "severity": finding.get("severity") or alert.get("severity"),
        "category": finding.get("category") or verdict.get("category"),
        "reason": verdict.get("reason"),
        "evidence": evidence,
        "target": target,
        "verification_status": finding.get("verification_status"),
    }


def _iter_findings(domain: str, report: dict):
    if domain == "logs":
        for event in report.get("events") or []:
            row = _log_row(event)
            if row is not None:
                yield None, row
        return
    if domain == "inventory":
        for device in report.get("devices") or []:
            observation = device.get("observation") or {}
            for finding in device.get("findings") or []:
                yield observation, finding
        return
    if domain == "deps":
        for finding in report.get("findings") or []:
            yield None, finding
        for match in report.get("advisory_matches") or []:
            yield None, match
        return
    for finding in report.get("findings") or []:
        yield None, finding


def _item_count(domain: str, report: dict) -> int:
    if domain == "logs":
        events = report.get("events") or []
        return int((report.get("summary") or {}).get("total", len(events)))
    if domain == "inventory":
        return len(report.get("devices") or [])
    key = {
        "flow": "flows", "cloud": "resources", "web": "records",
        "code": "files", "host": "hosts", "identity": "identity_domains",
        "deps": "manifests", "falco": "alerts",
    }[domain]
    summary = report.get("summary") or {}
    if key in summary:
        return int(summary.get(key) or 0)
    return int(summary.get("findings") or 0)


def _target(domain: str, observation, finding: dict) -> str:
    if domain == "logs":
        return finding.get("target") or "-"
    if domain == "code":
        return finding.get("target") or "-"
    if domain == "deps":
        return _deps_target(finding)
    if domain == "host":
        return _host_target(finding)
    if domain == "identity":
        return _identity_target(finding)
    if domain == "inventory":
        ip = (observation or {}).get("ip") or finding.get("ip") or "-"
        device_class = (observation or {}).get("device_class") or finding.get("device_class") or ""
        return f"{ip}（{device_class}）" if device_class else ip
    if domain == "flow":
        return _flow_target(finding)
    if domain == "cloud":
        return _cloud_target(finding)
    if domain == "falco":
        return _falco_target(finding)
    return _web_target(finding)


def _merge_compliance(domain_reports: list[dict]) -> dict:
    controls: dict[str, dict] = {}
    unmapped: set[str] = set()
    for report in domain_reports:
        compliance = report.get("compliance") or {}
        for title, entry in (compliance.get("controls") or {}).items():
            merged = controls.setdefault(title, {"count": 0, "categories": set()})
            merged["count"] += int(entry.get("count") or 0)
            merged["categories"].update(entry.get("categories") or [])
        unmapped.update(compliance.get("unmapped_categories") or [])
    ordered = {
        title: {
            "count": entry["count"],
            "categories": sorted(entry["categories"]),
        }
        for title, entry in sorted(controls.items())
    }
    return {
        "standard": STANDARD,
        "note": "参考映射，不构成合规结论；汇总各域规则命中的参考控制项，结论仍需人工复核。",
        "controls": ordered,
        "unmapped_categories": sorted(unmapped),
    }


def build_unified_report(parts: dict[str, dict], *,
                         generated_at: str | None = None) -> dict:
    """把 {域: 域报告 dict} 汇总为统一报告 dict（JSON 可序列化）。"""
    domains = []
    totals_by_severity: dict[str, int] = {}
    total_findings = 0
    merged_inputs = []
    for key in UNIFIED_DOMAINS:
        report = parts.get(key)
        if report is None:
            continue
        merged_inputs.append(report)
        detector = report.get("detector") or (report.get("summary") or {}).get("detector") or {}
        findings = []
        by_severity: dict[str, int] = {}
        for observation, finding in _iter_findings(key, report):
            severity = finding.get("severity") or "unknown"
            by_severity[severity] = by_severity.get(severity, 0) + 1
            totals_by_severity[severity] = totals_by_severity.get(severity, 0) + 1
            findings.append({
                "domain": key,
                "finding_id": finding.get("finding_id"),
                "severity": finding.get("severity"),
                "category": finding.get("category"),
                "reason": finding.get("reason"),
                "evidence": finding.get("evidence"),
                "target": _target(key, observation, finding),
                "verification_status": finding.get("verification_status"),
            })
        total_findings += len(findings)
        domains.append({
            "domain": key,
            "label": DOMAIN_LABELS[key],
            "items": _item_count(key, report),
            "findings": len(findings),
            "by_severity": dict(sorted(by_severity.items())),
            "rule_count": detector.get("rule_count"),
            "rules_fingerprint": detector.get("rules_fingerprint"),
            "rows": findings,
        })
    summary = {
        "domains": len(domains),
        "findings": total_findings,
        "by_severity": dict(sorted(totals_by_severity.items())),
        "by_domain": {entry["domain"]: entry["findings"] for entry in domains},
    }
    return {
        "schema_version": "1.0",
        "generated_at": generated_at or time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "note": "跨域统一报告只汇总各域确定性规则命中与合规参考映射；不重新检测，不执行处置。",
        "summary": summary,
        "compliance": _merge_compliance(merged_inputs),
        "domains": domains,
    }


def _severity_text(by_severity: dict) -> str:
    return "、".join(
        f"{key}×{value}" for key, value in sorted(by_severity.items())
    ) or "—"


def _compliance_rows(compliance: dict) -> list[tuple[str, int, str]]:
    rows: list[tuple[str, int, str]] = []
    for title, entry in (compliance.get("controls") or {}).items():
        categories = "、".join(entry.get("categories") or [])
        rows.append((title, entry.get("count"), categories or "—"))
    if compliance.get("unmapped_categories"):
        rows.append(("未映射类别",
                     len(compliance.get("unmapped_categories") or []),
                     "、".join(compliance.get("unmapped_categories") or [])))
    return rows


def _domain_table_html(entry: dict) -> str:
    rows = []
    for row in entry.get("rows") or []:
        rows.append(
            "<tr>"
            f"<td>{_esc(row.get('severity'))}</td>"
            f"<td>{_esc(row.get('category'))}</td>"
            f"<td>{_esc(row.get('reason'))}</td>"
            f"<td>{_esc(row.get('evidence'))}</td>"
            f"<td>{_esc(row.get('target'))}</td>"
            f"<td>{_esc(row.get('finding_id'))}</td>"
            f"<td>{_esc(row.get('verification_status'))}</td>"
            "</tr>"
        )
    body = "".join(rows) or '<tr><td colspan="7">无发现</td></tr>'
    severity = _severity_text(entry.get("by_severity") or {})
    return (
        '<details class="domain">'
        f'<summary><b>{_esc(entry.get("label"))}</b>：'
        f'{_esc(entry.get("findings"))} 条发现'
        f'（{_esc(severity)}）</summary>'
        f'<p class="meta">条目 {_esc(entry.get("items"))} · '
        f'规则 {_esc(entry.get("rule_count"))} 条 · '
        f'指纹 {_esc(entry.get("rules_fingerprint"))}</p>'
        '<table><thead><tr>'
        "<th>级别</th><th>类别</th><th>理由</th><th>依据</th><th>目标</th>"
        "<th>发现 ID</th><th>验证状态</th>"
        f"</tr></thead><tbody>{body}</tbody></table>"
        "</details>"
    )


def _pack_html(report: dict) -> str:
    pack = report.get("pack") or {}
    if not pack:
        return ""
    return (
        f'<p class="meta">垂直包：{_esc(pack.get("title"))}（{_esc(pack.get("id"))}）'
        f' · 状态 {_esc(pack.get("status"))} · 证据等级 {_esc(pack.get("evidence_level"))}</p>\n'
    )


def _pack_md_lines(report: dict) -> list[str]:
    pack = report.get("pack") or {}
    if not pack:
        return []
    return [
        f"> 垂直包：{_md(pack.get('title'))}（{_md(pack.get('id'))}）"
        f" · 状态 {_md(pack.get('status'))} · 证据等级 {_md(pack.get('evidence_level'))}",
        "",
    ]


def _review_html(report: dict) -> str:
    review = report.get("review") or {}
    if not review:
        return ""
    stats = review.get("summary") or {}
    coverage = review.get("review_coverage") or {}
    controls = coverage.get("compliance_controls") or {}
    decisions = "、".join(
        f"{k}×{v}" for k, v in (stats.get("by_decision") or {}).items()
    ) or "—"
    items = [
        f"<li>发现评审覆盖：{_esc(coverage.get('reviewed', 0))}/"
        f"{_esc(coverage.get('findings_total', 0))}（未评审 "
        f"{_esc(coverage.get('unreviewed', 0))} 条）</li>",
        f"<li>合规控制项已批准：{_esc(len(controls.get('approved') or []))}/"
        f"{_esc(controls.get('total', 0))}（未批准："
        f"{_esc('、'.join(controls.get('unapproved') or []) or '无')}）</li>",
    ]
    unknown = coverage.get("unknown_finding_ids") or []
    if unknown:
        items.append(f"<li>未知发现 ID：{_esc('、'.join(unknown))}</li>")
    return (
        "<h2>人工评审覆盖</h2>\n"
        f'<p class="meta">评审记录 {_esc(stats.get("records", 0))} 条 · '
        f'映射评审 {_esc(stats.get("mapping_reviews", 0))} · '
        f'发现评审 {_esc(stats.get("finding_reviews", 0))} · '
        f'决定 {_esc(decisions)}</p>\n'
        f'<ul class="evidence">{"".join(items)}</ul>\n'
        f'<p class="meta">{_esc(review.get("note"))}</p>\n'
    )


def _review_md_lines(report: dict) -> list[str]:
    review = report.get("review") or {}
    if not review:
        return []
    stats = review.get("summary") or {}
    coverage = review.get("review_coverage") or {}
    controls = coverage.get("compliance_controls") or {}
    decisions = "、".join(
        f"{k}×{v}" for k, v in (stats.get("by_decision") or {}).items()
    ) or "—"
    lines = [
        "## 人工评审覆盖",
        "",
        f"> {_md(review.get('note'))}",
        "",
        f"- 评审记录：{_md(stats.get('records', 0))} 条"
        f"（映射评审 {_md(stats.get('mapping_reviews', 0))} · "
        f"发现评审 {_md(stats.get('finding_reviews', 0))}）",
        f"- 决定分布：{_md(decisions)}",
        f"- 发现评审覆盖：{_md(coverage.get('reviewed', 0))}/"
        f"{_md(coverage.get('findings_total', 0))}"
        f"（未评审 {_md(coverage.get('unreviewed', 0))} 条）",
        f"- 合规控制项已批准：{_md(len(controls.get('approved') or []))}/"
        f"{_md(controls.get('total', 0))}"
        f"（未批准：{_md('、'.join(controls.get('unapproved') or []) or '无')}）",
    ]
    unknown = coverage.get("unknown_finding_ids") or []
    if unknown:
        lines.append(f"- 未知发现 ID：{_md('、'.join(unknown))}")
    lines.append("")
    return lines


def render_unified_html(report: dict) -> str:
    """把统一报告 dict 渲染成自包含 HTML（所有动态文本已转义）。"""
    summary = report.get("summary") or {}
    domains = report.get("domains") or []
    summary_rows = []
    for entry in domains:
        summary_rows.append(
            "<tr>"
            f"<td>{_esc(entry.get('label'))}</td>"
            f"<td>{_esc(entry.get('items'))}</td>"
            f"<td>{_esc(entry.get('findings'))}</td>"
            f"<td>{_esc(_severity_text(entry.get('by_severity') or {}))}</td>"
            f"<td>{_esc(entry.get('rule_count'))}</td>"
            f"<td>{_esc(entry.get('rules_fingerprint'))}</td>"
            "</tr>"
        )
    compliance = report.get("compliance") or _merge_compliance([])
    compliance_items = [
        f"<li>{_esc(title)}：{_esc(count)} 条（{_esc(categories)}）</li>"
        for title, count, categories in _compliance_rows(compliance)
    ] or ["<li>无映射</li>"]
    sections = "".join(_domain_table_html(entry) for entry in domains)
    if not sections:
        sections = '<p class="meta">未提供任何域的检测报告。</p>'
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Sec-AI 跨域统一检测报告</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 24px; color: #1f2328; }}
h1 {{ font-size: 20px; }}
h2 {{ font-size: 17px; margin-top: 22px; }}
h3 {{ font-size: 15px; margin-top: 18px; }}
.meta {{ color: #57606a; font-size: 13px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; margin-top: 10px; }}
th, td {{ border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; }}
th {{ background: #f6f8fa; }}
.summary {{ display: flex; flex-wrap: wrap; gap: 16px; margin: 12px 0; }}
.card {{ border: 1px solid #d0d7de; border-radius: 6px; padding: 10px 14px; min-width: 140px; }}
.card b {{ display: block; font-size: 20px; }}
.note {{ color: #57606a; font-size: 12px; margin-top: 16px; }}
.evidence {{ font-size: 13px; line-height: 1.6; }}
.priority {{ font-size: 14px; margin: 10px 0 4px; }}
details {{ margin: 8px 0; }}
details.domain > summary, details.compliance > summary {{ cursor: pointer; padding: 8px 10px; background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; font-size: 14px; }}
details[open].domain > summary, details[open].compliance > summary {{ border-bottom-left-radius: 0; border-bottom-right-radius: 0; }}
details.domain table {{ margin-top: 0; }}
</style>
</head>
<body>
<h1>Sec-AI 跨域统一检测报告</h1>
<p class="meta">报告 schema {_esc(report.get('schema_version'))} · 生成时间：{_esc(report.get('generated_at') or '—')}</p>
{_pack_html(report)}<p class="meta">{_esc(report.get('note'))}</p>
<div class="summary">
<div class="card">域<b>{_esc(summary.get('domains', 0))}</b></div>
<div class="card">发现<b>{_esc(summary.get('findings', 0))}</b></div>
<div class="card">级别分布<b>{_esc(_severity_text(summary.get('by_severity') or {}))}</b></div>
</div>
<p class="priority">先看这里：高风险 {_esc((summary.get('by_severity') or {}).get('high', 0))} 条 ·
中风险 {_esc((summary.get('by_severity') or {}).get('medium', 0))} 条 ·
低风险 {_esc((summary.get('by_severity') or {}).get('low', 0))} 条。详情在下方按域展开。</p>
<h2>域汇总</h2>
<table>
<thead><tr>
<th>域</th><th>条目</th><th>发现</th><th>级别分布</th><th>规则数</th><th>规则指纹</th>
</tr></thead>
<tbody>
{''.join(summary_rows) or '<tr><td colspan="6">无</td></tr>'}
</tbody>
</table>
<h2>按域查看 <span class="meta">（点击展开）</span></h2>
{sections}
{_review_html(report)}<details class="compliance">
<summary>合规参考映射（参考映射，非合规结论）</summary>
<p class="meta">{_esc(compliance.get('standard'))} · {_esc(compliance.get('note'))}</p>
<ul class="evidence">{''.join(compliance_items)}</ul>
</details>
<p class="note">{_esc(DISCLAIMER)}</p>
</body>
</html>
"""


def render_unified_markdown(report: dict) -> str:
    """把统一报告 dict 渲染成 Markdown（表格转义，不含原始行）。"""
    summary = report.get("summary") or {}
    domains = report.get("domains") or []
    lines = [
        "# Sec-AI 跨域统一检测报告",
        "",
        f"报告 schema {_md(report.get('schema_version'))} · "
        f"生成时间：{_md(report.get('generated_at') or '—')}",
        "",
        *_pack_md_lines(report),
        f"> {_md(report.get('note'))}",
        "",
        "## 汇总",
        "",
        f"- 域：{_md(summary.get('domains', 0))} 个",
        f"- 发现：{_md(summary.get('findings', 0))} 条",
        f"- 级别分布：{_md(_severity_text(summary.get('by_severity') or {}))}",
        "",
        "## 域汇总",
        "",
        "| 域 | 条目 | 发现 | 级别分布 | 规则数 | 规则指纹 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for entry in domains:
        cells = [
            entry.get("label"), entry.get("items"), entry.get("findings"),
            _severity_text(entry.get("by_severity") or {}),
            entry.get("rule_count"), entry.get("rules_fingerprint"),
        ]
        lines.append("| " + " | ".join(_md(cell) for cell in cells) + " |")
    if not domains:
        lines.append("| 无 |  |  |  |  |  |")
    lines.extend(["", "## 各域发现", ""])
    if not domains:
        lines.append("- 未提供任何域的检测报告。")
    for entry in domains:
        lines.extend([
            f"### {_md(entry.get('label'))}",
            "",
            "| 级别 | 类别 | 理由 | 依据 | 目标 | 发现 ID | 验证状态 |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for row in entry.get("rows") or []:
            cells = [
                row.get("severity"), row.get("category"), row.get("reason"),
                row.get("evidence"), row.get("target"), row.get("finding_id"),
                row.get("verification_status"),
            ]
            lines.append("| " + " | ".join(_md(cell) for cell in cells) + " |")
        if not entry.get("rows"):
            lines.append("| 无发现 |  |  |  |  |  |  |")
        lines.append("")
    lines.extend(_review_md_lines(report))
    compliance = report.get("compliance") or _merge_compliance([])
    lines.extend([
        "## 合规参考映射",
        "",
        f"> {_md(compliance.get('standard'))} · {_md(compliance.get('note'))}",
        "",
    ])
    rows = _compliance_rows(compliance)
    for title, count, categories in rows:
        lines.append(f"- {_md(title)}：{_md(count)} 条（{_md(categories)}）")
    if not rows:
        lines.append("- 无映射")
    lines.extend(["", f"> {_md(DISCLAIMER)}", ""])
    return "\n".join(lines)


__all__ = [
    "DISCLAIMER",
    "DOMAIN_LABELS",
    "UNIFIED_DOMAINS",
    "build_unified_report",
    "render_unified_html",
    "render_unified_markdown",
]
