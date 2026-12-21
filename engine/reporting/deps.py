"""依赖清单检测报告渲染：把 host JSON 报告渲染成自包含 HTML / Markdown。

口径：
- 只渲染元数据（规则命中、依据、主机标识、契约 ID、合规参考映射），不含快照原始行；
- HTML 自包含（内联样式、无外部资源），所有动态文本做 HTML 转义；
- Markdown 表格转义竖线与 HTML 括号；
- 合规参考映射明确标注“参考映射，非合规结论”。
"""
from __future__ import annotations

import html

from engine.reporting.compliance import build_deps_compliance

DISCLAIMER = "依赖清单检测结果仅供参考，需人工复核；只读离线清单与可选离线通告快照，不联网、不执行；离线通告命中只是版本区间匹配候选，不等于漏洞确认。报告只含元数据。"


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _md(value) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _compliance(report: dict) -> dict:
    return report.get("compliance") or build_deps_compliance(
        report.get("findings") or [])


def _target(finding: dict) -> str:
    ecosystem = finding.get("ecosystem") or ""
    name = finding.get("name") or "-"
    version = finding.get("version") or ""
    if ecosystem:
        suffix = f" {version}" if version else ""
        return f"{ecosystem}/{name}{suffix}"
    return finding.get("source") or name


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


def render_deps_html(report: dict) -> str:
    """把 deps 报告 dict 渲染成自包含 HTML（所有动态文本已转义）。"""
    summary = report.get("summary") or {}
    detector = report.get("detector") or {}
    findings = report.get("findings") or []
    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            f"<td>{_esc(finding.get('severity'))}</td>"
            f"<td>{_esc(finding.get('category'))}</td>"
            f"<td>{_esc(finding.get('reason'))}</td>"
            f"<td>{_esc(finding.get('evidence'))}</td>"
            f"<td>{_esc(_target(finding))}</td>"
            f"<td>{_esc(finding.get('finding_id'))}</td>"
            f"<td>{_esc(finding.get('verification_status'))}</td>"
            "</tr>"
        )
    advisory_rows = []
    for match in report.get("advisory_matches") or []:
        advisory_rows.append(
            "<tr>"
            f"<td>{_esc(match.get('severity'))}</td>"
            f"<td>{_esc(match.get('advisory_id'))}</td>"
            f"<td>{_esc(match.get('category'))}</td>"
            f"<td>{_esc(match.get('reason'))}</td>"
            f"<td>{_esc(match.get('evidence'))}</td>"
            f"<td>{_esc(_target(match))}</td>"
            f"<td>{_esc(match.get('finding_id'))}</td>"
            f"<td>{_esc(match.get('verification_status'))}</td>"
            "</tr>"
        )
    advisory_section = ""
    if report.get("advisory_matches"):
        advisory_section = (
            "<h2>离线通告命中（候选，UNCONFIRMED）</h2>\n"
            "<table>\n<thead><tr>\n"
            "<th>级别</th><th>通告 ID</th><th>类别</th><th>理由</th>"
            "<th>依据</th><th>目标</th><th>发现 ID</th><th>验证状态</th>\n"
            "</tr></thead>\n<tbody>\n"
            f"{''.join(advisory_rows)}\n</tbody>\n</table>\n"
        )
    compliance = _compliance(report)
    compliance_items = [
        f"<li>{_esc(title)}：{_esc(count)} 条（{_esc(categories)}）</li>"
        for title, count, categories in _compliance_rows(compliance)
    ]
    if not compliance_items:
        compliance_items.append("<li>无映射</li>")
    by_severity = summary.get("by_severity") or {}
    severity_text = "、".join(
        f"{key}×{value}" for key, value in sorted(by_severity.items())
    ) or "—"
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Sec-AI 依赖清单检测报告</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 24px; color: #1f2328; }}
h1 {{ font-size: 20px; }}
.meta {{ color: #57606a; font-size: 13px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; margin-top: 12px; }}
th, td {{ border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; }}
th {{ background: #f6f8fa; }}
.summary {{ display: flex; flex-wrap: wrap; gap: 16px; margin: 12px 0; }}
.card {{ border: 1px solid #d0d7de; border-radius: 6px; padding: 10px 14px; min-width: 140px; }}
.card b {{ display: block; font-size: 20px; }}
.note {{ color: #57606a; font-size: 12px; margin-top: 16px; }}
h2 {{ font-size: 16px; margin-top: 20px; }}
.evidence {{ font-size: 13px; line-height: 1.6; }}
</style>
</head>
<body>
<h1>Sec-AI 依赖清单检测报告</h1>
<p class="meta">报告 schema {_esc(report.get('schema_version'))} · 生成时间：{_esc(report.get('generated_at') or '—')}</p>
<p class="meta">检测规则：{_esc(detector.get('rule_count'))} 条 · 指纹 {_esc(detector.get('rules_fingerprint'))}</p>
<div class="summary">
<div class="card">清单<b>{_esc(summary.get('manifests', 0))}</b></div>
<div class="card">依赖<b>{_esc(summary.get('dependencies', 0))}</b></div>
<div class="card">发现<b>{_esc(summary.get('findings', 0))}</b></div>
<div class="card">通告命中<b>{_esc(summary.get('advisory_matches', 0))}</b></div>
<div class="card">级别分布<b>{_esc(severity_text)}</b></div>
</div>
<table>
<thead><tr>
<th>级别</th><th>类别</th><th>理由</th><th>依据</th><th>目标</th><th>发现 ID</th><th>验证状态</th>
</tr></thead>
<tbody>
{''.join(rows) or '<tr><td colspan="7">无发现</td></tr>'}
</tbody>
</table>
{advisory_section}
<h2>合规参考映射</h2>
<p class="meta">{_esc(compliance.get('standard'))} · {_esc(compliance.get('note'))}</p>
<ul class="evidence">{''.join(compliance_items)}</ul>
<p class="note">{_esc(DISCLAIMER)}</p>
</body>
</html>
"""


def render_deps_markdown(report: dict) -> str:
    """把 deps 报告 dict 渲染成 Markdown（表格转义，不含原始行）。"""
    summary = report.get("summary") or {}
    detector = report.get("detector") or {}
    findings = report.get("findings") or []
    by_severity = summary.get("by_severity") or {}
    severity_text = "、".join(
        f"{key}×{value}" for key, value in sorted(by_severity.items())
    ) or "—"
    lines = [
        "# Sec-AI 依赖清单检测报告",
        "",
        f"报告 schema {_md(report.get('schema_version'))} · "
        f"生成时间：{_md(report.get('generated_at') or '—')}",
        "",
        f"检测规则：{_md(detector.get('rule_count'))} 条 · "
        f"指纹 {_md(detector.get('rules_fingerprint'))}",
        "",
        "## 汇总",
        "",
        f"- 清单：{_md(summary.get('manifests', 0))} 个",
        f"- 依赖：{_md(summary.get('dependencies', 0))} 条",
        f"- 发现：{_md(summary.get('findings', 0))} 条",
        f"- 通告命中：{_md(summary.get('advisory_matches', 0))} 条",
        f"- 级别分布：{_md(severity_text)}",
        "",
        "## 发现",
        "",
        "| 级别 | 类别 | 理由 | 依据 | 目标 | 发现 ID | 验证状态 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        cells = [
            finding.get("severity"),
            finding.get("category"),
            finding.get("reason"),
            finding.get("evidence"),
            _target(finding),
            finding.get("finding_id"),
            finding.get("verification_status"),
        ]
        lines.append("| " + " | ".join(_md(cell) for cell in cells) + " |")
    if not findings:
        lines.append("| 无发现 |  |  |  |  |  |  |")
    advisory_matches = report.get("advisory_matches") or []
    if advisory_matches:
        lines.extend([
            "",
            "## 离线通告命中（候选，UNCONFIRMED）",
            "",
            "| 级别 | 通告 ID | 类别 | 理由 | 依据 | 目标 | 发现 ID | 验证状态 |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for match in advisory_matches:
            cells = [
                match.get("severity"),
                match.get("advisory_id"),
                match.get("category"),
                match.get("reason"),
                match.get("evidence"),
                _target(match),
                match.get("finding_id"),
                match.get("verification_status"),
            ]
            lines.append("| " + " | ".join(_md(cell) for cell in cells) + " |")
    compliance = _compliance(report)
    lines.extend([
        "",
        "## 合规参考映射",
        "",
        f"> {_md(compliance.get('standard'))} · {_md(compliance.get('note'))}",
        "",
    ])
    compliance_rows = _compliance_rows(compliance)
    for title, count, categories in compliance_rows:
        lines.append(f"- {_md(title)}：{_md(count)} 条（{_md(categories)}）")
    if not compliance_rows:
        lines.append("- 无映射")
    lines.extend(["", f"> {_md(DISCLAIMER)}", ""])
    return "\n".join(lines)


__all__ = [
    "DISCLAIMER",
    "render_deps_html",
    "render_deps_markdown",
]
