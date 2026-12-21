"""Web 访问日志检测报告渲染：把 web JSON 报告渲染成自包含 HTML / Markdown。

口径：
- 只渲染元数据（规则命中、依据、请求摘要、契约 ID、合规参考映射），不含快照原始行；
- HTML 自包含（内联样式、无外部资源），所有动态文本做 HTML 转义；
- Markdown 表格转义竖线与 HTML 括号；
- 合规参考映射明确标注“参考映射，非合规结论”。
"""
from __future__ import annotations

import html

from engine.reporting.compliance import build_web_compliance

DISCLAIMER = "Web 访问日志检测结果仅供参考，需人工复核；不抓包、不主动探测，不执行处置。报告只含元数据。"
_TARGET_PATH_LIMIT = 160


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _md(value) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _compliance(report: dict) -> dict:
    return report.get("compliance") or build_web_compliance(
        report.get("findings") or [])


def _target(finding: dict) -> str:
    src = finding.get("src_ip") or "-"
    if not finding.get("access_id"):
        return f"源 {src}（聚合）"
    path = finding.get("path") or ""
    if len(path) > _TARGET_PATH_LIMIT:
        path = path[:_TARGET_PATH_LIMIT] + "…"
    host = finding.get("host") or "-"
    return f"{src} → {finding.get('method') or '-'} {host}{path}"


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


def render_web_html(report: dict) -> str:
    """把 web 报告 dict 渲染成自包含 HTML（所有动态文本已转义）。"""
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
<title>Sec-AI Web 访问日志检测报告</title>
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
<h1>Sec-AI Web 访问日志检测报告</h1>
<p class="meta">报告 schema {_esc(report.get('schema_version'))} · 生成时间：{_esc(report.get('generated_at') or '—')}</p>
<p class="meta">检测规则：{_esc(detector.get('rule_count'))} 条 · 指纹 {_esc(detector.get('rules_fingerprint'))}</p>
<div class="summary">
<div class="card">记录<b>{_esc(summary.get('records', 0))}</b></div>
<div class="card">发现<b>{_esc(summary.get('findings', 0))}</b></div>
<div class="card">级别分布<b>{_esc(severity_text)}</b></div>
</div>
<table>
<thead><tr>
<th>级别</th><th>类别</th><th>理由</th><th>依据</th><th>请求</th><th>发现 ID</th><th>验证状态</th>
</tr></thead>
<tbody>
{''.join(rows) or '<tr><td colspan="7">无发现</td></tr>'}
</tbody>
</table>
<h2>合规参考映射</h2>
<p class="meta">{_esc(compliance.get('standard'))} · {_esc(compliance.get('note'))}</p>
<ul class="evidence">{''.join(compliance_items)}</ul>
<p class="note">{_esc(DISCLAIMER)}</p>
</body>
</html>
"""


def render_web_markdown(report: dict) -> str:
    """把 web 报告 dict 渲染成 Markdown（表格转义，不含原始行）。"""
    summary = report.get("summary") or {}
    detector = report.get("detector") or {}
    findings = report.get("findings") or []
    by_severity = summary.get("by_severity") or {}
    severity_text = "、".join(
        f"{key}×{value}" for key, value in sorted(by_severity.items())
    ) or "—"
    lines = [
        "# Sec-AI Web 访问日志检测报告",
        "",
        f"报告 schema {_md(report.get('schema_version'))} · "
        f"生成时间：{_md(report.get('generated_at') or '—')}",
        "",
        f"检测规则：{_md(detector.get('rule_count'))} 条 · "
        f"指纹 {_md(detector.get('rules_fingerprint'))}",
        "",
        "## 汇总",
        "",
        f"- 记录：{_md(summary.get('records', 0))} 条",
        f"- 发现：{_md(summary.get('findings', 0))} 条",
        f"- 级别分布：{_md(severity_text)}",
        "",
        "## 发现",
        "",
        "| 级别 | 类别 | 理由 | 依据 | 请求 | 发现 ID | 验证状态 |",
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
    "render_web_html",
    "render_web_markdown",
]
