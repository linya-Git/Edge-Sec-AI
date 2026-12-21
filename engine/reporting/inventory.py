"""被动发现快照报告渲染：把 inventory JSON 报告渲染成自包含 HTML / Markdown。

口径：
- 只渲染元数据（设备、端口、协议、规则命中、契约 ID），不含快照原始行；
- HTML 自包含（内联样式、无外部资源），所有动态文本做 HTML 转义；
- Markdown 表格转义竖线与 HTML 括号；
- 合规参考映射明确标注“参考映射，非合规结论”。
"""
from __future__ import annotations

import html

from engine.reporting.compliance import build_inventory_compliance

DISCLAIMER = "被动发现结果仅供参考，需人工复核；不主动探测，不执行处置。报告只含元数据。"


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _md(value) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _compliance(report: dict) -> dict:
    return report.get("compliance") or build_inventory_compliance(
        report.get("devices") or [])


def _baseline_html(detector: dict) -> str:
    baseline = detector.get("baseline") or {}
    if not baseline.get("enabled"):
        return '<p class="meta">基线对比：未启用</p>'
    return (
        '<p class="meta">基线对比：'
        f"{_esc(baseline.get('devices'))} 台设备 · "
        f"漂移规则 {_esc(baseline.get('rule_count'))} 条 · "
        f"指纹 {_esc(baseline.get('rules_fingerprint') or '—')}</p>"
    )


def _baseline_md(detector: dict) -> str:
    baseline = detector.get("baseline") or {}
    if not baseline.get("enabled"):
        return "基线对比：未启用"
    return (
        "基线对比："
        f"{_md(baseline.get('devices'))} 台设备 · "
        f"漂移规则 {_md(baseline.get('rule_count'))} 条 · "
        f"指纹 {_md(baseline.get('rules_fingerprint') or '—')}"
    )


def render_inventory_html(report: dict) -> str:
    """把 inventory 报告 dict 渲染成自包含 HTML（所有动态文本已转义）。"""
    summary = report.get("summary") or {}
    detector = report.get("detector") or {}
    devices = report.get("devices") or []
    rows = []
    for device in devices:
        obs = device.get("observation") or {}
        findings = device.get("findings") or []
        finding_items = []
        for finding in findings:
            finding_items.append(
                "<li>"
                f"[{_esc(finding.get('severity'))}] "
                f"{_esc(finding.get('category'))}："
                f"{_esc(finding.get('reason'))}"
                f"（{_esc(finding.get('evidence'))}）· "
                f"{_esc(finding.get('finding_id'))} · "
                f"{_esc(finding.get('verification_status'))}"
                "</li>"
            )
        findings_html = (
            f"<ul class=\"findings\">{''.join(finding_items)}</ul>"
            if finding_items else "<span class=\"meta\">无发现</span>"
        )
        rows.append(
            "<tr>"
            f"<td>{_esc(obs.get('ip'))}</td>"
            f"<td>{_esc(obs.get('device_class') or '—')}</td>"
            f"<td>{_esc(obs.get('vendor') or '—')}</td>"
            f"<td>{_esc(obs.get('observation_id'))}</td>"
            f"<td>{_esc(len(findings))}</td>"
            f"<td>{findings_html}</td>"
            "</tr>"
        )
    compliance = _compliance(report)
    compliance_items = []
    for title, entry in (compliance.get("controls") or {}).items():
        categories = "、".join(entry.get("categories") or [])
        compliance_items.append(
            f"<li>{_esc(title)}：{_esc(entry.get('count'))} 条"
            f"（{_esc(categories or '—')}）</li>"
        )
    if compliance.get("unmapped_categories"):
        compliance_items.append(
            "<li>未映射类别："
            f"{_esc('、'.join(compliance.get('unmapped_categories') or []))}</li>"
        )
    if not compliance_items:
        compliance_items.append("<li>无映射</li>")
    by_severity = summary.get("by_severity") or {}
    severity_text = "、".join(
        f"{key}×{value}" for key, value in sorted(by_severity.items())
    ) or "—"
    detector_line = (
        f"<p class=\"meta\">检测规则：{_esc(detector.get('rule_count'))} 条 · "
        f"指纹 {_esc(detector.get('rules_fingerprint'))}</p>"
        f"{_baseline_html(detector)}"
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Sec-AI 被动发现报告</title>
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
.findings {{ margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.6; }}
.note {{ color: #57606a; font-size: 12px; margin-top: 16px; }}
h2 {{ font-size: 16px; margin-top: 20px; }}
.evidence {{ font-size: 13px; line-height: 1.6; }}
</style>
</head>
<body>
<h1>Sec-AI 被动发现报告</h1>
<p class="meta">报告 schema {_esc(report.get('schema_version'))} · 生成时间：{_esc(report.get('generated_at') or '—')}</p>
{detector_line}
<div class="summary">
<div class="card">设备<b>{_esc(summary.get('devices', 0))}</b></div>
<div class="card">发现<b>{_esc(summary.get('findings', 0))}</b></div>
<div class="card">级别分布<b>{_esc(severity_text)}</b></div>
</div>
<table>
<thead><tr>
<th>设备 IP</th><th>类别</th><th>厂商</th><th>观测 ID</th><th>发现数</th><th>发现</th>
</tr></thead>
<tbody>
{''.join(rows) or '<tr><td colspan="6">无设备</td></tr>'}
</tbody>
</table>
<h2>合规参考映射</h2>
<p class="meta">{_esc(compliance.get('standard'))} · {_esc(compliance.get('note'))}</p>
<ul class="evidence">{''.join(compliance_items)}</ul>
<p class="note">{_esc(DISCLAIMER)}</p>
</body>
</html>
"""


def render_inventory_markdown(report: dict) -> str:
    """把 inventory 报告 dict 渲染成 Markdown（表格转义，不含原始行）。"""
    summary = report.get("summary") or {}
    detector = report.get("detector") or {}
    devices = report.get("devices") or []
    by_severity = summary.get("by_severity") or {}
    severity_text = "、".join(
        f"{key}×{value}" for key, value in sorted(by_severity.items())
    ) or "—"
    lines = [
        "# Sec-AI 被动发现报告",
        "",
        f"报告 schema {_md(report.get('schema_version'))} · "
        f"生成时间：{_md(report.get('generated_at') or '—')}",
        "",
    ]
    if detector:
        lines.append(
            f"检测规则：{_md(detector.get('rule_count'))} 条 · "
            f"指纹 {_md(detector.get('rules_fingerprint'))}"
        )
        lines.append(_baseline_md(detector))
        lines.append("")
    lines.extend([
        "## 汇总",
        "",
        f"- 设备：{_md(summary.get('devices', 0))} 台",
        f"- 发现：{_md(summary.get('findings', 0))} 条",
        f"- 级别分布：{_md(severity_text)}",
        "",
        "## 设备",
        "",
        "| 设备 IP | 类别 | 厂商 | 观测 ID | 发现数 |",
        "| --- | --- | --- | --- | --- |",
    ])
    for device in devices:
        obs = device.get("observation") or {}
        findings = device.get("findings") or []
        cells = [
            obs.get("ip"),
            obs.get("device_class") or "—",
            obs.get("vendor") or "—",
            obs.get("observation_id"),
            len(findings),
        ]
        lines.append("| " + " | ".join(_md(cell) for cell in cells) + " |")
    if not devices:
        lines.append("| 无设备 |  |  |  |  |")
    lines.extend(["", "## 发现", ""])
    finding_lines = 0
    for device in devices:
        obs = device.get("observation") or {}
        for finding in device.get("findings") or []:
            lines.append(
                f"- {_md(obs.get('ip'))} · [{_md(finding.get('severity'))}] "
                f"{_md(finding.get('category'))}：{_md(finding.get('reason'))}"
                f"（{_md(finding.get('evidence'))}）· "
                f"{_md(finding.get('finding_id'))} · "
                f"{_md(finding.get('verification_status'))}"
            )
            finding_lines += 1
    if not finding_lines:
        lines.append("- 无发现")
    compliance = _compliance(report)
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
            f"- {_md(title)}：{_md(entry.get('count'))} 条"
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
    lines.extend(["", f"> {_md(DISCLAIMER)}", ""])
    return "\n".join(lines)


__all__ = [
    "DISCLAIMER",
    "render_inventory_html",
    "render_inventory_markdown",
]
