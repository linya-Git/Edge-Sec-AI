"""目录扫描报告：把逐文件结果渲染成 Markdown / JSON / HTML / SARIF。

报告只做汇总与展示，不生成补丁、不写回源码。Markdown 中的代码上下文
与修复模板都按原文放进缩进代码块，避免被渲染成 HTML。

硬编码凭证的片段与模型建议在落盘前会掩码引号内的值，避免把口令原样写进报告。
"""
from __future__ import annotations

import html
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from engine.ingest.ingest import mask_secrets
from engine.ingest.redact import redact_quoted

DISCLAIMER = "仅供参考，需人工复核。"
SAFE_WORDING = "未发现已知风险"
ACTIONABLE = frozenset({"confirmed", "degraded"})
STATUS_LABELS = {
    "confirmed": "已确认",
    "degraded": "已降级",
    "false_positive": "已排除",
    "dropped": "无法判定",
}
SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVELS = {"confirmed": "error", "degraded": "warning"}


@dataclass
class FileReport:
    relative: str
    size: int = 0
    summary: dict = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)
    error: str | None = None


def summarize(results: list[FileReport]) -> dict:
    total = {
        "files": len(results),
        "files_with_findings": 0,
        "candidates": 0,
        "confirmed": 0,
        "degraded": 0,
        "false_positive": 0,
        "dropped": 0,
        "suppressed": 0,
        "unjudged": 0,
        "errors": 0,
        "known_confirmed": 0,
        "new_confirmed": 0,
    }
    for result in results:
        if result.error:
            total["errors"] += 1
            continue
        summary = result.summary or {}
        total["candidates"] += int(summary.get("total") or 0)
        total["confirmed"] += int(summary.get("confirmed") or 0)
        total["degraded"] += int(summary.get("degraded") or 0)
        total["false_positive"] += int(summary.get("false_positive") or 0)
        total["dropped"] += int(summary.get("dropped") or 0)
        total["suppressed"] += int(summary.get("suppressed") or 0)
        total["unjudged"] += int(summary.get("unjudged") or 0)
        if result.findings:
            total["files_with_findings"] += 1
        for item in result.findings:
            if item.get("status") != "confirmed":
                continue
            if item.get("known"):
                total["known_confirmed"] += 1
            else:
                total["new_confirmed"] += 1
    return total


def _inline(value: object) -> str:
    """行内文本安全：去换行，转义表格、尖括号与 Markdown 链接语法。"""
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    text = text.replace("`", "'").replace("|", "\\|")
    text = text.replace("[", "\\[").replace("]", "\\]")
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _redact_tree(value: object, *, full: bool) -> object:
    """递归掩码字典/列表里的字符串，用于验证建议这种嵌套结构。"""
    if isinstance(value, str):
        return _mask_text(value, full=full)
    if isinstance(value, list):
        return [_redact_tree(item, full=full) for item in value]
    if isinstance(value, dict):
        return {key: _redact_tree(item, full=full) for key, item in value.items()}
    return value


_TEXT_FIELDS = ("message", "note", "snippet", "advice")


def _mask_text(text: str, *, full: bool) -> str:
    """凭证类整段掩掉引号值；其余告警原文只掩 password/token 一类键值。

    非凭证类条目也可能在代码上下文里带出相邻的 `password = "..."`，
    所以所有条目都先过 mask_secrets；硬编码凭证条目再按引号整体掩码。
    """
    if full:
        return redact_quoted(text)
    return mask_secrets(text)


def _public_finding(finding: dict) -> dict:
    """落盘前的最后一道处理：所有告警文本都做凭证掩码，不只凭证类规则。"""
    item = dict(finding)
    full = item.get("vuln_type") == "硬编码凭证"
    for key in _TEXT_FIELDS:
        if isinstance(item.get(key), str):
            item[key] = _mask_text(item[key], full=full)
    if "verification" in item:
        item["verification"] = _redact_tree(item["verification"], full=full)
    return item


def _block(text: str) -> str:
    lines = str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join("    " + line if line else "    " for line in lines)


def _cell(value: object, *, code: bool = False) -> str:
    """Markdown 表格单元格：压成一行并转义竖线。

    code=True 用于放进代码 span 的载荷：只处理反引号（会提前结束 span），
    不转义 `<>&`，否则代码 span 会原样显示实体。其余文本按 `_inline` 消毒，
    避免 `<script>` 或 `[x](url)` 被渲染。
    """
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    if code:
        return text.replace("|", "\\|").replace("`", "'")
    return _inline(text)


def _size_human(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    if size >= 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size} B"


def _skipped_line(skipped: dict | None) -> str:
    skipped = skipped or {}
    labels = (
        ("too_large", "过大"),
        ("symlink", "符号链接"),
        ("unreadable", "不可读"),
    )
    parts = [f"{label} {int(skipped.get(key) or 0)}" for key, label in labels]
    return " / ".join(parts)


def render_markdown(
    *,
    root: str,
    results: list[FileReport],
    meta: dict | None = None,
    skipped: dict | None = None,
    truncated: bool = False,
    generated_at: str = "",
) -> str:
    meta = meta or {}
    summary = summarize(results)
    total_bytes = sum(item.size for item in results)
    confirmed_text = f"确认 {summary['confirmed']}"
    if meta.get("baseline"):
        confirmed_text += (
            f"（新增 {summary['new_confirmed']} · 已知 {summary['known_confirmed']}）"
        )
    out: list[str] = [
        "# Sec-AI 目录扫描报告",
        "",
        "> 只读分析，不执行被扫描代码；报告含代码上下文与修复模板，请按敏感资料保管。",
        f"> {DISCLAIMER}",
        "",
        "| 项 | 值 |",
        "| --- | --- |",
        f"| 扫描目录 | `{_inline(root)}` |",
        f"| 生成时间 | {_inline(generated_at or '—')} |",
        f"| 文件 | {summary['files']} 个，共 {_size_human(total_bytes)}"
        f"（跳过：{_skipped_line(skipped)}） |",
        f"| 规则 | {int(meta.get('rules') or 0)} 条"
        f" · 指纹 `{_inline(meta.get('rules_sha256') or '—')}` |",
        f"| 模型 | {_inline(meta.get('model') or '—')} |",
        *(
            [
                f"| 基线 | `{_inline(meta.get('baseline'))}`"
                f"（{int(meta.get('baseline_known') or 0)} 条已知指纹） |"
            ]
            if meta.get("baseline")
            else []
        ),
        f"| 结果 | {confirmed_text} · 降级 {summary['degraded']}"
        f" · 误报/排除 {summary['false_positive'] + summary['suppressed']}"
        f" · 无法判定 {summary['dropped']}"
        f" · 未研判 {summary['unjudged']} · 执行错误 {summary['errors']} |",
        "",
    ]
    if truncated:
        out += ["> 达到文件数或总大小上限，本次只扫描了清单中的文件。", ""]

    out += [
        "## 汇总",
        "",
        "| 文件 | 候选 | 确认 | 降级 | 状态 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for result in results:
        state = "执行错误" if result.error else "已扫描"
        out.append(
            f"| `{_inline(result.relative)}` | {int(result.summary.get('total') or 0)} "
            f"| {int(result.summary.get('confirmed') or 0)} "
            f"| {int(result.summary.get('degraded') or 0)} | {state} |"
        )
    if not results:
        out.append("| — | 0 | 0 | 0 | 无文件 |")
    out.append("")

    # 明细只列需要人工看的条目（确认/降级/执行错误）；误报、静态排除和
    # 未研判只进汇总计数，避免把“已排除”误读成“模型不可用”。
    detail = []
    for result in results:
        actionable = [
            _public_finding(item)
            for item in result.findings
            if item.get("status") in ACTIONABLE
        ]
        if actionable or result.error:
            detail.append((result, actionable))
    out += ["## 明细", ""]
    if not detail:
        excluded = (
            summary["false_positive"]
            + summary["suppressed"]
            + summary["dropped"]
            + summary["unjudged"]
        )
        extra = f"另有 {excluded} 条候选被排除、无法判定或未研判。" if excluded else ""
        out += [
            f"{SAFE_WORDING}。{extra}这只说明没有命中当前 5 类规则，不代表代码绝对安全。",
            "",
        ]
    for result, actionable in detail:
        out.append(f"### `{_inline(result.relative)}`")
        out.append("")
        if result.error:
            out += [f"执行错误：{_inline(result.error)}", ""]
        for finding in actionable:
            status = finding.get("status")
            label = STATUS_LABELS.get(status, "未知")
            if finding.get("known"):
                label += " · 已知"
            out.append(
                f"#### {int(finding.get('index') or 0)}. "
                f"{_inline(finding.get('vuln_type') or '未知类型')} · "
                f"第 {int(finding.get('line') or 0)} 行（{label}）"
            )
            out.append("")
            out.append(f"- 规则：`{_inline(finding.get('rule_id') or '—')}`")
            if finding.get("severity"):
                out.append(f"- 级别：{_inline(finding.get('severity'))}")
            if finding.get("message"):
                out.append(f"- 说明：{_inline(finding.get('message'))}")
            if finding.get("note"):
                out.append(f"- 判定：{_inline(finding.get('note'))}")
            if status == "degraded":
                out += [
                    "",
                    "模型不可用，已直接展示原始告警，未生成修复建议。",
                ]
            if finding.get("template"):
                out += [
                    "",
                    f"参考修复模板（{_inline(finding.get('template_note') or '—')}）：",
                    "",
                    _block(finding["template"]),
                ]
            if finding.get("advice"):
                out += [
                    "",
                    "模型建议（仅供参考，需人工复核）：",
                    "",
                    _block(finding["advice"]),
                ]
            verification = finding.get("verification")
            if verification:
                out += [
                    "",
                    "授权验证建议（仅限书面授权的资产与窗口，不自动攻击）：",
                    "",
                    f"- 范围：{_inline(verification.get('scope') or '')}",
                ]
                steps = verification.get("steps") or []
                if steps:
                    out += ["", "人工验证步骤：", ""]
                    out += [
                        f"{number}. {_inline(step)}"
                        for number, step in enumerate(steps, start=1)
                    ]
                probes = verification.get("probes") or []
                if probes:
                    out += ["", "无害探针示例：", "", "| 输入 | 预期 |", "| --- | --- |"]
                    out += [
                        f"| `{_cell(probe.get('probe') or '', code=True)}` "
                        f"| {_cell(probe.get('expect') or '')} |"
                        for probe in probes
                    ]
                cautions = verification.get("cautions") or []
                if cautions:
                    out += ["", "注意：", ""]
                    out += [f"- {_inline(caution)}" for caution in cautions]
                if verification.get("disclaimer"):
                    out += ["", f"> {_inline(verification['disclaimer'])}"]
            if finding.get("snippet"):
                out += [
                    "",
                    "代码上下文：",
                    "",
                    _block(finding["snippet"]),
                ]
            out += ["", f"> {DISCLAIMER}", ""]
    return "\n".join(out).rstrip() + "\n"


def build_json(
    *,
    root: str,
    results: list[FileReport],
    meta: dict | None = None,
    skipped: dict | None = None,
    truncated: bool = False,
    generated_at: str = "",
) -> dict:
    return {
        "tool": "sec-ai",
        "root": root,
        "generated_at": generated_at,
        "meta": meta or {},
        "skipped": skipped or {},
        "truncated": bool(truncated),
        "summary": summarize(results),
        "files": [
            {
                "path": result.relative,
                "size": result.size,
                "error": result.error,
                "summary": result.summary,
                "findings": [_public_finding(item) for item in result.findings],
            }
            for result in results
        ],
    }


def _sarif_uri(relative: str) -> str:
    path = str(relative)
    if os.sep == "\\":
        # 只在 Windows 上把路径分隔符换成 `/`；Linux 文件名里的反斜杠是合法字符。
        path = path.replace("\\", "/")
    return quote(path, safe="/")


def _sarif_base_uri(root: str) -> str | None:
    """把扫描根目录变成 file URI，供 SARIF 消费方解析相对路径。"""
    try:
        uri = Path(root).resolve().as_uri()
    except (OSError, ValueError, RuntimeError):
        return None
    return uri if uri.endswith("/") else uri + "/"


def _sarif_text(item: dict) -> str:
    """SARIF 消息只放类型与说明，不放代码片段；凭证类先掩码。"""
    parts = [str(item.get("vuln_type") or "未知类型")]
    detail = item.get("message") or item.get("note") or ""
    if detail:
        parts.append(str(detail))
    text = "：".join(parts)
    text = mask_secrets(text)
    if item.get("vuln_type") == "硬编码凭证":
        text = redact_quoted(text)
    return text


def build_sarif(
    *,
    root: str,
    results: list[FileReport],
    meta: dict | None = None,
    skipped: dict | None = None,
    truncated: bool = False,
    generated_at: str = "",
) -> dict:
    """生成 SARIF 2.1.0，供 CI/IDE 消费。

    只输出需要人工看的条目（确认/降级），不含代码片段、修复模板或模型建议；
    指纹放进标准的 `partialFingerprints`，便于与基线/去重工具对齐。
    """
    meta = meta or {}
    rules: dict[str, dict] = {}
    entries: list[dict] = []
    base_uri = _sarif_base_uri(root)

    for result in results:
        for raw in result.findings:
            item = _public_finding(raw)
            status = item.get("status")
            if status not in ACTIONABLE:
                continue
            rule_id = str(item.get("rule_id") or "secai-unknown")
            level = _SARIF_LEVELS.get(status, "warning")
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "shortDescription": {
                        "text": str(item.get("vuln_type") or "未知类型")
                    },
                    "defaultConfiguration": {"level": level},
                }
            line = item.get("line")
            start = line if isinstance(line, int) and line > 0 else 1
            end = item.get("end_line")
            end = end if isinstance(end, int) and end >= start else start
            artifact = {"uri": _sarif_uri(result.relative)}
            if base_uri:
                artifact["uriBaseId"] = "%SRCROOT%"
            entry: dict = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": _sarif_text(item)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": artifact,
                            "region": {"startLine": start, "endLine": end},
                        }
                    }
                ],
                "properties": {
                    "status": status,
                    "vulnType": str(item.get("vuln_type") or ""),
                    "known": bool(item.get("known")),
                },
            }
            if meta.get("baseline"):
                entry["baselineState"] = "unchanged" if item.get("known") else "new"
            if item.get("fingerprint"):
                entry["partialFingerprints"] = {
                    "secaiFingerprint/v1": str(item["fingerprint"])
                }
            entries.append(entry)

    ordered = [rules[key] for key in sorted(rules)]
    index = {rule["id"]: position for position, rule in enumerate(ordered)}
    for entry in entries:
        entry["ruleIndex"] = index[entry["ruleId"]]

    properties: dict = {
        "root": str(root),
        "generatedAt": generated_at,
        "rules": int(meta.get("rules") or 0),
        "rulesSha256": str(meta.get("rules_sha256") or ""),
        "model": str(meta.get("model") or ""),
        "truncated": bool(truncated),
        "skipped": skipped or {},
    }
    if meta.get("baseline"):
        properties["baseline"] = str(meta.get("baseline"))
        properties["baselineKnown"] = int(meta.get("baseline_known") or 0)

    notifications = []
    if truncated:
        notifications.append(
            {
                "level": "warning",
                "message": {"text": "扫描达到文件数或总大小上限，结果不完整。"},
            }
        )
    skipped_count = sum(
        value for value in (skipped or {}).values() if isinstance(value, int)
    )
    if skipped_count:
        notifications.append(
            {
                "level": "warning",
                "message": {
                    "text": f"有 {skipped_count} 个文件/目录被跳过（过大、符号链接或不可读），结果可能不完整。"
                },
            }
        )
    invocation: dict = {
        "executionSuccessful": not any(result.error for result in results)
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    run: dict = {
        "tool": {"driver": {"name": "Sec-AI", "rules": ordered}},
        "invocations": [invocation],
        "results": entries,
        "properties": properties,
    }
    if base_uri:
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": base_uri}}
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }


_HTML_STYLE = """
:root {
  --ink: #37352f; --paper: #f7f6f3; --white: #fff; --hairline: #e9e7e4;
  --muted: rgba(55,53,47,.62); --red: #eb5757; --amber: #8a6d3b;
  --amber-bg: #fbf6ec; --green: #2f6f4f; --green-bg: #eef5f0;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
    "Microsoft YaHei", sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--paper); color: var(--ink);
  font: 15px/1.6 var(--sans); }
main { max-width: 960px; margin: 0 auto; padding: 40px 24px 64px; }
h1 { font-size: 26px; margin: 0 0 12px; }
h2 { font-size: 19px; margin: 36px 0 12px; padding-bottom: 8px;
  border-bottom: 1px solid var(--hairline); }
h3 { font-size: 16px; margin: 24px 0 8px; }
h4 { font-size: 15px; margin: 20px 0 8px; }
h5 { font-size: 13px; margin: 16px 0 6px; color: var(--muted);
  font-weight: 600; }
p { margin: 8px 0; }
.notice { color: var(--muted); font-size: 13px; margin: 4px 0; }
.meta { background: var(--white); border: 1px solid var(--hairline);
  border-radius: 6px; padding: 16px 20px; margin: 20px 0; }
.meta dl { display: grid; grid-template-columns: 110px 1fr; gap: 6px 16px;
  margin: 0; }
.meta dt { color: var(--muted); font-size: 13px; }
.meta dd { margin: 0; overflow-wrap: anywhere; }
.stats { display: flex; flex-wrap: wrap; gap: 12px; margin: 12px 0 20px; }
.stat { background: var(--white); border: 1px solid var(--hairline);
  border-radius: 6px; padding: 12px 18px; min-width: 120px; }
.stat .num { display: block; font-size: 22px; font-weight: 600; }
.stat .label { color: var(--muted); font-size: 12px; }
table { width: 100%; border-collapse: collapse; background: var(--white);
  border: 1px solid var(--hairline); border-radius: 6px; overflow: hidden;
  font-size: 14px; }
th, td { text-align: left; padding: 8px 12px;
  border-bottom: 1px solid var(--hairline); }
th { background: var(--paper); font-weight: 600; font-size: 13px; }
tr:last-child td { border-bottom: 0; }
code, pre { font-family: var(--mono); font-size: 12.5px; }
pre { background: var(--paper); border: 1px solid var(--hairline);
  border-radius: 6px; padding: 12px 14px; overflow-x: auto; margin: 6px 0; }
.finding { background: var(--white); border: 1px solid var(--hairline);
  border-radius: 6px; padding: 16px 20px; margin: 14px 0; }
.badge { display: inline-block; font-size: 11px; font-weight: 600;
  padding: 1px 8px; border-radius: 10px; margin-right: 6px;
  vertical-align: 2px; }
.badge.confirmed { color: var(--red); background: #fdf1f1; }
.badge.degraded { color: var(--amber); background: var(--amber-bg); }
.badge.known { color: #6b6b6b; background: #f1f0ee; }
.facts { display: grid; grid-template-columns: 64px 1fr; gap: 4px 12px;
  margin: 8px 0; font-size: 13px; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.clean { background: var(--green-bg); border: 1px solid #d7e6dc;
  border-radius: 6px; padding: 14px 18px; color: var(--green); }
.error { color: var(--red); }
.disclaimer { color: var(--muted); font-size: 12px; margin-top: 12px; }
.verify { border: 1px solid var(--hairline); border-radius: 6px;
  padding: 10px 16px 14px; margin: 12px 0; background: var(--paper); }
.verify ol, .verify ul { margin: 6px 0; padding-left: 22px; }
.verify li { margin: 2px 0; }
footer { margin-top: 48px; color: var(--muted); font-size: 12px;
  border-top: 1px solid var(--hairline); padding-top: 12px; }
@media print { body { background: #fff; } .finding, tr { break-inside: avoid; } }
""".strip()


def _h(value: object) -> str:
    return html.escape(str(value), quote=True)


def _code(text: str) -> str:
    return f"<pre><code>{_h(text)}</code></pre>"


def _render_meta(
    *,
    root: str,
    summary: dict,
    total_bytes: int,
    meta: dict,
    skipped: dict | None,
    generated_at: str,
    truncated: bool,
) -> list[str]:
    parts = [
        '<section class="meta"><dl>',
        f"<dt>扫描目录</dt><dd><code>{_h(root)}</code></dd>",
        f"<dt>生成时间</dt><dd>{_h(generated_at or '—')}</dd>",
        f"<dt>文件</dt><dd>{summary['files']} 个，共 {_h(_size_human(total_bytes))}"
        f"（跳过：{_h(_skipped_line(skipped))}）</dd>",
        f"<dt>规则</dt><dd>{int(meta.get('rules') or 0)} 条 · 指纹 "
        f"<code>{_h(meta.get('rules_sha256') or '—')}</code></dd>",
        f"<dt>模型</dt><dd>{_h(meta.get('model') or '—')}</dd>",
    ]
    if meta.get("baseline"):
        parts.append(
            f"<dt>基线</dt><dd><code>{_h(meta.get('baseline'))}</code>"
            f"（{int(meta.get('baseline_known') or 0)} 条已知指纹）</dd>"
        )
    parts.append("</dl></section>")
    if truncated:
        parts.append(
            '<p class="notice">达到文件数或总大小上限，本次只扫描了清单中的文件。</p>'
        )
    return parts


def _render_summary(summary: dict, meta: dict) -> list[str]:
    parts = [
        "<h2>汇总</h2>",
        '<div class="stats">',
        f'<div class="stat"><span class="num">{summary["confirmed"]}</span>'
        '<span class="label">确认</span></div>',
    ]
    if meta.get("baseline"):
        parts.append(
            f'<div class="stat"><span class="num">{summary["new_confirmed"]}</span>'
            '<span class="label">新增确认</span></div>'
        )
    parts += [
        f'<div class="stat"><span class="num">{summary["degraded"]}</span>'
        '<span class="label">降级</span></div>',
        f'<div class="stat"><span class="num">'
        f'{summary["false_positive"] + summary["suppressed"]}</span>'
        '<span class="label">误报/排除</span></div>',
        f'<div class="stat"><span class="num">{summary["dropped"]}</span>'
        '<span class="label">无法判定</span></div>',
        f'<div class="stat"><span class="num">{summary["unjudged"]}</span>'
        '<span class="label">未研判</span></div>',
        f'<div class="stat"><span class="num">{summary["errors"]}</span>'
        '<span class="label">执行错误</span></div>',
        "</div>",
    ]
    return parts


def _render_file_table(results: list[FileReport]) -> list[str]:
    parts = [
        "<table><thead><tr><th>文件</th><th>候选</th><th>确认</th>"
        "<th>降级</th><th>状态</th></tr></thead><tbody>",
    ]
    for result in results:
        state = "执行错误" if result.error else "已扫描"
        parts.append(
            f"<tr><td><code>{_h(result.relative)}</code></td>"
            f"<td>{int(result.summary.get('total') or 0)}</td>"
            f"<td>{int(result.summary.get('confirmed') or 0)}</td>"
            f"<td>{int(result.summary.get('degraded') or 0)}</td>"
            f"<td>{state}</td></tr>"
        )
    if not results:
        parts.append('<tr><td colspan="5">无文件</td></tr>')
    parts.append("</tbody></table>")
    return parts


def _render_verification(verification: dict) -> list[str]:
    parts = [
        '<div class="verify">',
        "<h5>授权验证建议（仅限书面授权的资产与窗口，不自动攻击）</h5>",
    ]
    if verification.get("scope"):
        parts.append(f'<p class="notice">{_h(verification["scope"])}</p>')
    steps = verification.get("steps") or []
    if steps:
        parts.append("<h5>人工验证步骤</h5>")
        parts.append("<ol>")
        parts += [f"<li>{_h(step)}</li>" for step in steps]
        parts.append("</ol>")
    probes = verification.get("probes") or []
    if probes:
        parts.append(
            "<table><thead><tr><th>输入</th><th>预期</th></tr></thead><tbody>"
        )
        for probe in probes:
            parts.append(
                f"<tr><td><code>{_h(probe.get('probe') or '')}</code></td>"
                f"<td>{_h(probe.get('expect') or '')}</td></tr>"
            )
        parts.append("</tbody></table>")
    cautions = verification.get("cautions") or []
    if cautions:
        parts.append("<ul>")
        parts += [f"<li>{_h(caution)}</li>" for caution in cautions]
        parts.append("</ul>")
    if verification.get("disclaimer"):
        parts.append(f'<p class="disclaimer">{_h(verification["disclaimer"])}</p>')
    parts.append("</div>")
    return parts


def _render_finding(finding: dict) -> list[str]:
    status = finding.get("status")
    label = STATUS_LABELS.get(status, "未知")
    css = "confirmed" if status == "confirmed" else "degraded"
    known_badge = (
        '<span class="badge known">已知</span>' if finding.get("known") else ""
    )
    parts = [
        '<article class="finding">',
        f'<h4><span class="badge {css}">{_h(label)}</span>'
        f"{known_badge}"
        f"{_h(finding.get('vuln_type') or '未知类型')} · "
        f"第 {int(finding.get('line') or 0)} 行</h4>",
        '<dl class="facts">',
        f"<dt>规则</dt><dd><code>{_h(finding.get('rule_id') or '—')}</code></dd>",
    ]
    if finding.get("severity"):
        parts.append(f"<dt>级别</dt><dd>{_h(finding.get('severity'))}</dd>")
    if finding.get("message"):
        parts.append(f"<dt>说明</dt><dd>{_h(finding.get('message'))}</dd>")
    if finding.get("note"):
        parts.append(f"<dt>判定</dt><dd>{_h(finding.get('note'))}</dd>")
    parts.append("</dl>")
    if status == "degraded":
        parts.append(
            '<p class="notice">模型不可用，已直接展示原始告警，未生成修复建议。</p>'
        )
    if finding.get("template"):
        parts.append(f"<h5>参考修复模板（{_h(finding.get('template_note') or '—')}）</h5>")
        parts.append(_code(finding["template"]))
    if finding.get("advice"):
        parts.append("<h5>模型建议（仅供参考，需人工复核）</h5>")
        parts.append(_code(finding["advice"]))
    if finding.get("verification"):
        parts += _render_verification(finding["verification"])
    if finding.get("snippet"):
        parts.append("<h5>代码上下文</h5>")
        parts.append(_code(finding["snippet"]))
    parts.append(f'<p class="disclaimer">{_h(DISCLAIMER)}</p>')
    parts.append("</article>")
    return parts


def _render_detail(detail: list[tuple[FileReport, list[dict]]], summary: dict) -> list[str]:
    parts = ["<h2>明细</h2>"]
    if not detail:
        excluded = (
            summary["false_positive"]
            + summary["suppressed"]
            + summary["dropped"]
            + summary["unjudged"]
        )
        extra = f"另有 {excluded} 条候选被排除、无法判定或未研判。" if excluded else ""
        parts.append(
            f'<p class="clean">{_h(SAFE_WORDING)}。{_h(extra)}'
            "这只说明没有命中当前 5 类规则，不代表代码绝对安全。</p>"
        )
    for result, actionable in detail:
        parts.append(f"<section><h3><code>{_h(result.relative)}</code></h3>")
        if result.error:
            parts.append(f'<p class="error">执行错误：{_h(result.error)}</p>')
        for finding in actionable:
            parts += _render_finding(finding)
        parts.append("</section>")
    return parts


def render_html(
    *,
    root: str,
    results: list[FileReport],
    meta: dict | None = None,
    skipped: dict | None = None,
    truncated: bool = False,
    generated_at: str = "",
) -> str:
    """自包含 HTML：无脚本、无外链，所有文本转义后内联。"""
    meta = meta or {}
    summary = summarize(results)
    total_bytes = sum(item.size for item in results)

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="zh-CN">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; "
        "img-src 'none'; base-uri 'none'; form-action 'none'\">",
        "<title>Sec-AI 目录扫描报告</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body><main>",
        "<h1>Sec-AI 目录扫描报告</h1>",
        '<p class="notice">只读分析，不执行被扫描代码；报告含代码上下文与修复模板，'
        "请按敏感资料保管。</p>",
        f'<p class="notice">{_h(DISCLAIMER)}</p>',
    ]
    parts += _render_meta(
        root=root,
        summary=summary,
        total_bytes=total_bytes,
        meta=meta,
        skipped=skipped,
        generated_at=generated_at,
        truncated=truncated,
    )
    parts += _render_summary(summary, meta)
    parts += _render_file_table(results)

    detail = []
    for result in results:
        actionable = [
            _public_finding(item)
            for item in result.findings
            if item.get("status") in ACTIONABLE
        ]
        if actionable or result.error:
            detail.append((result, actionable))

    parts += _render_detail(detail, summary)
    parts += [
        "<footer>由 Sec-AI 本地生成 · 报告含源码上下文，请按敏感资料保管。</footer>",
        "</main></body></html>",
    ]
    return "\n".join(parts) + "\n"
