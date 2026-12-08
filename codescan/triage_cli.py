#!/usr/bin/env python3
"""离线告警研判 CLI（代码漏洞线的告警研判入口）：告警日志 → 掩码 → 小模型研判 → 核查报告。

只读：不连接告警里的地址、不执行告警里的命令、不写回输入文件。
只输出研判建议与人工核查步骤，不提供自动封禁/删除/攻击动作。
报告默认写到当前目录；若输入文件与报告同目录，不阻止（不写回输入文件本身）。

支持的输入：JSON 数组 / {"alerts": [...]} / JSONL / 纯文本行。
用法：
    python3 -m engine.main triage alerts.json --out /tmp/triage.md
    python3 -m engine.main triage alerts.jsonl --format json --no-llm --out /tmp/triage.json
    cat alerts.log | python3 -m engine.main triage - --no-llm
    python3 -m engine.main triage alerts.json --max-alerts 20 --force

退出码：0 成功；1 有告警研判为疑似真实（或 --strict 下需人工复核）；2 参数/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from codescan.triage import (  # noqa: E402
    MAX_ALERTS,
    MAX_ALERT_CHARS,
    VERDICT_LABELS,
    TriageResult,
    parse_alerts,
    rule_hint,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

MAX_INPUT_BYTES = 5_000_000  # 5 MB：CLI 面向单份告警导出，防止一次塞爆内存/提示词


class CliError(RuntimeError):
    """参数或输出路径不合法。"""


class _NoModelTriage:
    """--no-llm：只做确定性解析，不假装判过。"""

    def triage(self, alert_text: str, hint: str = "") -> TriageResult:
        return TriageResult(
            verdict="unknown",
            summary="未启用模型研判（--no-llm）。",
            note="告警已掩码并解析；结论需启用模型或人工复核。",
            degraded=True,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codescan.triage_cli",
        description="Sec-AI 离线告警研判（只读）：解析 → 掩码 → 规则提示 → 小模型 → 人工核查建议。",
        epilog="退出码：0 成功；1 有疑似真实告警（或 --strict 下需人工复核）；2 参数/IO 错误。",
    )
    parser.add_argument("input", help="告警文件路径（JSON/JSONL/文本），- 表示标准输入")
    parser.add_argument("--out", help="报告路径（默认写到当前目录）")
    parser.add_argument("--format", choices=("md", "json"), help="报告格式（默认按 --out 后缀）")
    parser.add_argument("--no-llm", action="store_true", help="不调用模型，全部标为降级")
    parser.add_argument(
        "--max-alerts", type=int, default=MAX_ALERTS, help=f"最多研判条数（默认 {MAX_ALERTS}）"
    )
    parser.add_argument(
        "--max-alert-chars",
        type=int,
        default=MAX_ALERT_CHARS,
        help=f"单条告警字符上限（默认 {MAX_ALERT_CHARS}）",
    )
    parser.add_argument("--strict", action="store_true", help="有疑似真实或需人工复核时退出码为 1")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的报告")
    parser.add_argument("--quiet", action="store_true", help="不打印逐条进度")
    return parser


def _read_input(path: str) -> str:
    if path == "-":
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    else:
        source = Path(path).expanduser()
        try:
            raw = source.read_bytes()[: MAX_INPUT_BYTES + 1]
        except OSError as exc:
            raise CliError(f"无法读取告警文件：{exc}") from exc
    if len(raw) > MAX_INPUT_BYTES:
        raise CliError(f"告警文件超过 {MAX_INPUT_BYTES} 字节，请先拆分后再研判")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CliError(f"告警文件不是 UTF-8 编码：{exc}") from exc


def _default_out(fmt: str, now: datetime) -> Path:
    return Path.cwd() / f"secai-triage-{now:%Y%m%d-%H%M%S}.{fmt}"


def _write_report(path: Path, text: str, *, force: bool) -> None:
    if path.is_symlink():
        raise CliError(f"拒绝写入符号链接：{path}")
    if path.exists() and not force:
        raise CliError(f"报告已存在：{path}（用 --force 覆盖）")
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_TRUNC if force else os.O_EXCL
    fd = os.open(path, flags, 0o640)
    try:
        os.fchmod(fd, 0o640)
        payload = text.encode("utf-8")
        while payload:
            written = os.write(fd, payload)
            payload = payload[written:]
    finally:
        os.close(fd)


def _md_cell(value: Any) -> str:
    """表格单元格转义换行和管道；代码块内容单独按围栏转义。"""
    return str(value or "-").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _md_code_block(value: Any) -> str:
    """用足够长的围栏包住告警原文，防止内容里的 ``` 提前闭合。"""
    text = str(value or "")
    longest = max((len(m.group(0)) for m in re.finditer(r"`{3,}", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def render_markdown(
    results: list[dict],
    *,
    input_name: str,
    model: str,
    total: int,
    truncated: bool,
    now: datetime,
) -> str:
    lines = [
        "# Sec-AI 告警研判报告",
        "",
        f"- 输入：{input_name}",
        f"- 时间：{now.isoformat(timespec='seconds')}",
        f"- 告警条数：{len(results)} / 解析 {total}" + ("（已截断）" if truncated else ""),
        f"- 模型：{model}",
        "- 结论仅供参考，需人工复核；本报告不执行任何处置动作。",
        "",
        "| # | 来源 | 研判 | 级别 | 类别 | 摘要 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in results:
        alert = row["alert"]
        verdict = row["result"]
        cells = [
            str(alert["index"]),
            _md_cell(alert["source"]),
            _md_cell(VERDICT_LABELS.get(verdict["verdict"], "无法判定")),
            _md_cell(verdict["severity"]),
            _md_cell(verdict["category"]),
            _md_cell(verdict["summary"]),
        ]
        lines.append("| " + " | ".join(cells) + " |")

    for row in results:
        alert = row["alert"]
        verdict = row["result"]
        lines.extend(
            [
                "",
                f"## {alert['index']}. {alert['source'] or '未知来源'}",
                "",
                f"- 原始级别：{alert['severity'] or '未知'}；时间：{alert['timestamp'] or '未知'}",
                f"- 规则提示：{_md_cell(row['hint'])}",
                f"- 研判：{VERDICT_LABELS.get(verdict['verdict'], '无法判定')}"
                f"（{_md_cell(verdict['severity'])}；{_md_cell(verdict['category'])}）",
                f"- 摘要：{_md_cell(verdict['summary'])}",
                f"- 延迟：{verdict['latency_ms']} ms"
                + ("；已降级" if verdict["degraded"] else ""),
                "",
                "人工核查步骤：",
            ]
        )
        if verdict["actions"]:
            lines.extend(f"{i}. {action}" for i, action in enumerate(verdict["actions"], 1))
        else:
            lines.append("- （模型未给出步骤，请按现场流程人工复核）")
        if verdict["note"]:
            lines.extend(["", f"> 备注：{_md_cell(verdict['note'])}"])
        lines.extend(["", _md_code_block(alert["message"])])
    return "\n".join(lines) + "\n"


def run(
    args: argparse.Namespace,
    *,
    triage=None,
    now: datetime | None = None,
    stdin: str | None = None,
) -> int:
    now = now or datetime.now()
    try:
        text = stdin if stdin is not None else _read_input(args.input)
    except CliError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    alerts = parse_alerts(text, max_alerts=args.max_alerts, max_alert_chars=args.max_alert_chars)
    if not alerts:
        print("错误：未解析到任何告警", file=sys.stderr)
        return EXIT_USAGE
    truncated = len(parse_alerts(text, max_alerts=args.max_alerts + 1)) > len(alerts)
    if truncated and not args.quiet:
        print(f"提示：告警超过 {args.max_alerts} 条，已截断", file=sys.stderr)

    if triage is None:
        if args.no_llm:
            triage = _NoModelTriage().triage
        else:
            from codescan.llm import OllamaClient

            triage = OllamaClient().triage

    suffix = (args.out or "").lower()
    fmt = args.format or ("json" if suffix.endswith(".json") else "md")
    out_path = Path(args.out) if args.out else _default_out(fmt, now)
    try:
        if out_path.is_symlink():
            raise CliError(f"拒绝写入符号链接：{out_path}")
        if out_path.exists() and not args.force:
            raise CliError(f"报告已存在：{out_path}（用 --force 覆盖）")
    except CliError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    results: list[dict] = []
    for alert in alerts:
        hint_pair = rule_hint(alert)
        hint = f"{hint_pair[0]}（{hint_pair[1]}）" if hint_pair else ""
        result = triage(alert.text(), hint)
        if not args.quiet:
            print(f"[{alert.index}/{len(alerts)}] {VERDICT_LABELS.get(result.verdict, '无法判定')}")
        results.append(
            {
                "alert": {
                    "index": alert.index,
                    "source": alert.source,
                    "severity": alert.severity,
                    "timestamp": alert.timestamp,
                    "message": alert.message,
                },
                "hint": hint,
                "result": result.to_dict(),
            }
        )

    if args.no_llm or isinstance(triage, _NoModelTriage):
        model = "未启用（--no-llm）"
    else:
        owner = getattr(triage, "__self__", None)
        model = getattr(owner, "model", "未知")
    payload = {
        "input": args.input,
        "generated_at": now.isoformat(timespec="seconds"),
        "model": model,
        "total": len(alerts),
        "truncated": truncated,
        "disclaimer": "研判结果仅供参考，需人工复核；不执行任何处置动作。",
        "results": results,
    }
    report = (
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        if fmt == "json"
        else render_markdown(
            results,
            input_name=args.input,
            model=model,
            total=len(alerts),
            truncated=truncated,
            now=now,
        )
    )
    try:
        _write_report(out_path, report, force=args.force)
    except (CliError, OSError) as exc:
        print(f"错误：写入报告失败：{exc}", file=sys.stderr)
        return EXIT_USAGE

    print(f"报告已写入：{out_path}")
    verdicts = {row["result"]["verdict"] for row in results}
    if "true_positive" in verdicts or (args.strict and "needs_review" in verdicts):
        return EXIT_FINDINGS
    return EXIT_OK


def main() -> int:
    args = build_parser().parse_args()
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
