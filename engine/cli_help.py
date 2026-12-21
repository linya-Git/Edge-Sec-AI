"""命令行总览与帮助：让用户先看到“能做什么”，再进入具体子命令。

只负责文本渲染与命令名提示，不导入检测逻辑，不做参数校验；具体参数仍以各
子命令的 argparse 解析器为准。
"""
from __future__ import annotations

import difflib
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from engine import __version__

VERSION = f"Edge Security AI V{__version__}"


@dataclass(frozen=True)
class Command:
    name: str
    summary: str
    usage: str
    detail: str
    group: str
    example: str = ""
    is_default: bool = False
    hint_topic: bool = True


COMMANDS: tuple[Command, ...] = (
    Command(
        "demo", "一键体验（推荐第一次使用）",
        "python3 -m engine demo [--out-html PATH] [--out-md PATH] [--json]",
        "用内置合成示例跑通全部离线域，生成一份统一 HTML 报告；只读、离线、不执行处置。",
        "日常入口", "python3 -m engine demo",
    ),
    Command(
        "gui", "桌面一键体验（按钮启动）",
        "python3 -m engine gui [--no-browser]",
        "打开一个小窗口，点击“开始演示”后用内置示例跑通全部域，并自动打开 HTML 报告。",
        "日常入口", "python3 -m engine gui",
    ),
    Command(
        "alert", "告警研判（默认模式）",
        "python3 -m engine.main <告警文件> [--backend cpu|ollama|rknn|gbdt] [--follow] [--json]",
        "规则检测 → 小模型研判 → 干跑处置建议；只出命令文本，不执行、不做全自动。",
        "日常入口", "python3 -m engine.main examples/sample-alerts.jsonl --backend cpu",
        is_default=True, hint_topic=False,
    ),
    Command(
        "scan", "代码漏洞扫描",
        "python3 -m engine.main scan <目录> [--out ...] [--no-llm]",
        "Semgrep/Bandit 粗筛 + 规则/模型研判，不改代码、不执行被扫程序。",
        "日常入口", "python3 -m engine.main scan examples/vulnerable --no-llm",
    ),
    Command(
        "triage", "离线告警研判",
        "python3 -m engine.main triage <告警文件> [--no-llm] [--out ...]",
        "告警导出 → 掩码 → 规则提示 → 小模型研判 → 人工核查报告。",
        "日常入口", "python3 -m engine.main triage examples/sample-alerts.jsonl --no-llm",
    ),
    Command(
        "case", "单条告警案件工作流",
        "python3 -m engine.main case <告警文件> [--trace PATH] | case --replay TRACE",
        "把单条告警装成带证据链的案件；可选写 trace 并回放，默认不接模型。",
        "日常入口", "python3 -m engine.main case examples/sample-alerts.jsonl --trace /tmp/case.jsonl",
    ),
    Command(
        "report", "元数据报告",
        "python3 -m engine.main report <告警文件> [--out-json/--out-html/--out-md PATH]",
        "生成只含元数据与契约证据摘要的 JSON/HTML/Markdown 报告，不落告警原文。",
        "日常入口", "python3 -m engine.main report examples/sample-alerts.jsonl --out-html /tmp/report.html",
    ),
    Command(
        "host", "主机/端点快照检测",
        "python3 -m engine.main host <主机快照 JSONL> [--out-html/--out-md PATH] [--json]",
        "只读离线主机快照 → 5 条确定性规则 → UNCONFIRMED 候选发现。",
        "域检测（只读离线）", "python3 -m engine.main host examples/host-snapshots.jsonl",
    ),
    Command(
        "falco", "Falco 运行时告警导入",
        "python3 -m engine.main falco <Falco JSONL> [--out-html/--out-md PATH] [--json]",
        "导入外部 Falco 已触发的告警，做确定性归类与级别映射；不运行 Falco、不连主机、不保留 output 原文。",
        "域检测（只读离线）", "python3 -m engine.main falco examples/falco-alerts.jsonl",
    ),
    Command(
        "flow", "网络流快照检测",
        "python3 -m engine.main flow <网络流快照 JSONL> [--json] [--inventory ...]",
        "离线网络流快照 → 确定性规则；不抓包、不主动探测。",
        "域检测（只读离线）", "python3 -m engine.main flow examples/network-flows.jsonl",
    ),
    Command(
        "cloud", "云资源配置快照检测",
        "python3 -m engine.main cloud <云资源快照 JSONL> [--json]",
        "离线云资源配置 → 暴露/加密类确定性规则；不调用云 API、不联网。",
        "域检测（只读离线）", "python3 -m engine.main cloud examples/cloud-resources.jsonl",
    ),
    Command(
        "web", "Web 访问日志检测",
        "python3 -m engine.main web <Web 访问日志 JSONL> [--json]",
        "离线 Web 访问日志 → 注入/穿越/扫描器等确定性规则；不抓包、不主动探测。",
        "域检测（只读离线）", "python3 -m engine.main web examples/web-access.jsonl",
    ),
    Command(
        "inventory", "被动设备/OT 快照检测",
        "python3 -m engine.main inventory <被动发现快照 JSONL> [--json]",
        "离线被动发现快照 → 医疗/OT 暴露与基线漂移规则；不主动探测。",
        "域检测（只读离线）", "python3 -m engine.main inventory examples/passive-devices.jsonl",
    ),
    Command(
        "identity", "身份/账号快照检测",
        "python3 -m engine.main identity <身份快照 JSONL> [--json]",
        "离线身份/账号快照 → 口令、MFA、默认账号等确定性规则；不连 IdP。",
        "域检测（只读离线）", "python3 -m engine.main identity examples/identity-snapshots.jsonl",
    ),
    Command(
        "deps", "依赖清单/供应链检测",
        "python3 -m engine.main deps <目录或清单> [--advisories PATH] [--sbom PATH] [--json]",
        "离线依赖清单与 CycloneDX SBOM → 配置卫生规则与通告匹配；命中仍为 UNCONFIRMED。",
        "域检测（只读离线）", "python3 -m engine.main deps examples/supply-chain",
    ),
    Command(
        "overview", "跨域统一报告",
        "python3 -m engine.main overview --log/--host/--falco/--flow/... [--json] [--out-md PATH]",
        "一次汇总多个域的快照检测结果与合规参考映射；不重新检测、不执行。",
        "汇总与包运行", "python3 -m engine.main overview --falco examples/falco-alerts.jsonl",
    ),
    Command(
        "runpack", "按垂直包统一运行",
        "python3 -m engine.main runpack <pack> --<域> PATH [--json] [--out-md PATH]",
        "按包声明选择允许域并出统一报告；域不在包内会被拒绝。",
        "汇总与包运行", "python3 -m engine.main runpack hospital-edge --falco examples/falco-alerts.jsonl",
    ),
    Command(
        "review", "人工评审记录汇总",
        "python3 -m engine.main review <评审 JSONL> [--report PATH] [--out-md PATH]",
        "只读校验人工评审记录并汇总覆盖；不改写检测结论、不执行。",
        "汇总与包运行", "python3 -m engine.main review examples/reviews.jsonl",
    ),
    Command(
        "doctor", "平台自检",
        "python3 -m engine.main doctor [--log-file/--falco-file/... PATH] [--json]",
        "检查 provider 健康、连接器 schema 与垂直包装配；只读，不跑检测。",
        "平台自检", "python3 -m engine.main doctor --falco-file examples/falco-alerts.jsonl",
    ),
    Command(
        "capabilities", "能力清单",
        "python3 -m engine.main capabilities [--json]",
        "列出 provider 能力、副作用、域与垂直包必需能力；只读。",
        "平台自检", "python3 -m engine.main capabilities",
    ),
)

_GROUPS = ("日常入口", "域检测（只读离线）", "汇总与包运行", "平台自检")
_BY_NAME = {command.name: command for command in COMMANDS}


def command_tokens() -> tuple[str, ...]:
    """可用于 `help <命令>` 与拼写建议的子命令名（不含默认模式）。"""
    return tuple(c.name for c in COMMANDS if c.hint_topic)


def _pad(text: str, width: int) -> str:
    """按终端显示宽度补空格（中文按 2 列计）。"""
    display = sum(
        2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        for ch in text
    )
    return text + " " * max(0, width - display)


def render_overview() -> str:
    """渲染顶层命令总览。"""
    lines = [
        f"{VERSION} · 离线边缘安全检测与验证平台",
        "",
        "第一次使用：python3 -m engine demo   # 内置示例跑通全部域，生成一份报告",
        "",
        "用法：python3 -m engine.main <命令> [参数]",
        "       python3 -m engine.main <告警文件> [参数]   # 默认告警研判",
        "",
    ]
    for group in _GROUPS:
        entries = [c for c in COMMANDS if c.group == group]
        if not entries:
            continue
        lines.append(f"{group}：")
        for command in entries:
            label = "(默认) <告警文件>" if command.is_default else command.name
            lines.append(f"  {_pad(label, 24)}{command.summary}")
        lines.append("")
    lines.extend([
        "示例：",
        "  python3 -m engine.main examples/sample-alerts.jsonl --backend cpu",
        "  python3 -m engine.main falco examples/falco-alerts.jsonl",
        "  python3 -m engine.main overview --falco examples/falco-alerts.jsonl",
        "",
        "退出码：0 成功；1 有疑似攻击/发现；2 参数或输入错误。",
        "查看单个命令：python3 -m engine.main help <命令>（或 <命令> --help）。",
    ])
    return "\n".join(lines)


def render_command_help(name: str) -> str | None:
    """渲染单个命令的简要帮助；未知命令返回 None。"""
    command = _BY_NAME.get(name)
    if command is None:
        return None
    lines = [
        f"{command.summary}",
        "",
        f"用法：{command.usage}",
        "",
        f"说明：{command.detail}",
    ]
    if command.example:
        lines.extend(["", f"示例：{command.example}"])
    if not command.is_default:
        lines.extend(["", f"全部参数：python3 -m engine.main {command.name} --help"])
    return "\n".join(lines)


def unknown_command_suggestion(token: str) -> str | None:
    """给疑似子命令的拼写错误返回最接近的命令名；不像命令则返回 None。

    只对“单词形态且不是现有文件/路径”的首参给建议，避免把普通告警文件名
    误判成子命令。
    """
    if not token or token.startswith("-") or "/" in token or "." in token:
        return None
    if token in _BY_NAME or Path(token).exists():
        return None
    matches = difflib.get_close_matches(
        token, command_tokens(), n=1, cutoff=0.6)
    return matches[0] if matches else ""


__all__ = [
    "COMMANDS",
    "VERSION",
    "command_tokens",
    "render_command_help",
    "render_overview",
    "unknown_command_suggestion",
]
