"""CLI 入口：代码漏洞线扫描（`scan`）、离线告警研判（`triage`）、确定性案件工作流（`case`）或防御研判线（默认）。

防御研判线：采集→检测→研判→处置（干跑），只读分析，不执行任何处置命令。
      用法不变：python -m engine.main alerts.jsonl [--follow]
代码漏洞线：粗筛→判定→修复模板，输出报告（首个参数为 scan），只读扫描，不执行被扫代码。
      用法：python -m engine.main scan <目录> [--out ...]
案件工作流：单条告警→case 装配→模板摘要→可选 trace（首个参数为 case，不接模型）。
      用法：python -m engine.main case <告警文件> [--trace out.jsonl]
            python -m engine.main case --replay out.jsonl
离线告警研判：告警导出→掩码→规则提示→小模型→人工核查报告（首个参数为 triage，只读）。
      用法：python -m engine.main triage <告警文件> [--out ...] [--no-llm]
平台自检：provider/垂直包装配状态（doctor、capabilities，只读，不跑检测）。
      用法：python -m engine.main doctor [--log-file ...] [--code-root ...]
            python -m engine.main capabilities [--log-file ...] [--code-root ...]
元数据报告：告警→管线→契约→JSON/HTML 报告（只含元数据与契约证据摘要，不执行）。
      用法：python -m engine.main report <告警文件> [--out-json ...] [--out-html ...]

退出码：0 成功；1 有疑似攻击/确认告警或回放不一致；2 参数/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .adjudicate.adjudicator import RuleFirstAdjudicator, build_backend
from .audit import build_audit
from .casework import TraceError, replay, run_case, write_traces
from .config import ConfigError, in_budget, load
from .detect.detector import Detector
from .ingest.ingest import Deduper
from .ingest.tailer import LogFollower
from .pipeline import Pipeline
from .providers.base import ProviderError
from .providers.logfile import LogFileProvider

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

# 代码漏洞线子命令字面量：argv 首个参数是它时转给 codescan 目录扫描。
# 用首参分派而不是 argparse subparsers，是为不破坏防御研判线既有用法
# （input 是可选位置参数，subparser 会把防御研判线的文件名当成子命令）。
SCAN_SUBCOMMAND = "scan"
CASE_SUBCOMMAND = "case"
TRIAGE_SUBCOMMAND = "triage"
DOCTOR_SUBCOMMAND = "doctor"
CAPABILITIES_SUBCOMMAND = "capabilities"
REPORT_SUBCOMMAND = "report"
INVENTORY_SUBCOMMAND = "inventory"
FLOW_SUBCOMMAND = "flow"
CLOUD_SUBCOMMAND = "cloud"
WEB_SUBCOMMAND = "web"
HOST_SUBCOMMAND = "host"
FALCO_SUBCOMMAND = "falco"
DEMO_SUBCOMMAND = "demo"
GUI_SUBCOMMAND = "gui"
IDENTITY_SUBCOMMAND = "identity"
RUNPACK_SUBCOMMAND = "runpack"
DEPS_SUBCOMMAND = "deps"
REVIEW_SUBCOMMAND = "review"
OVERVIEW_SUBCOMMAND = "overview"


def _is_scan(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == SCAN_SUBCOMMAND


def _is_case(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == CASE_SUBCOMMAND


def _is_triage(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == TRIAGE_SUBCOMMAND


def _is_doctor(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == DOCTOR_SUBCOMMAND


def _is_capabilities(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == CAPABILITIES_SUBCOMMAND


def _is_report(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == REPORT_SUBCOMMAND


def _is_inventory(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == INVENTORY_SUBCOMMAND


def _is_flow(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == FLOW_SUBCOMMAND


def _is_cloud(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == CLOUD_SUBCOMMAND


def _is_web(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == WEB_SUBCOMMAND


def _is_host(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == HOST_SUBCOMMAND


def _is_falco(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == FALCO_SUBCOMMAND


def _is_demo(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == DEMO_SUBCOMMAND


def _is_gui(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == GUI_SUBCOMMAND


def _is_identity(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == IDENTITY_SUBCOMMAND


def _is_deps(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == DEPS_SUBCOMMAND


def _is_runpack(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == RUNPACK_SUBCOMMAND


def _is_review(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == REVIEW_SUBCOMMAND


def _is_overview(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == OVERVIEW_SUBCOMMAND




def build_parser() -> argparse.ArgumentParser:
    """防御研判线告警研判的解析器（无子命令时走这里，保持既有用法）。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai",
        description="边缘威胁研判引擎：防御研判线告警研判（默认）/ 代码漏洞线扫描（scan）。",
    )
    parser.add_argument("input", nargs="?", help="告警文件（JSON/JSONL/文本），- 表示 stdin")
    parser.add_argument("--follow", action="store_true", help="常驻尾随日志，持续研判新增行（Ctrl-C 退出）")
    parser.add_argument("--from-start", action="store_true", help="（--follow）先补扫文件已有内容，再盯新增")
    parser.add_argument("--batch-lines", type=int, help="（--follow）攒够多少行立即研判（默认随 profile）")
    parser.add_argument("--batch-seconds", type=float, help="（--follow）最多等多少秒研判一批（默认随 profile）")
    parser.add_argument("--profile", choices=("dev", "edge", "prod"), help="运行 profile")
    parser.add_argument("--backend", choices=("cpu", "ollama", "rknn", "gbdt"), help="研判后端")
    parser.add_argument("--json", action="store_true", help="输出 NDJSON 事件")
    parser.add_argument("--contracts", action="store_true",
                        help="（--json）事件附带 V1.0 契约对象 contracts")
    parser.add_argument("--dedupe-seconds", type=float, default=None, help="窗口内重复告警抑制")
    parser.add_argument("--rules-dir", help="规则目录（*.json）")
    return parser


def build_scan_parser() -> argparse.ArgumentParser:
    """代码漏洞线 `scan` 子命令；扫描参数唯一来源是 codescan.cli.add_scan_args。"""
    from codescan.cli import add_scan_args

    parser = argparse.ArgumentParser(
        prog="edge-secai scan",
        description="代码漏洞扫描：粗筛→模型判定→修复模板（代码漏洞线）。",
    )
    parser.add_argument(SCAN_SUBCOMMAND, help="子命令字面量（scan）")
    return add_scan_args(parser)


def build_case_parser() -> argparse.ArgumentParser:
    """案件工作流 `case` 子命令；默认 cpu 后端，确保无模型也能工作。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai case",
        description="确定性案件工作流：单条告警→case+模板摘要+trace（只读，干跑，不接模型）。",
    )
    parser.add_argument(CASE_SUBCOMMAND, help="字面量 case")
    parser.add_argument("input", nargs="?", help="告警文件（JSON/JSONL/文本），- 表示 stdin")
    parser.add_argument("--replay", metavar="TRACE", help="回放 trace 文件（不重新研判）")
    parser.add_argument("--trace", metavar="PATH", help="把本次 case 写成 JSONL trace")
    parser.add_argument("--profile", choices=("dev", "edge", "prod"), help="运行 profile")
    parser.add_argument(
        "--backend", choices=("cpu", "ollama", "rknn", "gbdt"),
        help="研判后端（默认 cpu；case 默认不调模型）",
    )
    parser.add_argument("--rules-dir", help="规则目录（*.json）")
    parser.add_argument("--dedupe-seconds", type=float, default=None, help="窗口内重复告警抑制")
    parser.add_argument("--json", action="store_true", help="输出 case JSON（每行一条）")
    return parser


def _build_platform_parser(subcommand: str, description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"edge-secai {subcommand}", description=description)
    parser.add_argument(subcommand, help=f"子命令字面量（{subcommand}）")
    parser.add_argument("--log-file", help="日志/告警文件路径（用于检查 logfile provider）")
    parser.add_argument("--code-root", help="代码目录（用于检查 codetree provider）")
    parser.add_argument("--inventory-file", metavar="PATH",
                        help="被动发现设备快照 JSONL（用于检查 inventory provider）")
    parser.add_argument("--flow-file", metavar="PATH",
                        help="离线网络流快照 JSONL（用于检查 flow provider）")
    parser.add_argument("--cloud-file", metavar="PATH",
                        help="离线云资源配置快照 JSONL（用于检查 cloud provider）")
    parser.add_argument("--web-file", metavar="PATH",
                        help="离线 Web 访问日志快照 JSONL（用于检查 web provider）")
    parser.add_argument("--host-file", metavar="PATH",
                        help="离线主机快照 JSONL（用于检查 host provider）")
    parser.add_argument("--falco-file", metavar="PATH",
                        help="离线 Falco JSONL 告警导出（用于检查 falco provider）")
    parser.add_argument("--identity-file", metavar="PATH",
                        help="离线身份/账号快照 JSONL（用于检查 identity provider）")
    parser.add_argument("--authorizations", metavar="PATH",
                        help="书面授权范围 JSON 文件（供策略门校验 active 能力）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_doctor_parser() -> argparse.ArgumentParser:
    return _build_platform_parser(
        DOCTOR_SUBCOMMAND, "平台自检：provider 健康、垂直包装配与缺口（只读）。"
    )


def build_capabilities_parser() -> argparse.ArgumentParser:
    return _build_platform_parser(
        CAPABILITIES_SUBCOMMAND, "列出平台 provider 能力与垂直包（只读，不含检测逻辑）。"
    )


def build_inventory_parser() -> argparse.ArgumentParser:
    """被动发现快照检测子命令：只读离线快照→确定性规则→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai inventory",
        description="医疗设备/OT 被动发现快照检测：只读离线快照→确定性规则→候选发现（不主动探测，不执行）。",
    )
    parser.add_argument(INVENTORY_SUBCOMMAND, help="子命令字面量（inventory）")
    parser.add_argument("input", nargs="?", help="被动发现设备快照 JSONL")
    parser.add_argument("--baseline", metavar="PATH",
                        help="基线快照 JSONL（对比出新设备/新增端口/新增协议）")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="最多读取观测条数（默认 1000）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条规则命中写成 case JSONL trace（元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 inventory trace 文件（不重新检测）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_flow_parser() -> argparse.ArgumentParser:
    """网络流快照检测子命令：只读离线快照→确定性规则→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai flow",
        description="网络流快照检测：只读离线快照→确定性规则→候选发现（不抓包、不主动探测，不执行）。",
    )
    parser.add_argument(FLOW_SUBCOMMAND, help="子命令字面量（flow）")
    parser.add_argument("input", nargs="?", help="离线网络流快照 JSONL")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="最多读取流记录数（默认 1000）")
    parser.add_argument("--inventory", metavar="PATH",
                        help="被动发现设备快照 JSONL（按 IP 关联设备元数据）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条规则命中写成 case JSONL trace（元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 flow trace 文件（不重新检测）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_cloud_parser() -> argparse.ArgumentParser:
    """云配置快照检测子命令：只读离线快照→确定性规则→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai cloud",
        description="云资源配置快照检测：只读离线快照→确定性规则→候选发现（不调用云 API，不执行）。",
    )
    parser.add_argument(CLOUD_SUBCOMMAND, help="子命令字面量（cloud）")
    parser.add_argument("input", nargs="?", help="离线云资源配置快照 JSONL")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="最多读取资源记录数（默认 1000）")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条规则命中写成 case JSONL trace（元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 cloud trace 文件（不重新检测）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_host_parser() -> argparse.ArgumentParser:
    """主机快照检测子命令：只读离线快照→确定性规则→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai host",
        description="主机/端点快照检测：只读离线快照→确定性规则→候选发现（不连主机、不执行命令）。",
    )
    parser.add_argument(HOST_SUBCOMMAND, help="子命令字面量（host）")
    parser.add_argument("input", nargs="?", help="离线主机快照 JSONL")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="最多读取主机记录数（默认 1000）")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条规则命中写成 case JSONL trace（元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 host trace 文件（不重新检测）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_falco_parser() -> argparse.ArgumentParser:
    """Falco 离线告警子命令：只读离线 JSONL 导出→确定性归类→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai falco",
        description="Falco 离线告警导入：只读 Falco JSONL 导出→确定性归类与级别映射→候选发现（不运行 Falco、不连主机、不执行命令；不保留 output 原文）。",
    )
    parser.add_argument(FALCO_SUBCOMMAND, help="子命令字面量（falco）")
    parser.add_argument("input", nargs="?", help="离线 Falco 告警 JSONL 导出")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="最多读取告警条数（默认 1000）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_gui_parser() -> argparse.ArgumentParser:
    """桌面一键体验：打开带按钮的小窗口，点击后跑内置示例并打开报告。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai gui",
        description="桌面一键体验：打开窗口，按钮启动内置示例并生成 HTML 报告（只读、离线、不执行处置）。",
    )
    parser.add_argument(GUI_SUBCOMMAND, help="子命令字面量（gui）")
    parser.add_argument("--no-browser", action="store_true",
                        help="不自动打开浏览器；仍需在窗口里点击“开始演示”生成报告")
    return parser


def build_demo_parser() -> argparse.ArgumentParser:
    """一键体验：用内置合成示例跑通全部域并生成一份统一报告。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai demo",
        description="一键体验：用 examples/ 下的合成数据跑通全部离线域，生成统一 HTML 报告（只读、离线、不执行处置）。",
    )
    parser.add_argument(DEMO_SUBCOMMAND, help="子命令字面量（demo）")
    parser.add_argument("--out-html", metavar="PATH",
                        help="HTML 报告输出路径（默认 ./sec-ai-demo.html）")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON 报告")
    return parser


def build_identity_parser() -> argparse.ArgumentParser:
    """身份/账号快照检测子命令：只读离线快照→确定性规则→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai identity",
        description="身份/账号快照检测：只读离线快照→确定性规则→候选发现（不连 IdP、不改账号）。",
    )
    parser.add_argument(IDENTITY_SUBCOMMAND, help="子命令字面量（identity）")
    parser.add_argument("input", nargs="?", help="离线身份/账号快照 JSONL")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="最多读取身份域记录数（默认 1000）")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条规则命中写成 case JSONL trace（元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 identity trace 文件（不重新检测）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_review_parser() -> argparse.ArgumentParser:
    """离线人工评审记录汇总子命令：只读校验评审 JSONL，可叠加报告算评审覆盖。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai review",
        description="人工评审记录汇总：只读离线评审 JSONL（元数据）→校验→汇总；可选叠加一份 JSON 报告算评审覆盖与控制项批准状态（不改写检测结论、不执行）。",
    )
    parser.add_argument(REVIEW_SUBCOMMAND, help="子命令字面量（review）")
    parser.add_argument("input", nargs="?", help="人工评审记录 JSONL")
    parser.add_argument("--report", metavar="PATH",
                        help="可选 JSON 报告（deps/overview/runpack --json 输出）")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 汇总输出路径")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条评审记录写入 casework trace（只含元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 trace 文件（不重新校验/研判）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_overview_parser() -> argparse.ArgumentParser:
    """跨域统一报告子命令：一次汇总多个域快照的确定性规则发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai overview",
        description="跨域统一报告：汇总日志研判、主机快照、身份/账号快照、被动设备/网络流/云配置/Web 访问日志快照、代码扫描与依赖清单的确定性发现（只读、离线、干跑）。",
    )
    parser.add_argument(OVERVIEW_SUBCOMMAND, help="子命令字面量（overview）")
    parser.add_argument("--log", metavar="PATH", help="告警/日志文件（JSON/JSONL/文本，cpu 规则研判）")
    parser.add_argument("--host", metavar="PATH", help="离线主机快照 JSONL")
    parser.add_argument("--falco", metavar="PATH",
                        help="离线 Falco JSONL 告警导出（只读导入，不运行 Falco）")
    parser.add_argument("--identity", metavar="PATH", help="离线身份/账号快照 JSONL")
    parser.add_argument("--inventory", metavar="PATH", help="被动发现设备快照 JSONL")
    parser.add_argument("--flow", metavar="PATH", help="离线网络流快照 JSONL")
    parser.add_argument("--cloud", metavar="PATH", help="离线云资源配置快照 JSONL")
    parser.add_argument("--web", metavar="PATH", help="离线 Web 访问日志快照 JSONL")
    parser.add_argument("--code", metavar="PATH", help="代码目录（SAST 粗筛，不调用模型）")
    parser.add_argument("--deps", metavar="PATH", help="代码/项目目录（离线依赖清单检测）")
    parser.add_argument("--advisories", metavar="PATH",
                        help="离线漏洞通告快照 JSONL 或 OSV JSON（配合 --deps；命中仍为 UNCONFIRMED 候选）")
    parser.add_argument("--sbom", metavar="PATH",
                        help="CycloneDX SBOM JSON（配合 --deps；作为独立来源合并进依赖检测）")
    parser.add_argument("--review", metavar="PATH",
                        help="离线人工评审记录 JSONL（只算评审覆盖，不改写检测结论）")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="每个域最多读取记录数/文件数（默认 1000）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_runpack_parser() -> argparse.ArgumentParser:
    """包级统一运行子命令：按垂直包声明选择允许的域输入并出统一报告。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai runpack",
        description="包级统一运行：按垂直包声明的 provider 选择允许的域输入，汇总统一报告（只读、离线、干跑）。",
    )
    parser.add_argument(RUNPACK_SUBCOMMAND, help="子命令字面量（runpack）")
    parser.add_argument("pack", nargs="?", help="垂直包 ID（如 hospital-edge / enterprise / code-security）")
    parser.add_argument("--log", metavar="PATH", help="告警/日志文件（JSON/JSONL/文本，cpu 规则研判）")
    parser.add_argument("--host", metavar="PATH", help="离线主机快照 JSONL")
    parser.add_argument("--falco", metavar="PATH",
                        help="离线 Falco JSONL 告警导出（只读导入，不运行 Falco）")
    parser.add_argument("--identity", metavar="PATH", help="离线身份/账号快照 JSONL")
    parser.add_argument("--inventory", metavar="PATH", help="被动发现设备快照 JSONL")
    parser.add_argument("--flow", metavar="PATH", help="离线网络流快照 JSONL")
    parser.add_argument("--cloud", metavar="PATH", help="离线云资源配置快照 JSONL")
    parser.add_argument("--web", metavar="PATH", help="离线 Web 访问日志快照 JSONL")
    parser.add_argument("--code", metavar="PATH", help="代码目录（SAST 粗筛，不调用模型）")
    parser.add_argument("--deps", metavar="PATH", help="代码/项目目录（离线依赖清单检测）")
    parser.add_argument("--advisories", metavar="PATH",
                        help="离线漏洞通告快照 JSONL 或 OSV JSON（配合 --deps；命中仍为 UNCONFIRMED 候选）")
    parser.add_argument("--sbom", metavar="PATH",
                        help="CycloneDX SBOM JSON（配合 --deps；作为独立来源合并进依赖检测）")
    parser.add_argument("--review", metavar="PATH",
                        help="离线人工评审记录 JSONL（只算评审覆盖，不改写检测结论）")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="每个域最多读取记录数/文件数（默认 1000）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_deps_parser() -> argparse.ArgumentParser:
    """离线依赖清单检测子命令：只读清单→确定性配置卫生规则→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai deps",
        description="离线依赖清单检测：只读 requirements*.txt / package.json / pyproject.toml / go.mod / Cargo.toml 与锁定文件（package-lock.json / poetry.lock / Cargo.lock）及 CycloneDX SBOM（*.cdx.json / bom.json / --sbom）→确定性规则→候选发现（不联网；可选离线通告快照只做版本区间匹配，不确认漏洞）。",
    )
    parser.add_argument(DEPS_SUBCOMMAND, help="子命令字面量（deps）")
    parser.add_argument("input", nargs="?", help="代码/项目目录（扫描依赖清单）")
    parser.add_argument("--max-files", type=int, default=200,
                        help="最多读取依赖清单文件数（默认 200）")
    parser.add_argument("--advisories", metavar="PATH",
                        help="离线漏洞通告快照 JSONL 或 OSV JSON（只读；命中仍为 UNCONFIRMED 候选）")
    parser.add_argument("--sbom", metavar="PATH",
                        help="CycloneDX SBOM JSON（任意文件名；作为独立来源合并进依赖检测）")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条规则命中写成 case JSONL trace（元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 deps trace 文件（不重新检测）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_web_parser() -> argparse.ArgumentParser:
    """Web 访问日志快照检测子命令：只读离线快照→确定性规则→候选发现。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai web",
        description="Web 访问日志快照检测：只读离线快照→确定性规则→候选发现（不抓包、不主动探测）。",
    )
    parser.add_argument(WEB_SUBCOMMAND, help="子命令字面量（web）")
    parser.add_argument("input", nargs="?", help="离线 Web 访问日志快照 JSONL")
    parser.add_argument("--max-records", type=int, default=1000,
                        help="最多读取访问记录数（默认 1000）")
    parser.add_argument("--trace", metavar="PATH",
                        help="把每条规则命中写成 case JSONL trace（元数据）")
    parser.add_argument("--replay", metavar="TRACE",
                        help="回放 web trace 文件（不重新检测）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    return parser


def build_report_parser() -> argparse.ArgumentParser:
    """元数据报告子命令：默认 cpu 后端，只输出元数据与契约证据摘要。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai report",
        description="告警研判元数据报告：JSON/HTML/Markdown，只含元数据与契约证据摘要（干跑，不执行）。",
    )
    parser.add_argument(REPORT_SUBCOMMAND, help="子命令字面量（report）")
    parser.add_argument("input", nargs="?", help="告警文件（JSON/JSONL/文本），- 表示 stdin")
    parser.add_argument("--profile", choices=("dev", "edge", "prod"), help="运行 profile")
    parser.add_argument("--backend", choices=("cpu", "ollama", "rknn", "gbdt"),
                        help="研判后端（默认 cpu）")
    parser.add_argument("--rules-dir", help="规则目录（*.json）")
    parser.add_argument("--dedupe-seconds", type=float, default=None, help="窗口内重复告警抑制")
    parser.add_argument("--out-json", metavar="PATH", help="JSON 报告输出路径（默认打印到 stdout）")
    parser.add_argument("--out-html", metavar="PATH", help="HTML 报告输出路径")
    parser.add_argument("--out-md", metavar="PATH", help="Markdown 报告输出路径")
    return parser


MAX_INPUT_LINES = 20_000


def _load_input(arg: str | None) -> str:
    """读取告警输入：stdin 直读，文件经 LogFileProvider 有界只读读取。"""
    if arg is None or arg == "-":
        return sys.stdin.read()
    path = Path(arg)
    provider = LogFileProvider(path, max_lines=MAX_INPUT_LINES + 1)
    health = provider.health()
    if health.status != "ready":
        print(f"错误：{health.detail}", file=sys.stderr)
        raise _InputError(str(path))
    try:
        lines = provider.read()
    except ProviderError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        raise _InputError(str(path))
    if len(lines) > MAX_INPUT_LINES:
        print(
            f"警告：输入超过 {MAX_INPUT_LINES} 行，仅读取前 {MAX_INPUT_LINES} 行",
            file=sys.stderr,
        )
        lines = lines[:MAX_INPUT_LINES]
    return "\n".join(lines)


class _InputError(Exception):
    """输入文件不可用；由 run() 统一转成 EXIT_USAGE。"""


def _build_pipeline(config, rules_dir):
    """按配置装配管线；单批与 follow 共用。"""
    detector = Detector.from_dir(Path(rules_dir)) if rules_dir else Detector()
    backend = build_backend(
        backend=config.backend,
        base_url=config.ollama_base_url,
        model=config.ollama_model,
        num_ctx=config.max_context,
        model_path=str(config.model_path),
        timeout_s=config.adjudicate_timeout_ms / 1000,  # 把预算真正传给后端
        gbdt_model_path=str(config.gbdt_model_path) if config.gbdt_model_path else None,
        gbdt_threshold=config.gbdt_threshold,
    )
    adjudicator = RuleFirstAdjudicator(
        detector=detector,
        backend=backend,
        timeout_ms=config.adjudicate_timeout_ms,
    )
    return Pipeline(detector=detector, adjudicator=adjudicator, config=config)


def _print_event(event, as_json: bool, include_contracts: bool = False) -> None:
    if as_json:
        print(json.dumps(
            event.to_dict(include_contracts=include_contracts),
            ensure_ascii=False,
        ), flush=True)
        return
    print(f"[{event.alert.source}] {event.adjudication['verdict']} "
          f"· {event.adjudication['category'] or '—'} "
          f"· {event.adjudication['backend']} "
          f"· {event.adjudication['latency_ms']}ms", flush=True)
    if event.plan["action"] not in ("none", "create_ticket"):
        print(f"  处置建议：{event.plan['label']} ({event.plan['level']})", flush=True)
        for cmd in event.plan["commands"]:
            print(f"    干跑：{cmd}", flush=True)


def _run_follow(args, config, pipeline, audit) -> int:
    """常驻尾随：盯日志新增行，逐批研判并输出事件（Ctrl-C 退出）。"""
    path = Path(args.input)
    if not path.is_file():
        print(f"错误：日志文件不存在：{path}", file=sys.stderr)
        return EXIT_USAGE

    batch_lines = args.batch_lines or config.batch_lines
    batch_seconds = args.batch_seconds if args.batch_seconds is not None else config.batch_seconds
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    stats = {"batches": 0, "events": 0, "suppressed": 0, "attack": False}

    def handle(lines: list[str]) -> None:
        payload = "\n".join(lines)
        try:
            events, suppressed = pipeline.process_deduped(payload, deduper)
        except Exception as exc:  # 预期外异常不能打断常驻监控
            print(f"错误：本批研判失败，已跳过（{exc}）", file=sys.stderr)
            audit.record(
                "follow_batch",
                lines=len(lines),
                events=0,
                suppressed=0,
                backend=config.backend,
                outcome="error",
            )
            return
        stats["batches"] += 1
        stats["events"] += len(events)
        stats["suppressed"] += suppressed
        for event in events:
            _print_event(event, args.json, args.contracts)
            if event.adjudication["verdict"] == "attack":
                stats["attack"] = True
        audit.record(
            "follow_batch",
            lines=len(lines),
            events=len(events),
            suppressed=suppressed,
            backend=config.backend,
            outcome="ok",
        )

    follower = LogFollower(
        path,
        from_start=args.from_start,
        batch_lines=batch_lines,
        batch_seconds=batch_seconds,
    )
    print(f"开始尾随：{path}（Ctrl-C 退出）", file=sys.stderr)
    try:
        follower.follow(handle)
    except KeyboardInterrupt:
        print(file=sys.stderr)
        print(f"已停止。研判 {stats['batches']} 批 / {stats['events']} 条事件；"
              f"抑制重复 {stats['suppressed']} 条。", file=sys.stderr)
        audit.record(
            "follow_stop",
            batches=stats["batches"],
            events=stats["events"],
            suppressed=stats["suppressed"],
            outcome="ok",
        )
        return EXIT_FINDINGS if stats["attack"] else EXIT_OK
    finally:
        follower.close()
    return EXIT_FINDINGS if stats["attack"] else EXIT_OK


def _print_case(case, as_json: bool) -> None:
    if as_json:
        print(json.dumps(case.to_dict(), ensure_ascii=False), flush=True)
        return
    print(case.summary.text, flush=True)
    print(flush=True)


def _run_case(argv: list[str]) -> int:
    """确定性案件工作流：单批告警 → case + 模板摘要 + 可选 trace / 回放。"""
    args = build_case_parser().parse_args(argv)

    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        try:
            report = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {report.checked} 条，匹配 {report.matched} 条，"
                  f"跳过 {len(report.skipped)} 条", flush=True)
            for item in report.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in report.skipped:
                print(f"  跳过：{item}", flush=True)
            if report.ok and not report.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if report.ok else EXIT_FINDINGS

    if not args.input:
        print("错误：需要指定告警文件（或 --replay <trace>）", file=sys.stderr)
        return EXIT_USAGE

    overrides: dict[str, str] = {"MODEL_BACKEND": args.backend or "cpu"}
    if args.profile:
        overrides["EDGE_PROFILE"] = args.profile
    try:
        config = load(overrides)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    pipeline = _build_pipeline(config, args.rules_dir)
    audit = build_audit()

    t_ingest = time.monotonic()
    payload = _load_input(args.input)
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    alerts, suppressed = pipeline.prepare_payload(payload, deduper)
    ingest_ms = int((time.monotonic() - t_ingest) * 1000)
    if not in_budget("ingest", ingest_ms):
        print(f"警告：ingest 阶段超预算：{ingest_ms}ms", file=sys.stderr)

    events = pipeline.process_alerts(alerts)
    from .policy import AuthorizationRegistry, PolicyGate

    policy = PolicyGate(AuthorizationRegistry(), audit=audit)
    cases = [run_case(event, policy=policy) for event in events]

    if args.trace:
        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE

    for case in cases:
        _print_case(case, args.json)

    audit.record(
        "case",
        mode="case",
        total=len(cases),
        confirmed=sum(c.adjudication.get("verdict") == "attack" for c in cases),
        dropped=sum(c.adjudication.get("verdict") == "benign" for c in cases),
        backend=config.backend,
        outcome="ok",
    )
    if suppressed:
        print(f"抑制重复告警：{suppressed} 条", file=sys.stderr)
    attacks = sum(c.adjudication.get("verdict") == "attack" for c in cases)
    return EXIT_FINDINGS if attacks else EXIT_OK


def _handle_discovery(argv: list[str]) -> tuple[bool, int]:
    """处理顶层帮助/版本/未知子命令提示；返回 (是否已处理, 退出码)。"""
    from .cli_help import (
        VERSION,
        render_command_help,
        render_overview,
        unknown_command_suggestion,
    )

    if not argv:
        print(render_overview())
        return True, EXIT_USAGE
    head = argv[0]
    if head in ("help", "--help", "-h"):
        if len(argv) == 1:
            print(render_overview())
            return True, EXIT_OK
        topic = argv[1]
        text = render_command_help(topic)
        if text is None:
            print(f"错误：未知帮助主题：{topic}", file=sys.stderr)
            print("运行 python3 -m engine.main help 查看全部命令",
                  file=sys.stderr)
            return True, EXIT_USAGE
        print(text)
        return True, EXIT_OK
    if head in ("--version", "-V"):
        print(VERSION)
        return True, EXIT_OK
    suggestion = unknown_command_suggestion(head)
    if suggestion is not None:
        print(f"错误：未知子命令：{head}", file=sys.stderr)
        if suggestion:
            print(f"是否想用：{suggestion}？", file=sys.stderr)
        print("运行 python3 -m engine.main help 查看全部命令", file=sys.stderr)
        return True, EXIT_USAGE
    return False, EXIT_OK


def run(argv: list[str] | None = None) -> int:
    # argv=None 时 argparse 自己读 sys.argv[1:]；分派只在 argv 显式传入时做，
    # 否则把 sys.argv[1:] 传进来统一处理。
    argv = argv if argv is not None else sys.argv[1:]
    handled, exit_code = _handle_discovery(argv)
    if handled:
        return exit_code
    if _is_scan(argv):
        return _run_scan(argv)
    if _is_case(argv):
        return _run_case(argv)
    if _is_triage(argv):
        return _run_triage(argv)
    if _is_doctor(argv):
        return _run_doctor(argv)
    if _is_capabilities(argv):
        return _run_capabilities(argv)
    if _is_report(argv):
        return _run_report(argv)
    if _is_inventory(argv):
        return _run_inventory(argv)
    if _is_flow(argv):
        return _run_flow(argv)
    if _is_cloud(argv):
        return _run_cloud(argv)
    if _is_web(argv):
        return _run_web(argv)
    if _is_host(argv):
        return _run_host(argv)
    if _is_falco(argv):
        return _run_falco(argv)
    if _is_demo(argv):
        return _run_demo(argv)
    if _is_gui(argv):
        return _run_gui(argv)
    if _is_identity(argv):
        return _run_identity(argv)
    if _is_deps(argv):
        return _run_deps(argv)
    if _is_review(argv):
        return _run_review(argv)
    if _is_runpack(argv):
        return _run_runpack(argv)
    if _is_overview(argv):
        return _run_overview(argv)
    return _run_alert(argv)


def _run_scan(argv: list[str]) -> int:
    """代码漏洞线：把 scan 子命令参数转给 codescan 的目录扫描。"""
    args = build_scan_parser().parse_args(argv)
    from codescan.cli import run as scan_run
    return scan_run(args)


def _run_triage(argv: list[str]) -> int:
    """离线告警研判：把 triage 子命令参数转给 codescan.triage_cli。"""
    from codescan.triage_cli import build_parser as build_triage_parser
    from codescan.triage_cli import run as triage_run

    # 去掉首参 triage，其余参数语义与独立入口一致；参数唯一来源是 codescan.triage_cli。
    args = build_triage_parser().parse_args(argv[1:])
    return triage_run(args)


def _run_doctor(argv: list[str]) -> int:
    """平台自检：provider 健康与垂直包装配状态（只读，不跑检测）。"""
    from engine.composition import build_platform
    from engine.packs import PackError
    from engine.providers import ProviderError

    args = build_doctor_parser().parse_args(argv)
    authorizations = None
    if args.authorizations:
        from engine.policy import AuthorizationLoadError, load_authorizations

        try:
            authorizations = load_authorizations(args.authorizations)
        except AuthorizationLoadError as exc:
            print(f"错误：授权范围加载失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        platform = build_platform(args.log_file, args.code_root,
                                  authorizations=authorizations,
                                  inventory_file=args.inventory_file,
                                  flow_file=args.flow_file,
                                  cloud_file=args.cloud_file,
                                  web_file=args.web_file,
                                  host_file=args.host_file,
                                  falco_file=args.falco_file,
                                  identity_file=args.identity_file)
    except (PackError, ProviderError, ValueError) as exc:
        print(f"错误：平台装配失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = platform.doctor()
    finally:
        platform.close()

    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        print("provider 健康：", flush=True)
        for item in report["providers"]:
            detail = f" · {item['detail']}" if item["detail"] else ""
            conn = item.get("connector")
            conn_s = (
                f" · connector schema {conn['schema_version']} "
                f"校验 {conn['checked']} 条"
                + ("" if conn["ok"] else "（失败）")
                if conn else ""
            )
            print(
                f"  {item['name']}: {item['status']} "
                f"· {', '.join(item['capabilities'])}{detail}{conn_s}",
                flush=True,
            )
        print("垂直包：", flush=True)
        for pack in report["packs"]:
            print(
                f"  {pack['id']} [{pack['status']}] 域={','.join(pack['domains'])} "
                f"providers={','.join(pack['providers']) or '—'}",
                flush=True,
            )
        policy = report.get("policy") or {}
        if policy:
            print(
                f"策略门：分级={'/'.join(policy['tiers'])} · "
                f"授权范围 {policy['authorization_scopes']} 个",
                flush=True,
            )
        for issue in report["issues"]:
            print(f"  问题：{issue}", flush=True)
        if all(item["status"] == "unconfigured" for item in report["providers"]):
            print("提示：当前没有指定任何输入。可从示例开始：", flush=True)
            print("  python3 -m engine.main doctor --log-file examples/sample-alerts.jsonl --falco-file examples/falco-alerts.jsonl", flush=True)
            print("  python3 -m engine.main help   # 查看全部命令", flush=True)
    return EXIT_OK if report["ready"] else EXIT_FINDINGS


def _run_capabilities(argv: list[str]) -> int:
    """列出平台 provider 能力与垂直包（只读）。"""
    from engine.composition import build_platform
    from engine.packs import PackError
    from engine.providers import ProviderError

    args = build_capabilities_parser().parse_args(argv)
    authorizations = None
    if args.authorizations:
        from engine.policy import AuthorizationLoadError, load_authorizations

        try:
            authorizations = load_authorizations(args.authorizations)
        except AuthorizationLoadError as exc:
            print(f"错误：授权范围加载失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        platform = build_platform(args.log_file, args.code_root,
                                  authorizations=authorizations,
                                  inventory_file=args.inventory_file,
                                  flow_file=args.flow_file,
                                  cloud_file=args.cloud_file,
                                  web_file=args.web_file,
                                  host_file=args.host_file,
                                  falco_file=args.falco_file,
                                  identity_file=args.identity_file)
    except (PackError, ProviderError, ValueError) as exc:
        print(f"错误：平台装配失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = platform.capabilities()
    finally:
        platform.close()

    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
        return EXIT_OK

    for name, capabilities in report["providers"].items():
        print(f"provider {name}", flush=True)
        for capability in capabilities:
            auth = " · 需书面授权" if capability["requires_authorization"] else ""
            print(
                f"  {capability['id']} [{capability['side_effect']}] "
                f"域={','.join(capability['domains'])}{auth} "
                f"· {capability['description']}",
                flush=True,
            )
    print("垂直包：", flush=True)
    for pack in report["packs"]:
        required = ",".join(pack["required_capabilities"]) or "—"
        print(
            f"  {pack['id']} [{pack['status']}] 域={','.join(pack['domains'])} "
            f"必需能力={required}",
            flush=True,
        )
    detector = report.get("detector") or {}
    if detector:
        print(
            f"检测规则：{detector['rule_count']} 条 · 指纹 {detector['rules_fingerprint']}",
            flush=True,
        )
    policy = report.get("policy") or {}
    if policy:
        print(
            f"策略门：分级={'/'.join(policy['tiers'])} · "
            f"授权范围 {policy['authorization_scopes']} 个",
            flush=True,
        )
    return EXIT_OK


def _run_report(argv: list[str]) -> int:
    """元数据报告：告警→管线→契约对象→JSON/HTML（只含元数据与契约证据摘要）。"""
    from engine.reporting import build_report, render_html, render_markdown

    args = build_report_parser().parse_args(argv)
    if not args.input:
        print("错误：需要指定告警文件（或 - 表示 stdin）", file=sys.stderr)
        return EXIT_USAGE

    overrides: dict[str, str] = {"MODEL_BACKEND": args.backend or "cpu"}
    if args.profile:
        overrides["EDGE_PROFILE"] = args.profile
    try:
        config = load(overrides)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    pipeline = _build_pipeline(config, args.rules_dir)
    try:
        payload = _load_input(args.input)
    except _InputError:
        return EXIT_USAGE
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    alerts, suppressed = pipeline.prepare_payload(payload, deduper)
    events = pipeline.process_alerts(alerts)
    report = build_report(events, detector=pipeline.detector)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out_json:
        Path(args.out_json).write_text(text + "\n", encoding="utf-8")
    if args.out_html:
        Path(args.out_html).write_text(render_html(report), encoding="utf-8")
    if args.out_md:
        Path(args.out_md).write_text(render_markdown(report), encoding="utf-8")
    if not args.out_json and not args.out_html and not args.out_md:
        print(text, flush=True)
    if suppressed:
        print(f"抑制重复告警：{suppressed} 条", file=sys.stderr)
    attacks = report["summary"]["verdicts"].get("attack", 0)
    return EXIT_FINDINGS if attacks else EXIT_OK


def _run_inventory(argv: list[str]) -> int:
    """医疗设备/OT 被动快照检测：只读快照→确定性规则→候选发现（不执行）。"""
    from .connectors import ConnectorError, InventoryConnector
    from .detect.inventory import InventoryDetector

    args = build_inventory_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input:
        print("错误：需要指定被动发现快照文件", file=sys.stderr)
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        observations = InventoryConnector(
            args.input, max_records=args.max_records
        ).records()
    except (ConnectorError, ValueError) as exc:
        print(f"错误：快照不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    baseline = None
    if args.baseline:
        from .detect.inventory import build_baseline

        try:
            baseline_observations = InventoryConnector(
                args.baseline, max_records=args.max_records
            ).records()
        except (ConnectorError, ValueError) as exc:
            print(f"错误：基线快照不可用：{exc}", file=sys.stderr)
            return EXIT_USAGE
        baseline = build_baseline(baseline_observations)
    from .contracts.inventory import (
        device_asset,
        inventory_contracts,
        observation_evidence,
    )
    from .detect.inventory import BASELINE_RULE_IDS, baseline_rules_fingerprint

    detector = InventoryDetector()
    baseline_fingerprint = baseline_rules_fingerprint()
    devices = []
    cases = []
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    total = 0
    case_index = 0
    for observation in observations:
        findings = detector.detect(observation, baseline=baseline)
        total += len(findings)
        asset = device_asset(observation)
        observation_ev = observation_evidence(observation)
        finding_rows = []
        for finding in findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
            by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
            row = finding.to_dict()
            rule_version = (
                baseline_fingerprint
                if finding.rule_id in BASELINE_RULE_IDS
                else detector.fingerprint
            )
            row["contracts"] = inventory_contracts(
                observation, finding,
                rule_version=rule_version,
                asset=asset, observation_ev=observation_ev,
            )
            if args.trace:
                from .casework.inventory_case import run_inventory_case

                cases.append(run_inventory_case(
                    observation, finding,
                    rule_version=rule_version,
                    index=case_index,
                    asset=asset, observation_ev=observation_ev,
                ))
                case_index += 1
            finding_rows.append(row)
        devices.append({
            "observation": observation.to_dict(),
            "findings": finding_rows,
        })
    summary = {
        "devices": len(observations),
        "findings": total,
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
    }
    from .reporting.compliance import build_inventory_compliance
    from .reporting.inventory import (
        render_inventory_html,
        render_inventory_markdown,
    )

    from .detect.inventory import BASELINE_RULES

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
            "baseline": {
                "enabled": baseline is not None,
                "devices": len(baseline) if baseline is not None else 0,
                "rule_count": len(BASELINE_RULES) if baseline is not None else 0,
                "rules_fingerprint": (
                    baseline_fingerprint if baseline is not None else None
                ),
            },
        },
        "summary": summary,
        "compliance": build_inventory_compliance(devices),
        "devices": devices,
    }
    if args.trace:
        from .casework.trace import write_traces

        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_inventory_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_inventory_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for device in devices:
            obs = device["observation"]
            label = obs.get("device_class") or "未知设备"
            vendor = f"（{obs['vendor']}）" if obs.get("vendor") else ""
            print(
                f"设备 {obs['ip']} {label}{vendor} · {obs['observation_id']} · "
                f"发现 {len(device['findings'])} 条",
                flush=True,
            )
            for finding in device["findings"]:
                print(
                    f"  [{finding['severity']}] {finding['category']}："
                    f"{finding['reason']}（{finding['evidence']}）· "
                    f"{finding['finding_id']} · {finding['verification_status']}",
                    flush=True,
                )
        baseline_text = (
            f" · 基线 {len(baseline)} 台（漂移规则 {len(BASELINE_RULES)} 条）"
            if baseline is not None else ""
        )
        print(
            f"设备 {summary['devices']} 台 · 发现 {summary['findings']} 条 · "
            f"规则 {detector.count} 条 · 指纹 {detector.fingerprint}"
            f"{baseline_text}",
            flush=True,
        )
    return EXIT_FINDINGS if total else EXIT_OK


def _run_flow(argv: list[str]) -> int:
    """网络流快照检测：只读快照→确定性规则→候选发现（不抓包、不执行）。"""
    from .connectors import ConnectorError, FlowConnector
    from .detect.flows import FlowDetector

    args = build_flow_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input:
        print("错误：需要指定网络流快照文件", file=sys.stderr)
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        flows = FlowConnector(
            args.input, max_records=args.max_records
        ).records()
    except (ConnectorError, ValueError) as exc:
        print(f"错误：快照不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    devices_by_ip = {}
    if args.inventory:
        from .connectors import InventoryConnector

        try:
            observations = InventoryConnector(
                args.inventory, max_records=args.max_records
            ).records()
        except (ConnectorError, ValueError) as exc:
            print(f"错误：设备快照不可用：{exc}", file=sys.stderr)
            return EXIT_USAGE
        for observation in observations:
            devices_by_ip[observation.ip] = observation
    from .contracts.flows import flow_contracts

    detector = FlowDetector()
    findings = detector.detect(flows)
    flows_by_id = {flow.flow_id: flow for flow in flows}
    ports_by_src: dict[str, set[int]] = {}
    for flow in flows:
        ports_by_src.setdefault(flow.src_ip, set()).add(flow.dst_port)
    finding_rows = []
    cases = []
    case_index = 0
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        row = finding.to_dict()
        flow = flows_by_id.get(finding.flow_id) if finding.flow_id else None
        row["contracts"] = flow_contracts(
            finding, rule_version=detector.fingerprint, flow=flow,
            src_ports=ports_by_src.get(finding.src_ip, ()),
        )
        target_ip = flow.dst_ip if flow is not None else finding.src_ip
        device = devices_by_ip.get(target_ip)
        if device is not None:
            row["device"] = {
                "ip": device.ip,
                "device_class": device.device_class,
                "vendor": device.vendor,
                "observation_id": device.observation_id,
            }
        if args.trace:
            from .casework.flow_case import run_flow_case

            cases.append(run_flow_case(
                finding, rule_version=detector.fingerprint, flow=flow,
                src_ports=ports_by_src.get(finding.src_ip, ()),
                index=case_index,
            ))
            case_index += 1
        finding_rows.append(row)
    summary = {
        "flows": len(flows),
        "findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
        "with_device_context": sum(1 for row in finding_rows if "device" in row),
    }
    from .reporting.compliance import build_flow_compliance
    from .reporting.flows import render_flow_html, render_flow_markdown

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": summary,
        "compliance": build_flow_compliance(finding_rows),
        "findings": finding_rows,
    }
    if args.trace:
        from .casework.trace import write_traces

        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_flow_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_flow_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for row in finding_rows:
            target = (
                f"{row['src_ip']} → {row['dst_ip']}:{row['dst_port']}"
                if row["flow_id"] else f"源 {row['src_ip']}（聚合）"
            )
            device = row.get("device") or {}
            device_text = (
                f" · 设备 {device.get('device_class') or device.get('ip')}"
                if device else ""
            )
            print(
                f"[{row['severity']}] {row['category']}：{row['reason']}"
                f"（{row['evidence']}）· {target}{device_text} · "
                f"{row['finding_id']} · {row['verification_status']}",
                flush=True,
            )
        print(
            f"流 {summary['flows']} 条 · 发现 {summary['findings']} 条 · "
            f"规则 {detector.count} 条 · 指纹 {detector.fingerprint}",
            flush=True,
        )
    return EXIT_FINDINGS if findings else EXIT_OK


def _overview_log_report(path: str, max_records: int) -> dict:
    from .reporting import build_report

    try:
        config = load({"MODEL_BACKEND": "cpu"})
    except ConfigError as exc:
        raise ValueError(f"配置错误：{exc}") from exc
    pipeline = _build_pipeline(config, None)
    payload = _load_input(path)
    deduper = Deduper(config.dedupe_seconds)
    alerts, _ = pipeline.prepare_payload(payload, deduper)
    events = pipeline.process_alerts(alerts)
    return build_report(events, detector=pipeline.detector)


def _overview_host_report(path: str, max_records: int) -> dict:
    from .connectors import HostSnapshotConnector
    from .detect.host import HostDetector
    from .reporting.compliance import build_host_compliance

    snapshots = HostSnapshotConnector(path, max_records=max_records).records()
    detector = HostDetector()
    findings = detector.detect(snapshots)
    rows = [finding.to_dict() for finding in findings]
    by_severity: dict[str, int] = {}
    for row in rows:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "hosts": len(snapshots), "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
        },
        "compliance": build_host_compliance(rows),
        "findings": rows,
    }


def _overview_falco_report(path: str, max_records: int) -> dict:
    from .connectors import FalcoConnector
    from .detect.falco import FalcoDetector
    from .reporting.compliance import build_falco_compliance

    alerts = FalcoConnector(path, max_records=max_records).records()
    detector = FalcoDetector()
    findings = detector.detect(alerts)
    rows = [finding.to_dict() for finding in findings]
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_priority: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        by_priority[finding.priority] = by_priority.get(finding.priority, 0) + 1
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "alerts": len(alerts),
            "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
            "by_rule": dict(sorted(by_rule.items())),
            "by_priority": dict(sorted(by_priority.items())),
        },
        "compliance": build_falco_compliance(rows),
        "findings": rows,
    }


def _overview_identity_report(path: str, max_records: int) -> dict:
    from .connectors import IdentitySnapshotConnector
    from .detect.identity import IdentityDetector
    from .reporting.compliance import build_identity_compliance

    snapshots = IdentitySnapshotConnector(path, max_records=max_records).records()
    detector = IdentityDetector()
    findings = detector.detect(snapshots)
    rows = [finding.to_dict() for finding in findings]
    by_severity: dict[str, int] = {}
    for row in rows:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "identity_domains": len(snapshots),
            "users": sum(len(snapshot.users) for snapshot in snapshots),
            "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
        },
        "compliance": build_identity_compliance(rows),
        "findings": rows,
    }


def _overview_inventory_report(path: str, max_records: int) -> dict:
    from .connectors import ConnectorError, InventoryConnector
    from .detect.inventory import InventoryDetector
    from .reporting.compliance import build_inventory_compliance

    observations = InventoryConnector(path, max_records=max_records).records()
    detector = InventoryDetector()
    devices = []
    by_severity: dict[str, int] = {}
    total = 0
    for observation in observations:
        findings = detector.detect(observation)
        rows = []
        for finding in findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
            rows.append(finding.to_dict())
        total += len(rows)
        devices.append({
            "observation": observation.to_dict(), "findings": rows,
        })
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "devices": len(observations), "findings": total,
            "by_severity": dict(sorted(by_severity.items())),
        },
        "compliance": build_inventory_compliance(devices),
        "devices": devices,
    }


def _overview_flow_report(path: str, max_records: int) -> dict:
    from .connectors import FlowConnector
    from .detect.flows import FlowDetector
    from .reporting.compliance import build_flow_compliance

    flows = FlowConnector(path, max_records=max_records).records()
    detector = FlowDetector()
    findings = detector.detect(flows)
    rows = [finding.to_dict() for finding in findings]
    by_severity: dict[str, int] = {}
    for row in rows:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "flows": len(flows), "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
        },
        "compliance": build_flow_compliance(rows),
        "findings": rows,
    }


def _overview_cloud_report(path: str, max_records: int) -> dict:
    from .connectors import CloudConnector
    from .detect.cloud import CloudDetector
    from .reporting.compliance import build_cloud_compliance

    resources = CloudConnector(path, max_records=max_records).records()
    detector = CloudDetector()
    findings = detector.detect(resources)
    rows = [finding.to_dict() for finding in findings]
    by_severity: dict[str, int] = {}
    for row in rows:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "resources": len(resources), "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
        },
        "compliance": build_cloud_compliance(rows),
        "findings": rows,
    }


def _overview_web_report(path: str, max_records: int) -> dict:
    from .connectors import WebAccessConnector
    from .detect.web import WebDetector
    from .reporting.compliance import build_web_compliance

    records = WebAccessConnector(path, max_records=max_records).records()
    detector = WebDetector()
    findings = detector.detect(records)
    rows = [finding.to_dict() for finding in findings]
    by_severity: dict[str, int] = {}
    for row in rows:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "records": len(records), "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
        },
        "compliance": build_web_compliance(rows),
        "findings": rows,
    }


def _overview_deps_report(path: str, max_records: int,
                          advisories_path: str | None = None,
                          sbom_path: str | None = None) -> dict:
    from .detect.deps import (
        DepsDetector,
        load_sbom,
        match_advisories,
        scan_manifests,
    )
    from .reporting.compliance import build_deps_compliance

    advisories = ()
    if advisories_path:
        from .connectors.advisory_loader import load_advisories

        advisories = tuple(load_advisories(advisories_path))
    scan = scan_manifests(path, max_files=max_records)
    entries = scan.entries
    sbom_components = 0
    if sbom_path:
        sbom_entries = load_sbom(sbom_path)
        sbom_components = len(sbom_entries)
        entries = entries + sbom_entries
    detector = DepsDetector()
    findings = detector.detect(entries)
    rows = [finding.to_dict() for finding in findings]
    advisory_rows = [
        match.to_dict() for match in match_advisories(entries, advisories)
    ]
    by_severity: dict[str, int] = {}
    for row in rows + advisory_rows:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": {
            "manifests": scan.manifest_count,
            "skipped_manifests": scan.skipped,
            "dependencies": sum(
                1 for e in entries if e.kind == "package"),
            "sboms": 1 if sbom_path else 0,
            "sbom_components": sbom_components,
            "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
            "advisories": len(advisories),
            "advisory_matches": len(advisory_rows),
        },
        "compliance": build_deps_compliance(rows + advisory_rows),
        "findings": rows,
        "advisory_matches": advisory_rows,
    }


def _overview_code_report(path: str, max_records: int) -> dict:
    """代码目录 SAST 粗筛：只读扫描，不调用模型、不落盘、不执行被扫描代码。"""
    from codescan.baseline import annotate
    from codescan.cli import _NoModelJudge, _build_scanner
    from codescan.pipeline import analyze
    from codescan.report import FileReport, _public_finding
    from codescan.scanner import rules_digest
    from codescan.tree import (
        DEFAULT_MAX_FILE_BYTES,
        TreeError,
        collect_python_files,
        read_source,
    )

    from .reporting.compliance import build_code_compliance

    try:
        plan = collect_python_files(path, max_files=max_records)
    except TreeError as exc:
        raise ValueError(str(exc)) from exc
    scanner = _build_scanner(plan.root)
    judge = _NoModelJudge().judge
    rows: list[dict] = []
    by_severity: dict[str, int] = {}
    severity_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    for source in plan.files:
        code, error = read_source(source.path, DEFAULT_MAX_FILE_BYTES)
        if error:
            continue
        try:
            analysis = analyze(code, scanner=scanner, judge=judge)
        except Exception:
            continue
        annotate(analysis.findings, source.relative, code, set())
        for finding in analysis.findings:
            if finding.get("status") not in ("confirmed", "degraded"):
                continue
            public = _public_finding(finding)
            severity = severity_map.get(
                str(public.get("severity") or "").upper(), "unknown")
            line = int(public.get("line") or 0)
            target = f"{source.relative}:{line}" if line else source.relative
            rule_id = public.get("rule_id") or "rule"
            evidence = (
                f"{rule_id} · {source.relative}:{line or '-'} · "
                f"判定 {public.get('status')}"
            )
            by_severity[severity] = by_severity.get(severity, 0) + 1
            rows.append({
                "finding_id": f"cs-{public.get('fingerprint')}",
                "rule_id": rule_id,
                "category": public.get("vuln_type") or "未知",
                "severity": severity,
                "reason": public.get("message") or public.get("note") or "",
                "evidence": evidence,
                "target": target,
                "verification_status": "UNCONFIRMED",
                "status": public.get("status"),
            })
    return {
        "schema_version": "1.0",
        "detector": {
            "rule_count": scanner.rule_count(),
            "rules_fingerprint": rules_digest(scanner.rule_files()),
        },
        "summary": {
            "files": len(plan.files), "findings": len(rows),
            "by_severity": dict(sorted(by_severity.items())),
            "truncated": bool(plan.truncated),
        },
        "compliance": build_code_compliance(rows),
        "findings": rows,
    }


def _run_host(argv: list[str]) -> int:
    """主机快照检测：只读离线快照→确定性规则→候选发现（不连主机、不执行命令）。"""
    from .connectors import ConnectorError, HostSnapshotConnector
    from .detect.host import HostDetector

    args = build_host_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input:
        print("错误：需要指定主机快照文件", file=sys.stderr)
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        snapshots = HostSnapshotConnector(
            args.input, max_records=args.max_records
        ).records()
    except (ConnectorError, ValueError) as exc:
        print(f"错误：快照不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    from .contracts.host import host_contracts

    detector = HostDetector()
    findings = detector.detect(snapshots)
    snapshots_by_key = {snapshot.host_key: snapshot for snapshot in snapshots}
    finding_rows = []
    cases = []
    case_index = 0
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        snapshot = snapshots_by_key[finding.host_key]
        row = finding.to_dict()
        row["contracts"] = host_contracts(
            finding, rule_version=detector.fingerprint, snapshot=snapshot)
        if args.trace:
            from .casework.host_case import run_host_case

            cases.append(run_host_case(
                finding, rule_version=detector.fingerprint,
                snapshot=snapshot, index=case_index,
            ))
            case_index += 1
        finding_rows.append(row)
    summary = {
        "hosts": len(snapshots),
        "findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
    }
    from .reporting.compliance import build_host_compliance
    from .reporting.host import render_host_html, render_host_markdown

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": summary,
        "compliance": build_host_compliance(finding_rows),
        "findings": finding_rows,
    }
    if args.trace:
        from .casework.trace import write_traces

        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_host_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_host_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for finding in findings:
            print(
                f"[{finding.severity}] {finding.category}：{finding.reason}"
                f"（{finding.evidence}）· {finding.hostname} · "
                f"{finding.finding_id} · {finding.verification_status}",
                flush=True,
            )
        print(
            f"主机 {summary['hosts']} 台 · 发现 {summary['findings']} 条 · "
            f"规则 {detector.count} 条 · 指纹 {detector.fingerprint}",
            flush=True,
        )
    return EXIT_FINDINGS if findings else EXIT_OK


def _run_falco(argv: list[str]) -> int:
    """Falco 离线告警导入：只读离线 JSONL→确定性归类→候选发现（不运行 Falco、不执行命令）。"""
    from .connectors import ConnectorError, FalcoConnector
    from .detect.falco import FalcoDetector

    args = build_falco_parser().parse_args(argv)
    if not args.input:
        print("错误：需要指定 Falco 告警 JSONL 文件", file=sys.stderr)
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        alerts = FalcoConnector(
            args.input, max_records=args.max_records
        ).records()
    except (ConnectorError, ValueError) as exc:
        print(f"错误：告警不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    detector = FalcoDetector()
    findings = detector.detect(alerts)
    finding_rows = []
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_priority: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        by_priority[finding.priority] = by_priority.get(finding.priority, 0) + 1
        finding_rows.append(finding.to_dict())
    summary = {
        "alerts": len(alerts),
        "findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
        "by_priority": dict(sorted(by_priority.items())),
    }
    from .reporting.compliance import build_falco_compliance
    from .reporting.falco import render_falco_html, render_falco_markdown

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": summary,
        "compliance": build_falco_compliance(finding_rows),
        "findings": finding_rows,
    }
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_falco_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_falco_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for finding in findings:
            target = f"{finding.hostname or '-'} · {finding.falco_rule}"
            print(
                f"[{finding.severity}] {finding.category}：{finding.reason}"
                f"（{finding.evidence}）· {target} · "
                f"{finding.finding_id} · {finding.verification_status}",
                flush=True,
            )
        print(
            f"告警 {summary['alerts']} 条 · 发现 {summary['findings']} 条 · "
            f"规则 {detector.count} 条 · 指纹 {detector.fingerprint}",
            flush=True,
        )
    return EXIT_FINDINGS if findings else EXIT_OK


def _run_demo(argv: list[str]) -> int:
    """一键体验：内置示例跑通全部域，生成一份统一报告；演示成功返回 0。"""
    args = build_demo_parser().parse_args(argv)
    examples = Path(__file__).resolve().parent.parent / "examples"
    needed = [
        examples / "sample-alerts.jsonl",
        examples / "host-snapshots.jsonl",
        examples / "falco-alerts.jsonl",
        examples / "network-flows.jsonl",
        examples / "cloud-resources.jsonl",
        examples / "web-access.jsonl",
        examples / "passive-devices.jsonl",
        examples / "identity-snapshots.jsonl",
        examples / "advisories.jsonl",
        examples / "supply-chain",
        examples / "vulnerable",
    ]
    missing = [str(path) for path in needed if not path.exists()]
    if missing:
        print(f"错误：演示数据缺失：{', '.join(missing)}", file=sys.stderr)
        return EXIT_USAGE
    out_html = args.out_html or str(Path.cwd() / "sec-ai-demo.html")
    overview_argv = [
        "overview",
        "--log", str(examples / "sample-alerts.jsonl"),
        "--host", str(examples / "host-snapshots.jsonl"),
        "--falco", str(examples / "falco-alerts.jsonl"),
        "--flow", str(examples / "network-flows.jsonl"),
        "--cloud", str(examples / "cloud-resources.jsonl"),
        "--web", str(examples / "web-access.jsonl"),
        "--inventory", str(examples / "passive-devices.jsonl"),
        "--identity", str(examples / "identity-snapshots.jsonl"),
        "--deps", str(examples / "supply-chain"),
        "--advisories", str(examples / "advisories.jsonl"),
        "--code", str(examples / "vulnerable"),
        "--out-html", out_html,
    ]
    if args.out_md:
        overview_argv += ["--out-md", args.out_md]
    if args.json:
        code = _run_overview(overview_argv + ["--json"])
        if code == EXIT_USAGE:
            return code
        print(f"报告已写入：{out_html}", file=sys.stderr)
        return EXIT_OK
    import contextlib
    import io

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = _run_overview(overview_argv + ["--json"])
    if code == EXIT_USAGE:
        return code
    report = json.loads(buffer.getvalue())
    summary = report["summary"]
    print(
        f"演示完成：{summary['domains']} 个域，"
        f"{summary['findings']} 条候选发现（UNCONFIRMED）",
        flush=True,
    )
    print(f"报告：{out_html}", flush=True)
    print("说明：演示只读、离线、不执行处置；发现需人工复核。", flush=True)
    return EXIT_OK


def _run_gui(argv: list[str]) -> int:
    """启动桌面一键体验窗口。"""
    args = build_gui_parser().parse_args(argv)
    from .gui import launch

    return launch(open_browser=not args.no_browser)


def _run_identity(argv: list[str]) -> int:
    """身份/账号快照检测：只读离线快照→确定性规则→候选发现（不连 IdP、不改账号）。"""
    from .connectors import ConnectorError, IdentitySnapshotConnector
    from .detect.identity import IdentityDetector

    args = build_identity_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input:
        print("错误：需要指定身份快照文件", file=sys.stderr)
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        snapshots = IdentitySnapshotConnector(
            args.input, max_records=args.max_records
        ).records()
    except (ConnectorError, ValueError) as exc:
        print(f"错误：快照不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    from .contracts.identity import identity_contracts

    detector = IdentityDetector()
    findings = detector.detect(snapshots)
    snapshots_by_key = {snapshot.identity_key: snapshot for snapshot in snapshots}
    finding_rows = []
    cases = []
    case_index = 0
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        snapshot = snapshots_by_key[finding.identity_key]
        row = finding.to_dict()
        row["contracts"] = identity_contracts(
            finding, rule_version=detector.fingerprint, snapshot=snapshot)
        if args.trace:
            from .casework.identity_case import run_identity_case

            cases.append(run_identity_case(
                finding, rule_version=detector.fingerprint,
                snapshot=snapshot, index=case_index,
            ))
            case_index += 1
        finding_rows.append(row)
    summary = {
        "identity_domains": len(snapshots),
        "users": sum(len(snapshot.users) for snapshot in snapshots),
        "findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
    }
    from .reporting.compliance import build_identity_compliance
    from .reporting.identity import render_identity_html, render_identity_markdown

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": summary,
        "compliance": build_identity_compliance(finding_rows),
        "findings": finding_rows,
    }
    if args.trace:
        from .casework.trace import write_traces

        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_identity_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_identity_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for finding in findings:
            idp = finding.idp or "-"
            print(
                f"[{finding.severity}] {finding.category}：{finding.reason}"
                f"（{finding.evidence}）· {finding.domain}/{idp} · "
                f"{finding.finding_id} · {finding.verification_status}",
                flush=True,
            )
        print(
            f"身份域 {summary['identity_domains']} 个 · 账号 {summary['users']} 个 · "
            f"发现 {summary['findings']} 条 · 规则 {detector.count} 条 · "
            f"指纹 {detector.fingerprint}",
            flush=True,
        )
    return EXIT_FINDINGS if findings else EXIT_OK


def _run_deps(argv: list[str]) -> int:
    """离线依赖清单检测：只读清单→确定性配置卫生规则→候选发现（不联网、不判定已知漏洞）。"""
    from .detect.deps import (
        DepsDetector,
        ManifestError,
        ManifestScan,
        load_sbom,
        match_advisories,
        scan_manifests,
    )

    args = build_deps_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input and not args.sbom:
        print("错误：需要指定代码/项目目录或 --sbom", file=sys.stderr)
        return EXIT_USAGE
    if args.max_files <= 0:
        print("错误：--max-files 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        if args.input:
            scan = scan_manifests(args.input, max_files=args.max_files)
        else:
            scan = ManifestScan(entries=(), manifest_count=0)
    except ManifestError as exc:
        print(f"错误：清单不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    sbom_components = 0
    entries = scan.entries
    if args.sbom:
        try:
            sbom_entries = load_sbom(args.sbom)
        except ManifestError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return EXIT_USAGE
        sbom_components = len(sbom_entries)
        entries = entries + sbom_entries
    advisories = ()
    if args.advisories:
        from .connectors import ConnectorError
        from .connectors.advisory_loader import load_advisories

        try:
            advisories = tuple(load_advisories(args.advisories))
        except ConnectorError as exc:
            print(f"错误：通告快照不可用：{exc}", file=sys.stderr)
            return EXIT_USAGE
    from .contracts.deps import advisory_deps_contracts, deps_contracts

    detector = DepsDetector()
    findings = detector.detect(entries)
    advisory_findings = match_advisories(entries, advisories)
    entries_by_source: dict[str, list] = {}
    for entry in entries:
        entries_by_source.setdefault(entry.source, []).append(entry)
    finding_rows = []
    advisory_rows = []
    cases = []
    case_index = 0
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for match in advisory_findings:
        by_severity[match.severity] = by_severity.get(match.severity, 0) + 1
        match_row = match.to_dict()
        match_row["contracts"] = advisory_deps_contracts(
            match, source_entries=entries_by_source.get(match.source, ()))
        advisory_rows.append(match_row)
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        row = finding.to_dict()
        row["contracts"] = deps_contracts(
            finding, rule_version=detector.fingerprint,
            source_entries=entries_by_source.get(finding.source, ()))
        if args.trace:
            from .casework.deps_case import run_deps_case

            cases.append(run_deps_case(
                finding, rule_version=detector.fingerprint,
                source_entries=entries_by_source.get(finding.source, ()),
                index=case_index,
            ))
            case_index += 1
        finding_rows.append(row)
    summary = {
        "manifests": scan.manifest_count,
        "skipped_manifests": scan.skipped,
        "dependencies": sum(1 for e in entries if e.kind == "package"),
        "sboms": 1 if args.sbom else 0,
        "sbom_components": sbom_components,
        "findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
        "advisories": len(advisories),
        "advisory_matches": len(advisory_findings),
    }
    from .reporting.compliance import build_deps_compliance
    from .reporting.deps import render_deps_html, render_deps_markdown

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": summary,
        "compliance": build_deps_compliance(
            finding_rows + advisory_rows),
        "findings": finding_rows,
        "advisory_matches": advisory_rows,
    }
    if args.trace:
        for match in advisory_findings:
            from .casework.deps_case import run_advisory_case

            cases.append(run_advisory_case(
                match,
                source_entries=entries_by_source.get(match.source, ()),
                index=case_index,
            ))
            case_index += 1
        from .casework.trace import write_traces

        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_deps_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_deps_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for finding in findings:
            target = (f"{finding.ecosystem}/{finding.name}"
                      if finding.ecosystem else finding.source)
            print(
                f"[{finding.severity}] {finding.category}：{finding.reason}"
                f"（{finding.evidence}）· {target} · "
                f"{finding.finding_id} · {finding.verification_status}",
                flush=True,
            )
        for match in advisory_findings:
            target = f"{match.ecosystem}/{match.name} {match.version}"
            print(
                f"[{match.severity}] 已知漏洞通告命中：{match.reason}"
                f"（{match.evidence}）· {target} · {match.finding_id} · "
                f"{match.verification_status}",
                flush=True,
            )
        summary_line = (
            f"清单 {summary['manifests']} 个 · 依赖 {summary['dependencies']} 条 · "
            f"发现 {summary['findings']} 条 · 规则 {detector.count} 条 · "
            f"指纹 {detector.fingerprint}"
        )
        if args.sbom:
            summary_line += (
                f" · SBOM 1 个（组件 {summary['sbom_components']} 条）"
            )
        if args.advisories:
            summary_line += (
                f" · 通告 {summary['advisories']} 条 · "
                f"通告命中 {summary['advisory_matches']} 条"
            )
        print(summary_line, flush=True)
    return EXIT_FINDINGS if findings or advisory_findings else EXIT_OK


def _attach_review(report: dict, path: str):
    """把人工评审记录叠加到统一报告；返回错误文本或 None。"""
    from .connectors import ConnectorError
    from .connectors.reviews import ReviewConnector
    from .reporting.review import build_review_summary

    try:
        records = ReviewConnector(path).records()
    except ConnectorError as exc:
        return str(exc)
    report["review"] = build_review_summary(records, report)
    return None


def _review_line(report: dict) -> str | None:
    review = report.get("review") or {}
    if not review:
        return None
    stats = review.get("summary") or {}
    coverage = review.get("review_coverage") or {}
    controls = coverage.get("compliance_controls") or {}
    line = (
        f"人工评审：记录 {stats.get('records', 0)} 条 · "
        f"发现评审覆盖 {coverage.get('reviewed', 0)}/"
        f"{coverage.get('findings_total', 0)} · "
        f"合规控制项已批准 {len(controls.get('approved') or [])}/"
        f"{controls.get('total', 0)}"
    )
    unknown = coverage.get("unknown_finding_ids") or []
    if unknown:
        line += " · 未知发现 ID " + "、".join(unknown)
    return line


def apply_advisories(requested, args):
    """把 --advisories/--sbom 绑定到 deps 域构建器；未给 --deps 时返回 None 表示用法错误。"""
    advisories = getattr(args, "advisories", None)
    sbom = getattr(args, "sbom", None)
    if not advisories and not sbom:
        return requested
    if not args.deps:
        return None
    updated = []
    for domain, path, builder in requested:
        if domain == "deps":
            def bound(p, m, _adv=advisories, _sbom=sbom, _builder=builder):
                return _builder(p, m, advisories_path=_adv, sbom_path=_sbom)
            updated.append((domain, path, bound))
        else:
            updated.append((domain, path, builder))
    return updated


def _run_review(argv: list[str]) -> int:
    """人工评审记录汇总：只读校验、元数据汇总，可叠加报告算评审覆盖。"""
    from .connectors import ConnectorError
    from .connectors.reviews import ReviewConnector
    from .reporting.review import build_review_summary, render_review_markdown

    args = build_review_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input:
        print("错误：需要指定人工评审记录文件", file=sys.stderr)
        return EXIT_USAGE
    try:
        records = ReviewConnector(args.input).records()
    except ConnectorError as exc:
        print(f"错误：评审记录不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.trace:
        from .casework.review_case import run_review_case
        from .casework.trace import write_traces

        cases = [run_review_case(record, index=index)
                 for index, record in enumerate(records)]
        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    report = None
    if args.report:
        try:
            report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            print("错误：报告不可用：无法读取或不是合法 JSON", file=sys.stderr)
            return EXIT_USAGE
        if not isinstance(report, dict):
            print("错误：报告不可用：顶层必须是对象", file=sys.stderr)
            return EXIT_USAGE
    summary = build_review_summary(records, report)
    try:
        if args.out_md:
            Path(args.out_md).write_text(
                render_review_markdown(summary), encoding="utf-8")
    except OSError as exc:
        print(f"错误：汇总写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(summary, ensure_ascii=False), flush=True)
        return EXIT_OK
    stats = summary["summary"]
    decisions = "、".join(
        f"{key}×{value}" for key, value in stats["by_decision"].items()) or "—"
    print(
        f"评审记录 {stats['records']} 条（映射评审 {stats['mapping_reviews']} · "
        f"发现评审 {stats['finding_reviews']}）· 决定 {decisions}",
        flush=True,
    )
    coverage = summary.get("review_coverage")
    if coverage:
        controls = coverage["compliance_controls"]
        print(
            f"发现评审覆盖：{coverage['reviewed']}/{coverage['findings_total']} · "
            f"未评审 {coverage['unreviewed']} 条 · "
            f"合规控制项已批准 {len(controls['approved'])}/{controls['total']}",
            flush=True,
        )
        if coverage["unknown_finding_ids"]:
            print("未知发现 ID：" + "、".join(coverage["unknown_finding_ids"]),
                  flush=True)
    return EXIT_OK


def _run_runpack(argv: list[str]) -> int:
    """包级统一运行：按垂直包声明的 provider 选择允许的域输入并出统一报告。"""
    from .connectors import ConnectorError
    from .packs.builtin import BUILTIN_PACKS
    from .reporting.unified import (
        DOMAIN_LABELS,
        build_unified_report,
        render_unified_html,
        render_unified_markdown,
    )

    args = build_runpack_parser().parse_args(argv)
    if not args.pack:
        print("错误：需要指定垂直包 ID", file=sys.stderr)
        return EXIT_USAGE
    pack = next((item for item in BUILTIN_PACKS if item.id == args.pack), None)
    if pack is None:
        available = "/".join(sorted(item.id for item in BUILTIN_PACKS))
        print(f"错误：未知垂直包：{args.pack}（可选：{available}）", file=sys.stderr)
        return EXIT_USAGE
    provider_by_domain = {
        "logs": "logfile", "host": "host", "identity": "identity",
        "inventory": "inventory", "flow": "flow", "cloud": "cloud",
        "web": "web", "code": "codetree", "deps": "codetree",
        "falco": "falco",
    }
    flag_by_domain = {
        "logs": "--log", "host": "--host", "identity": "--identity",
        "inventory": "--inventory", "flow": "--flow", "cloud": "--cloud",
        "web": "--web", "code": "--code", "deps": "--deps",
        "falco": "--falco",
    }
    all_requested = [
        ("logs", args.log, _overview_log_report),
        ("host", args.host, _overview_host_report),
        ("identity", args.identity, _overview_identity_report),
        ("inventory", args.inventory, _overview_inventory_report),
        ("flow", args.flow, _overview_flow_report),
        ("cloud", args.cloud, _overview_cloud_report),
        ("web", args.web, _overview_web_report),
        ("code", args.code, _overview_code_report),
        ("deps", args.deps, _overview_deps_report),
        ("falco", args.falco, _overview_falco_report),
    ]
    allowed = [
        (domain, path, builder) for domain, path, builder in all_requested
        if provider_by_domain[domain] in pack.providers
    ]
    for domain, path, _ in all_requested:
        if path and provider_by_domain[domain] not in pack.providers:
            print(
                f"错误：域 {DOMAIN_LABELS[domain]} 不属于包 {pack.title}（{pack.id}）",
                file=sys.stderr,
            )
            return EXIT_USAGE
    requested = [(domain, path, builder) for domain, path, builder in allowed if path]
    if not requested:
        flags = "/".join(flag_by_domain[domain] for domain, _, _ in allowed)
        print(
            f"错误：包 {pack.title}（{pack.id}）至少需要一个域的输入（{flags}）",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    if args.advisories and not args.deps:
        print("错误：--advisories 需要同时指定 --deps", file=sys.stderr)
        return EXIT_USAGE
    if args.sbom and not args.deps:
        print("错误：--sbom 需要同时指定 --deps", file=sys.stderr)
        return EXIT_USAGE
    parts: dict[str, dict] = {}
    for domain, path, builder in apply_advisories(requested, args):
        try:
            parts[domain] = builder(path, args.max_records)
        except _InputError:
            print(f"错误：{domain} 输入不可用：{path}", file=sys.stderr)
            return EXIT_USAGE
        except (ConnectorError, ValueError) as exc:
            label = "输入不可用" if domain in ("code", "deps") else "快照不可用"
            print(f"错误：{domain} {label}：{exc}", file=sys.stderr)
            return EXIT_USAGE
    report = build_unified_report(parts)
    report["pack"] = {
        "id": pack.id,
        "title": pack.title,
        "status": pack.status,
        "evidence_level": pack.evidence_level,
        "domains": list(pack.domains),
        "providers": list(pack.providers),
    }
    if args.review:
        error = _attach_review(report, args.review)
        if error:
            print(f"错误：评审记录不可用：{error}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_unified_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_unified_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for entry in report["domains"]:
            severity = "、".join(
                f"{k}×{v}" for k, v in entry["by_severity"].items()
            ) or "—"
            print(
                f"域 {DOMAIN_LABELS[entry['domain']]}：条目 {entry['items']} · "
                f"发现 {entry['findings']} · 级别 {severity} · "
                f"规则 {entry['rule_count']} 条 · 指纹 {entry['rules_fingerprint']}",
                flush=True,
            )
            for row in entry["rows"]:
                print(
                    f"  [{row['severity']}] {row['category']}：{row['reason']}"
                    f"（{row['evidence']}）· {row['target']} · "
                    f"{row['finding_id']} · {row['verification_status']}",
                    flush=True,
                )
        summary = report["summary"]
        print(
            f"包 {pack.title}（{pack.id}）· 域 {summary['domains']} 个 · "
            f"发现 {summary['findings']} 条",
            flush=True,
        )
        review_line = _review_line(report)
        if review_line:
            print(review_line, flush=True)
    return EXIT_FINDINGS if report["summary"]["findings"] else EXIT_OK


def _run_overview(argv: list[str]) -> int:
    """跨域统一报告：一次汇总多个域快照的确定性规则发现（只读、离线、干跑）。"""
    from .connectors import ConnectorError
    from .reporting.unified import (
        DOMAIN_LABELS,
        build_unified_report,
        render_unified_html,
        render_unified_markdown,
    )

    args = build_overview_parser().parse_args(argv)
    requested = [
        ("logs", args.log, _overview_log_report),
        ("host", args.host, _overview_host_report),
        ("identity", args.identity, _overview_identity_report),
        ("inventory", args.inventory, _overview_inventory_report),
        ("flow", args.flow, _overview_flow_report),
        ("cloud", args.cloud, _overview_cloud_report),
        ("web", args.web, _overview_web_report),
        ("code", args.code, _overview_code_report),
        ("deps", args.deps, _overview_deps_report),
        ("falco", args.falco, _overview_falco_report),
    ]
    if not any(path for _, path, _ in requested):
        print(
            "错误：至少需要一个域的输入（--log/--host/--falco/--identity/--inventory/--flow/--cloud/--web/--code/--deps）",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    if args.advisories and not args.deps:
        print("错误：--advisories 需要同时指定 --deps", file=sys.stderr)
        return EXIT_USAGE
    if args.sbom and not args.deps:
        print("错误：--sbom 需要同时指定 --deps", file=sys.stderr)
        return EXIT_USAGE
    parts: dict[str, dict] = {}
    for domain, path, builder in apply_advisories(requested, args):
        if not path:
            continue
        try:
            parts[domain] = builder(path, args.max_records)
        except _InputError:
            print(f"错误：{domain} 输入不可用：{path}", file=sys.stderr)
            return EXIT_USAGE
        except (ConnectorError, ValueError) as exc:
            label = "输入不可用" if domain in ("code", "deps") else "快照不可用"
            print(f"错误：{domain} {label}：{exc}", file=sys.stderr)
            return EXIT_USAGE
    report = build_unified_report(parts)
    if args.review:
        error = _attach_review(report, args.review)
        if error:
            print(f"错误：评审记录不可用：{error}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_unified_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_unified_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for entry in report["domains"]:
            severity = "、".join(
                f"{k}×{v}" for k, v in entry["by_severity"].items()
            ) or "—"
            print(
                f"域 {DOMAIN_LABELS[entry['domain']]}：条目 {entry['items']} · "
                f"发现 {entry['findings']} · 级别 {severity} · "
                f"规则 {entry['rule_count']} 条 · 指纹 {entry['rules_fingerprint']}",
                flush=True,
            )
            for row in entry["rows"]:
                print(
                    f"  [{row['severity']}] {row['category']}：{row['reason']}"
                    f"（{row['evidence']}）· {row['target']} · "
                    f"{row['finding_id']} · {row['verification_status']}",
                    flush=True,
                )
        summary = report["summary"]
        print(
            f"域 {summary['domains']} 个 · 发现 {summary['findings']} 条",
            flush=True,
        )
        review_line = _review_line(report)
        if review_line:
            print(review_line, flush=True)
    return EXIT_FINDINGS if report["summary"]["findings"] else EXIT_OK


def _run_web(argv: list[str]) -> int:
    """Web 访问日志快照检测：只读离线快照→确定性规则→候选发现（不抓包、不主动探测）。"""
    from .connectors import ConnectorError, WebAccessConnector
    from .detect.web import WebDetector

    args = build_web_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input:
        print("错误：需要指定 Web 访问日志快照文件", file=sys.stderr)
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        records = WebAccessConnector(
            args.input, max_records=args.max_records
        ).records()
    except (ConnectorError, ValueError) as exc:
        print(f"错误：快照不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    from .contracts.web import web_contracts

    detector = WebDetector()
    findings = detector.detect(records)
    records_by_id = {record.access_id: record for record in records}
    paths_404: dict[str, set[str]] = {}
    for record in records:
        if record.status == 404:
            paths_404.setdefault(record.src_ip, set()).add(record.path)
    finding_rows = []
    cases = []
    case_index = 0
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        record = records_by_id.get(finding.access_id)
        paths = paths_404.get(finding.src_ip, ())
        row = finding.to_dict()
        row["contracts"] = web_contracts(
            finding, rule_version=detector.fingerprint,
            record=record, src_paths=paths,
        )
        if args.trace:
            from .casework.web_case import run_web_case

            cases.append(run_web_case(
                finding, rule_version=detector.fingerprint,
                record=record, src_paths=paths, index=case_index,
            ))
            case_index += 1
        finding_rows.append(row)
    summary = {
        "records": len(records),
        "findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
    }
    from .reporting.compliance import build_web_compliance
    from .reporting.web import render_web_html, render_web_markdown

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": summary,
        "compliance": build_web_compliance(finding_rows),
        "findings": finding_rows,
    }
    if args.trace:
        from .casework.trace import write_traces

        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_web_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_web_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for finding in findings:
            if not finding.access_id:
                target = f"源 {finding.src_ip}（聚合）"
            else:
                target = (
                    f"{finding.src_ip} → {finding.method} {finding.host or '-'}"
                    f"{finding.path}"
                )
            print(
                f"[{finding.severity}] {finding.category}：{finding.reason}"
                f"（{finding.evidence}）· {target} · {finding.finding_id} · "
                f"{finding.verification_status}",
                flush=True,
            )
        print(
            f"记录 {summary['records']} 条 · 发现 {summary['findings']} 条 · "
            f"规则 {detector.count} 条 · 指纹 {detector.fingerprint}",
            flush=True,
        )
    return EXIT_FINDINGS if findings else EXIT_OK


def _run_cloud(argv: list[str]) -> int:
    """云配置快照检测：只读离线快照→确定性规则→候选发现（不调用云 API，不执行）。"""
    from .connectors import CloudConnector, ConnectorError
    from .detect.cloud import CloudDetector

    args = build_cloud_parser().parse_args(argv)
    if args.replay:
        if args.input:
            print("错误：--replay 不接受 input 参数", file=sys.stderr)
            return EXIT_USAGE
        from .casework.trace import TraceError, replay

        try:
            result = replay(args.replay)
        except (TraceError, OSError) as exc:
            print(f"错误：trace 不可回放：{exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(f"回放：检查 {result.checked} 条，匹配 {result.matched} 条，"
                  f"跳过 {len(result.skipped)} 条", flush=True)
            for item in result.mismatches:
                print(f"  不一致：{item}", flush=True)
            for item in result.skipped:
                print(f"  跳过：{item}", flush=True)
            if result.ok and not result.skipped:
                print("回放通过", flush=True)
        return EXIT_OK if result.ok else EXIT_FINDINGS
    if not args.input:
        print("错误：需要指定云配置快照文件", file=sys.stderr)
        return EXIT_USAGE
    if args.max_records <= 0:
        print("错误：--max-records 必须为正", file=sys.stderr)
        return EXIT_USAGE
    try:
        resources = CloudConnector(
            args.input, max_records=args.max_records
        ).records()
    except (ConnectorError, ValueError) as exc:
        print(f"错误：快照不可用：{exc}", file=sys.stderr)
        return EXIT_USAGE
    from .contracts.cloud import cloud_contracts

    detector = CloudDetector()
    findings = detector.detect(resources)
    resources_by_key = {resource.resource_key: resource for resource in resources}
    finding_rows = []
    cases = []
    case_index = 0
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        resource = resources_by_key[finding.resource_key]
        row = finding.to_dict()
        row["contracts"] = cloud_contracts(
            finding, rule_version=detector.fingerprint,
            resource=resource,
        )
        if args.trace:
            from .casework.cloud_case import run_cloud_case

            cases.append(run_cloud_case(
                finding, rule_version=detector.fingerprint,
                resource=resource, index=case_index,
            ))
            case_index += 1
        finding_rows.append(row)
    summary = {
        "resources": len(resources),
        "findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_rule": dict(sorted(by_rule.items())),
    }
    from .reporting.cloud import render_cloud_html, render_cloud_markdown
    from .reporting.compliance import build_cloud_compliance

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "detector": {
            "rule_count": detector.count,
            "rules_fingerprint": detector.fingerprint,
        },
        "summary": summary,
        "compliance": build_cloud_compliance(finding_rows),
        "findings": finding_rows,
    }
    if args.trace:
        from .casework.trace import write_traces

        try:
            write_traces(args.trace, cases)
        except OSError as exc:
            print(f"错误：trace 写入失败：{exc}", file=sys.stderr)
            return EXIT_USAGE
    try:
        if args.out_html:
            Path(args.out_html).write_text(
                render_cloud_html(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).write_text(
                render_cloud_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"错误：报告写入失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(report, ensure_ascii=False), flush=True)
    else:
        for finding in findings:
            target = f"{finding.provider}/{finding.account_id or '-'}/{finding.resource_id}"
            print(
                f"[{finding.severity}] {finding.category}：{finding.reason}"
                f"（{finding.evidence}）· {target} · {finding.finding_id} · "
                f"{finding.verification_status}",
                flush=True,
            )
        print(
            f"资源 {summary['resources']} 条 · 发现 {summary['findings']} 条 · "
            f"规则 {detector.count} 条 · 指纹 {detector.fingerprint}",
            flush=True,
        )
    return EXIT_FINDINGS if findings else EXIT_OK


def _run_alert(argv: list[str]) -> int:
    """防御研判线：告警研判（原有 run() 逻辑，保持既有用法不变）。"""
    args = build_parser().parse_args(argv)
    if args.contracts and not args.json:
        print("错误：--contracts 只能与 --json 一起使用", file=sys.stderr)
        return EXIT_USAGE

    overrides: dict[str, str] = {}
    if args.profile:
        overrides["EDGE_PROFILE"] = args.profile
    if args.backend:
        overrides["MODEL_BACKEND"] = args.backend
    try:
        config = load(overrides or None)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return EXIT_USAGE

    if not args.input:
        print("错误：需要指定告警文件（或 - 表示 stdin）", file=sys.stderr)
        return EXIT_USAGE

    pipeline = _build_pipeline(config, args.rules_dir)
    audit = build_audit()

    if args.follow:
        return _run_follow(args, config, pipeline, audit)

    t_ingest = time.monotonic()
    payload = _load_input(args.input)
    deduper = Deduper(
        args.dedupe_seconds if args.dedupe_seconds is not None else config.dedupe_seconds
    )
    alerts, suppressed = pipeline.prepare_payload(payload, deduper)
    ingest_ms = int((time.monotonic() - t_ingest) * 1000)
    if not in_budget("ingest", ingest_ms):
        print(f"警告：ingest 阶段超预算：{ingest_ms}ms", file=sys.stderr)

    events = pipeline.process_alerts(alerts)

    t_present = time.monotonic()
    for event in events:
        _print_event(event, args.json, args.contracts)
    present_ms = int((time.monotonic() - t_present) * 1000)
    if not in_budget("present", present_ms):
        print(f"警告：present 阶段超预算：{present_ms}ms", file=sys.stderr)

    audit.record(
        "triage",
        total=len(events),
        confirmed=sum(e.adjudication["verdict"] == "attack" for e in events),
        dropped=sum(e.adjudication["verdict"] == "benign" for e in events),
        suppressed=suppressed,
        backend=config.backend,
        outcome="ok",
    )

    verdicts = {event.adjudication["verdict"] for event in events}
    if suppressed:
        print(f"抑制重复告警：{suppressed} 条", file=sys.stderr)
    if "attack" in verdicts:
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except _InputError as exc:
        print(f"错误：无法读取输入：{exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        return EXIT_OK
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
