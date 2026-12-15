"""代码漏洞线 scan 子命令的转发入口（参数定义在 codescan/cli.py）。"""
from __future__ import annotations

import argparse

from engine.cli.common import SCAN_SUBCOMMAND


def build_scan_parser() -> argparse.ArgumentParser:
    """代码漏洞线 `scan` 子命令的解析器；参数与 `codescan/cli.py` 共用一份定义。"""
    parser = argparse.ArgumentParser(
        prog="edge-secai scan",
        description="代码漏洞扫描：粗筛→模型判定→修复模板（代码漏洞线）。",
    )
    from codescan.cli import add_scan_arguments

    parser.add_argument(SCAN_SUBCOMMAND, help="字面量 scan")
    add_scan_arguments(parser)
    return parser


def _run_scan(argv: list[str]) -> int:
    """代码漏洞线：把 scan 子命令参数转给 codescan 的目录扫描。"""
    args = build_scan_parser().parse_args(argv)
    from codescan.cli import run as scan_run
    return scan_run(args)
