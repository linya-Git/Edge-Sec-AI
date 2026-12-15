"""CLI 共用常量：退出码与子命令字面量（与 engine/main.py 导出的名字一致）。"""
from __future__ import annotations

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

# 子命令字面量：argv 首个参数是它时转给对应实现。
SCAN_SUBCOMMAND = "scan"
CASE_SUBCOMMAND = "case"
POLICY_SUBCOMMAND = "policy"
