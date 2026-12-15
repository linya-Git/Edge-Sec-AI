"""策略校验子命令的转发入口（实现与退出码在 engine/policy/cli.py）。"""
from __future__ import annotations


def _run_policy(argv: list[str]) -> int:
    """策略层：把 policy 子命令参数转给 engine.policy.cli。"""
    from engine.policy.cli import run as policy_run
    return policy_run(argv)
