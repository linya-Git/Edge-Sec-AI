"""CLI 入口：代码漏洞线扫描（`scan`）、确定性案件工作流（`case`）、策略校验（`policy`）
或防御研判线（默认）。

防御研判线：采集→检测→研判→处置（干跑），只读分析，不执行任何处置命令。
      用法不变：python -m engine.main alerts.jsonl [--follow]
代码漏洞线：粗筛→判定→修复模板，输出报告（首个参数为 scan），只读扫描，不执行被扫代码。
      用法：python -m engine.main scan <目录> [--out ...]
案件工作流：单条告警→case 装配→模板摘要→可选 trace（首个参数为 case，不接模型）。
      用法：python -m engine.main case <告警文件> [--trace out.jsonl]
            python -m engine.main case --replay out.jsonl
策略校验：授权 + 结构化任务判定（首个参数为 policy，只判断、不执行）。
      用法：python -m engine.main policy check --authorization auth.json --task task.json

退出码：0 成功；1 有疑似攻击/确认告警或回放不一致；2 参数/IO 错误。

实现按子命令拆在 `engine/cli/`：alert / case / scan / policy / factory / contracts_output。
本文件只保留分派，以及为兼容既有 import 而重新导出的子命令入口。
"""
from __future__ import annotations

import sys

from .cli.alert import _run_alert, build_parser  # noqa: F401  (兼容导出)
from .cli.case import _run_case, build_case_parser  # noqa: F401
from .cli.common import (
    CASE_SUBCOMMAND,
    EXIT_OK,
    EXIT_USAGE,
    POLICY_SUBCOMMAND,
    SCAN_SUBCOMMAND,
)
from .cli.factory import _InputError, _build_pipeline, _load_input  # noqa: F401
from .cli.policy import _run_policy
from .cli.scan import _run_scan, build_scan_parser  # noqa: F401

def _is_scan(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == SCAN_SUBCOMMAND


def _is_case(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == CASE_SUBCOMMAND


def _is_policy(argv: list[str]) -> bool:
    return bool(argv) and argv[0] == POLICY_SUBCOMMAND


def run(argv: list[str] | None = None) -> int:
    # argv=None 时 argparse 自己读 sys.argv[1:]；分派只在 argv 显式传入时做，
    # 否则把 sys.argv[1:] 传进来统一处理。
    argv = argv if argv is not None else sys.argv[1:]
    if _is_scan(argv):
        return _run_scan(argv)
    if _is_case(argv):
        return _run_case(argv)
    if _is_policy(argv):
        return _run_policy(argv)
    return _run_alert(argv)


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
