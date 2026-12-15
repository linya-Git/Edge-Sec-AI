#!/usr/bin/env python3
"""兼容入口：目录扫描 CLI 的实现已迁到 `codescan/cli.py`（2026-12-15 架构重构）。

保留本文件是为了不破坏既有命令与文档里的 `python3 scripts/scan_dir.py ...`；
实现不再位于 `scripts/`，`engine` 也不再反向 import 脚本目录。新代码请用
`python3 -m engine.main scan <目录>` 或 `python3 -m codescan.cli <目录>`。
"""
from __future__ import annotations

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from codescan.cli import (  # noqa: E402,F401  (re-export，兼容既有 import 路径)
    CliError,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_USAGE,
    _NoModelJudge,
    _read_source,
    _scan_dir_for,
    build_parser,
    main,
    run,
)

if __name__ == "__main__":
    sys.exit(main())
