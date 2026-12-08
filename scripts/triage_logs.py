#!/usr/bin/env python3
"""兼容层：实现已移到 codescan/triage_cli.py。

保留本文件只为旧的 `scripts/triage_logs.py` 调用不中断；新用法：
    python3 -m engine.main triage <告警文件> [--out ...]
"""
from __future__ import annotations

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from codescan.triage_cli import build_parser, run  # noqa: E402,F401

if __name__ == "__main__":
    sys.exit(run(build_parser().parse_args()))
