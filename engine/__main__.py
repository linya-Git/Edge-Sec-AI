"""支持 python3 -m engine 运行 CLI（等价于 python3 -m engine.main）。"""
from __future__ import annotations

import sys

from .main import main

if __name__ == "__main__":
    sys.exit(main())
