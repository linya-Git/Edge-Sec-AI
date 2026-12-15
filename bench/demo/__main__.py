"""`python3 -m bench.demo` 入口：`build` 构建静态站，`record` 落 D0 逐题记录。

子命令各自复用 `bench.demo.build` / `bench.demo.record` 的 `main()`，两个模块仍可单独
`python3 -m bench.demo.build` / `-m bench.demo.record` 运行。这里只做分派，不加业务逻辑。
"""
from __future__ import annotations

import sys

USAGE = """用法：python3 -m bench.demo <子命令> [参数]

  build    把 D0 逐题记录（run-*.ndjson）构建成离线静态评测页
  record   用规则层跑题库，落逐题记录（NDJSON，只含元数据）

示例：
  python3 -m bench.demo build --data /tmp/secai-demo --out /tmp/secai-site
  python3 -m bench.demo record --player rules --out /tmp/secai-demo
"""


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(USAGE, end="", file=sys.stderr)
        return 2
    if args[0] in ("-h", "--help"):
        print(USAGE, end="")
        return 0
    command, rest = args[0], args[1:]
    if command == "build":
        from bench.demo.build import main as build_main

        return build_main(rest)
    if command == "record":
        from bench.demo.record import main as record_main

        return record_main(rest)
    print(f"未知子命令：{command}", file=sys.stderr)
    print(USAGE, end="", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())