#!/usr/bin/env bash
# 最小检测靶场：构建隔离容器 → 跑行为脚本 → 采集 → 跑平台 overview → 清理。
#
# 安全边界：容器在 internal 网络内、无 privileged、无 host network、
# 不挂载宿主机目录（仅 behaviors 只读）；运行结束自动 down -v。
#
# 具体流程在 lab/labrun.py（命令行与图形面板共用）；这里只是薄封装。
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 lab/labrun.py "$@"
