#!/usr/bin/env bash
# 双击或运行本脚本即可打开 Sec-AI 的“一键体验”按钮窗口。
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m engine gui
