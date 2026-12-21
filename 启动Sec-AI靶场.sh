#!/usr/bin/env bash
# 双击或运行本脚本即可打开 Sec-AI 靶场操控面板（勾选场景 → 运行检测 → 打开报告）。
set -euo pipefail
cd "$(dirname "$0")"
exec python3 lab/panel.py
