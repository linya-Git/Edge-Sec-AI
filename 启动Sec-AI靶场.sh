#!/usr/bin/env bash
# 双击或运行本脚本即可打开 Sec-AI 靶场操控台（浏览器里勾选场景 → 运行 → 看报告）。
set -euo pipefail
cd "$(dirname "$0")"
exec python3 lab/webui.py
