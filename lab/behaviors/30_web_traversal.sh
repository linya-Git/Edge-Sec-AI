#!/usr/bin/env sh
# 产生带路径穿越特征的 HTTP 请求（--path-as-is 避免 curl 本地规范化 ..）。
set -eu
base="http://127.0.0.1"
curl -s --path-as-is -o /dev/null "$base/../../../../etc/passwd" || true
curl -s --path-as-is -o /dev/null "$base/static/..%2f..%2f..%2fetc%2fshadow" || true
echo "已发送路径穿越特征请求 2 条"
