#!/usr/bin/env sh
# 产生命中“路径穿越/敏感文件”特征的请求（Nginx 会对未知路径返回 404，日志保留原始 URI）。
set -eu
base="http://127.0.0.1"
curl -s -o /dev/null "$base/etc/passwd" || true
curl -s -o /dev/null "$base/etc/shadow" || true
echo "已发送敏感文件路径请求 2 条"
