#!/usr/bin/env sh
# 产生敏感路径探测与扫描器 User-Agent 特征。
set -eu
base="http://127.0.0.1"
curl -s -o /dev/null -A "sqlmap/1.7.2#stable (https://sqlmap.org)" "$base/.env" || true
curl -s -o /dev/null "$base/phpmyadmin/" || true
curl -s -o /dev/null "$base/.git/config" || true
echo "已发送敏感路径/扫描器特征请求 3 条"
