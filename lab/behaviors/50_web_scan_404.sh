#!/usr/bin/env sh
# 制造同一来源对多个不同路径的 404 访问，触发“异常访问聚合”规则（阈值 10）。
set -eu
base="http://127.0.0.1"
i=1
while [ "$i" -le 12 ]; do
    curl -s -o /dev/null "$base/not-found-$i" || true
    i=$((i + 1))
done
echo "已制造 12 条不同路径的 404 访问"
