#!/usr/bin/env sh
# 产生带 SQL 注入特征的 HTTP 请求。
set -eu
base="http://127.0.0.1"
curl -s -o /dev/null "$base/?id=1%27%20OR%20%271%27%3D%271" || true
curl -s -o /dev/null "$base/item?id=1%20UNION%20SELECT%20username,password%20FROM%20users" || true
echo "已发送 SQL 注入特征请求 2 条"
