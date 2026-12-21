#!/usr/bin/env sh
# 在隔离靶场容器内启动一个明文管理端口（23/tcp），模拟暴露的 telnet 类服务。
set -eu
nohup socat TCP-LISTEN:23,reuseaddr,fork EXEC:/bin/cat \
    >/tmp/lab-admin.log 2>&1 &
echo $! >/tmp/lab-admin.pid
sleep 0.3
echo "已启动明文管理监听 0.0.0.0:23"
