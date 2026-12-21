# behaviors —— 放置你自己的高危行为脚本

这里的每个 `*.sh` 会在**隔离靶场容器内**按文件名顺序执行，用来产生可被离线检测的遥测。

## 约定

- 只写 `*.sh`，用 `#!/usr/bin/env sh` 或纯 shell 命令；
- 按文件名前缀排序执行，例如 `10_` / `20_` / `50_`；
- 工作目录为 `/`，只有一次性容器，随便改文件；
- 脚本里不要访问外网（容器 `internal: true` 本来也没有出口）；
- 不要把真实患者数据、真实凭据、真实内网地址写进脚本。

## 当前检测能“看见”什么

| 采集 | 检测规则 |
| --- | --- |
| 容器监听端口（`ss -H -lntu`） | 明文管理端口(21/23/69/161/512-514)、远程桌面(3389/5900)、数据库(1433/3306/5432/6379/27017)、文件共享(139/445)、高危服务名 |
| Nginx JSON 访问日志 | SQL 注入、路径穿越、XSS、敏感路径、扫描器 UA、同源多路径 404 聚合 |

> 系统调用级行为（读敏感文件、写 `/etc`、反弹 shell 等）本最小靶场不伪造，也不检测；
> 那需要后续接 Falco/eBPF/auditd 采集。这里只覆盖“端口暴露 + Web 访问”两类。

## 自带样例

- `10_start_plaintext_admin.sh`：`socat` 监听 23，触发“明文管理端口”。
- `20_web_sqli.sh`：SQL 注入特征请求。
- `30_web_traversal.sh`：路径穿越特征请求。
- `40_web_sensitive.sh`：`/.env`、`/phpmyadmin/`、`/.git/config` 与 sqlmap UA。
- `50_web_scan_404.sh`：12 个不同路径的 404，触发聚合规则。

## 加一个自己的

```sh
# lab/behaviors/15_my_listener.sh
nohup socat TCP-LISTEN:3306,reuseaddr,fork EXEC:/bin/cat >/tmp/mysql.log 2>&1 &
```

```sh
# lab/behaviors/25_my_probe.sh
curl -s -o /dev/null 'http://127.0.0.1/?q=<script>alert(1)</script>'
```

加完直接跑 `bash lab/run.sh`，报告里会出现对应候选发现（`UNCONFIRMED`，需人工复核）。
