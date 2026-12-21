> 这是最小检测靶场：**只在一台可随时删除的 Docker 容器里运行**。
> 不要把靶场容器接到生产网、医院网或任何真实设备；不要挂载宿主机目录（`behaviors/` 只读挂载除外）。
> 这里的目标不是“攻破”，而是产生可回放的遥测数据，交给 Sec-AI 离线检测。

# 最小检测靶场

## 它能做什么

一条命令起一个隔离容器，按顺序执行 `behaviors/` 里的脚本，然后导出：

- `host.jsonl`：容器内的监听端口与运行服务快照；
- `web.jsonl`：容器内 Nginx 的真实访问日志（JSON 格式）；
- `target.log`：容器标准输出；
- `report.html` / `report.md`：跑 `overview` 后的统一检测报告。

你可以把自己的“高危行为”写成一个 `behaviors/*.sh` 脚本，脚本会在隔离容器内执行。例如：

- 启动一个明文管理端口（容器内 `socat` 监听 23）；
- 发起带有 SQL 注入/路径穿越特征的 HTTP 请求；
- 修改容器内文件、启动临时服务等。

> 当前检测覆盖：主机监听端口（5 条规则）+ Web 访问日志（6 条规则）。
> 任意系统调用级行为（读敏感文件、写 `/etc` 等）需要后续接 Falco/eBPF 采集；本最小靶场先不伪造这部分。

## 运行

### 方式一：操控台（不用代码）

双击仓库根目录的 `Sec-AI靶场.desktop`（或运行下面命令），浏览器会打开一个本地操控台，勾选场景 → 点“运行检测” → 完成后点“打开报告”：

```bash
python3 lab/webui.py
```

操控台只监听本机 `127.0.0.1`；页面里的“添加行为脚本”可以直接粘贴脚本内容保存，不需要写代码。
没有浏览器/图形环境时，可退回 Tkinter 面板：`python3 lab/panel.py`。

### 方式二：命令行

在仓库根目录执行：

```bash
bash lab/run.sh
```

只跑某几个场景（逗号分隔文件名）：

```bash
bash lab/run.sh --behaviors 20_web_sqli.sh,50_web_scan_404.sh
```

第一次会构建 `debian:bookworm-slim` 目标容器。若拉取 Docker Hub 超时（国内常见），会自动改用镜像站重试；也可手动指定：

```bash
bash lab/run.sh --base-image docker.m.daocloud.io/library/debian:bookworm-slim
```

排查问题时加 `--keep` 可在结束后保留容器（不自动删除）。

每次运行生成到：

```text
lab/runs/<时间戳>/
```

## 放自己的行为

在 `lab/behaviors/` 下新增 `*.sh`，按文件名排序执行。脚本运行在目标容器内，工作目录为 `/`，可用命令：

- `sh`、`curl`、`socat`、`nginx`
- 普通文件读写（只影响一次性容器）

示例：

```bash
# lab/behaviors/10_my_http_probe.sh
curl -s -o /dev/null 'http://127.0.0.1/?id=1%20OR%201=1'
```

```bash
# lab/behaviors/20_my_listener.sh
socat TCP-LISTEN:23,reuseaddr,fork EXEC:/bin/cat >/tmp/lab-socat.log 2>&1 &
echo $! >/tmp/lab-socat.pid
```

脚本失败不会中断后续脚本，但会在输出中保留 `行为失败` 标记。

## 安全边界

- `docker-compose.yml` 使用 `internal: true` 的 Docker 网络，容器没有外网出口；
- 不设置 `privileged`、不挂载宿主机根目录、不使用 `network_mode: host`；
- `behaviors/` 只读挂载进容器，容器删除后所有行为痕迹一起消失；
- 运行结束自动 `docker compose down -v`；
- 不要把真实患者数据、真实凭据、真实内网地址写进 `behaviors/` 或 `lab/runs/`。

## 采集格式

`collect.py` 把真实容器状态转成平台已有 schema：

- `host.jsonl` → `engine/connectors/host.py` 的 `HostSnapshot`；
- `web.jsonl` → `engine/connectors/web.py` 的 `WebAccessRecord`。

这样不需要给靶场单独写检测逻辑；靶场只负责产生真实遥测，平台沿用同一套离线检测规则。
