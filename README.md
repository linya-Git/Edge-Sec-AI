# Edge-Sec-AI

一个跑在边缘设备上的网络威胁研判引擎。目标硬件是 RK3588 和 Jetson，离线运行，
单条告警从进来、判断到给出处置建议，目标在 1 秒内完成。

它做的事：读告警日志（或常驻盯着日志），用规则识别 15 类常见攻击特征（另有一条规则
专门认出正常公钥登录，用来降噪）；规则没命中的，交给本地小模型判断真假；
然后生成一份处置建议。处置建议只是命令文本，不会执行。

x86 + Ollama `qwen2.5-coder:1.5b` 上的实际输出：

```
[sshd] attack · 暴力破解 · rule · 0ms
    处置建议：iptables -I INPUT -s 203.0.113.5 -j DROP ...（干跑，需人工确认）
[waf]  attack · SQL 注入 · rule · 0ms
[cron] unknown · — · ollama · 3035ms
[waf]  benign  · — · ollama · 577ms
```

## 为什么重写

这个项目是从早期 demo（`sec-ai-demo`）重建的，不是改名。

早期 demo 是个网页：贴一段代码或日志进去，出一份报告。问题是它只做检查，不做后续——
报告出完就结束了，处置和回查得靠人另外去做。

它的成绩也经不起看。合成题库 200 题能拿满分，但那套题和规则同源。换到真实 CVE 集，
69 个案例只命中 17 个（24.6%）；229 条候选交给 1.5B 判断，219 条全被判成真，等于没降噪。

所以新项目换了形态：常驻、盯日志、给处置方案、等人确认。也换了分工：检测靠规则，
模型只做一步判断。demo 里「先用成熟小工具粗筛、模型只判候选」的分工也留下了——
现在告警线的粗筛层是规则引擎；代码线要不要接回 semgrep/bandit，还没定。
demo 里能复用的东西（规则、脱敏、处置计划的思路）迁过来重写，网页报告器那套不要了。

## 几条定死的规矩

- **检测不交给模型。** 规则跑在 CPU 上，毫秒级；模型只输出 True/False 或类别 id。
  依据是旧项目实测：1.5B 直接读代码召回 18.2%，0.5B 零召回，模型单独扛不了检测。
- **处置不执行。** 只生成命令文本。封 IP、锁账号、隔离主机都是给人看的，要真执行
  得适配院内系统，还要有书面授权。处置层不导入 `subprocess`/`os`，有单测用 AST 守着。
- **不做全自动。** 默认人工确认（L1），低风险白名单动作可以自动（L2），全自动处置（L3）
  不做。生产环境误杀的代价担不起。
- **离线。** 模型权重、规则、运行时都要能打进离线包，体积分开算，可校验可回滚。

## 现在到什么程度

已实现：

- 四段管线：采集 → 检测 → 研判 → 处置干跑，每段按预算计时
- 16 条检测规则（15 类攻击特征 + 1 条正常公钥登录），`rules/*.json` 可热载
- Ollama 研判后端；超时或解析失败显式降级，不静默吞掉
- 日志常驻尾随：半行拼接、文件截断、轮转、按行数或秒数攒批
- 本地审计：只记元数据（人/时间/来源/动作/判定），按天切分 JSONL
- CLI：单批研判和 `--follow` 常驻
- 微调链路：196 对真实 CVE 修复对 → LoRA → 召回 90% 但假阳过高（49% 精确率），未达可用
- 141 项单测

已知问题：

- 单条模型研判 3035ms，超了 600ms 预算。目前靠规则多命中、超时降级缓解，
  根治要等量化和蒸馏后的模型。
- RKNN 后端是占位，RK3588 上还没跑过。延迟数字要么是 x86 实测，要么是设计预算。
- 没用真实告警分布校准过。合成数据上的结果不能外推。
- 微调已到 196 对真实 CVE 样本，召回 90% 但假阳 36/39，精确率约 49%，未达可用；
  缺口在负样本与行级 diff，不是数据量。

## 快速开始

需要 Python 3.10+。开发机要装 Ollama；边缘板换成 RKNN 运行时。

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python3 -m engine.main alerts.jsonl                 # 单批研判
python3 -m engine.main /var/log/app.log --follow    # 常驻盯日志
python3 -m engine.main alerts.jsonl --json          # NDJSON 输出

python3 -m unittest discover -s tests -v            # 单测
```

边缘板：

```bash
pip install -r requirements-edge.txt
EDGE_PROFILE=edge python3 -m engine.main /var/log/app.log --follow
```

## 目录

```
engine/
  config.py       profile、阶段预算
  ingest/         解析、去重、凭据掩码、日志尾随
  detect/         规则引擎
  adjudicate/     模型研判（Ollama 已实现，RKNN 占位）
  respond/        处置计划：动作目录、目标校验、干跑命令、审批状态机
  audit.py        本地审计
  pipeline.py     四段编排
  main.py         CLI
rules/            攻击特征规则库
models/           模型清单、量化与 NPU 转换（待实板）
bench/            评测台（待建）
deploy/           systemd 单元、离线包
tests/            单测
```

## 配置

常用几个，完整列表见 `engine/config.py`：

| 变量 | 默认 | 作用 |
| --- | --- | --- |
| `EDGE_PROFILE` | `dev` | `dev`（Ollama）/ `edge`（RKNN）/ `prod` |
| `MODEL_BACKEND` | 跟随 profile | `cpu` / `ollama` / `rknn` |
| `MODEL_PATH` | `models` | 模型权重目录 |
| `ADJUDICATE_TIMEOUT_MS` | `600` | 研判超过这个时间标降级 |
| `SECAI_PROTECTED_NETS` | 空 | 禁止自动处置的网段（逗号分隔 CIDR） |
| `SECAI_DRY_RUN` | `1` | 干跑标记；真执行还要适配器和授权 |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | `127.0.0.1:11434` / `qwen2.5-coder:1.5b` | dev 研判后端 |
| `AUDIT_LOG_DIR` / `AUDIT_RETENTION_DAYS` | `data/audit` / `180` | 审计目录与留存天数 |

## 计划

- v0.2：RK3588 到板，接 rknn-toolkit2，把延迟从预算变成实测
- v0.4：审批链（计划 → 确认 → 执行 → 回查）
- v0.5：模型量化/蒸馏，把研判压进 600ms
- v1.0：渗透辅助，前提是目标系统拿到书面授权
- 待定：真实告警样本校准；代码审计（SAST）这条线保不保留

## 边界

- 只做防御动作：封 IP、锁账号、隔离主机、杀进程、开单、通知。不做利用链、payload、
  爆破、反弹 shell。
- 不执行任何命令。`SECAI_DRY_RUN=0` 也只是关掉标记，执行需要另外写适配器。
- 只在开发机（Linux）上跑过，没进过院内环境，也没上过 RK3588/Jetson。
- 输入只支持文本日志和 JSON 行。

## 许可

未定。归属和分发以委托合同为准。Ollama、Qwen 等第三方组件按各自许可证使用。
