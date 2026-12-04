# Edge-Sec-AI

> 边缘威胁研判引擎：在 RK3588 / Jetson 等边缘硬件上**离线运行**、**秒级响应**的
> 网络安全防御小模型。

[![CI](https://github.com/linya-Git/Edge-Sec-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/linya-Git/Edge-Sec-AI/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Status](https://img.shields.io/badge/status-M1-blueprint-orange)

---

## 这个项目从哪来：从「检查模型」到「安全模型」

Edge-Sec-AI 是从一个早期 demo（`sec-ai-demo`）演进出来的新项目，不是简单改名。

**早期 demo 是什么**：一个跑在网页上的「安全体检中心」。你贴一段代码或一段告警日志，
它用规则 + 小模型给你出一份报告——找出可疑点、判断真假、给修复/核查建议。
用完即止：报告出完，事情还得你自己去办。

**为什么推倒重来**：那个 demo 本质是**检查模型**——「你拿东西来查，我给你出报告」。
但真正需要的是一套**安全模型**：一直盯着系统，发现问题、给出处置方案、等人工确认后执行，
再回查效果。两者的差别是：

| | 检查模型（早期 demo） | 安全模型（本项目） |
| --- | --- | --- |
| 形态 | 网页报告器，查一次出一次报告 | 常驻引擎，持续盯日志/告警 |
| 谁来行动 | 人拿着报告自己去办事 | 引擎给方案，人只负责点头/摇头 |
| 跑在哪 | 开发机（显卡 + 容器） | 边缘小盒子（RK3588/Jetson），**离线** |
| 闭环 | 没有，报告完就结束 | 发现 → 判断 → 给方案 → 人确认 → 回查 |

所以本项目**从零重建**：只迁移 demo 里有复用价值的资产（检测规则、脱敏、处置计划逻辑），
按新架构重写；丢弃它的网页报告器形态和「合成题库满分」的叙事。

> **早期 demo 的一个教训**：它在一套与规则同源的 200 题合成题库上能拿满分，
> 但换到真实数据就露馅——真实 CVE 集里 69 个案例只命中 17 个（24.6%），
> 且小模型把 219 条候选**全部判为真**、不做降噪。这直接决定了本项目的第一个人设（见下）。

---

## 设计原则（从目标硬件倒推）

目标是在**离线**的边缘硬件上做到**秒级**响应。这两条约束一起，决定了模型不能大、
检测不能靠模型：

1. **小模型是推理引擎，不是检测器。**
   检测靠确定性规则（CPU 毫秒级）；小模型只做 1-token 判定（True/False 或类别 id）。
   依据：早期 demo 实测 1.5B 模型直接读代码召回仅 18.2%、0.5B 零召回——模型单独扛不了检测。
2. **离线。** 模型权重、规则库、NPU 运行时都要能打进离线包，分体积预算，可校验可回滚。
3. **秒级端到端。** 预算按阶段拆：采集 ~100ms → 检测 ~50ms → 研判 ~600ms → 呈现 ~50ms。
   超预算的研判显式标记降级，不静默吞掉。
4. **处置只干跑。** 引擎只生成防御动作的命令文本，**不执行**。真执行需院内系统适配 +
   书面授权 + 人工确认。

## 能力线

| 线 | 内容 | 状态 |
| --- | --- | --- |
| **A 防御研判** | 规则检测攻击特征 → 小模型判真伪/定级 → 干跑处置建议 → 人确认执行 | **M1（进行中）** |
| **B 渗透辅助** | 授权环境内辅助人工验证（不做自动化利用） | 待授权确认，未开工 |
| **C 边缘模型底座** | 1–2B 安全微调模型（NPU int8）+ 规则库 + 离线包 + 评测台 | M1/M2 |

## 当前进度

- **v0.1 骨架**：四阶段管线（采集→检测→研判→处置干跑）、16 类攻击检测规则、Ollama 研判后端、
  CLI 单批研判。
- **v0.3 常驻尾随 + 审计**：日志尾随器（半行/截断/轮转、攒批）、本地审计（白名单字段、
  按天切分）、CLI `--follow` 常驻盯日志。
- 118 项单测全绿。

**本机实测**（x86 + Ollama `qwen2.5-coder:1.5b`）：

```
[sshd] attack · 暴力破解 · rule · 0ms        ← 规则秒判，直接给处置建议
    干跑：iptables -I INPUT -s 203.0.113.5 -j DROP ...
[waf]  attack · SQL 注入 · rule · 0ms
[cron] unknown · — · ollama · 3035ms          ← 模型兜底，正常日志
[waf]  benign  · — · ollama · 577ms
```

规则命中是 0ms——「秒级」这条路通。但**单条模型研判 3035ms，超了 600ms 预算**，
这是当前已知缺口，靠「规则多干活 + 超时降级 + 后续量化/蒸馏模型」收敛。**未在 RK3588 实机验证。**

## 快速开始

**依赖**：Python ≥ 3.10。开发机需要本机 Ollama（边缘板换成 RKNN 运行时）。

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# 单批研判（读一份告警日志）
python3 -m engine.main alerts.jsonl

# 常驻尾随（一直盯着日志新增行，Ctrl-C 退出）
python3 -m engine.main /var/log/app.log --follow

# NDJSON 事件输出（供上层采集）
python3 -m engine.main alerts.jsonl --json

# 单测
python3 -m unittest discover -s tests -v
```

**边缘板**（RK3588 / Jetson）：

```bash
pip install -r requirements-edge.txt
EDGE_PROFILE=edge python3 -m engine.main /var/log/app.log --follow
```

> RKNN 后端当前是显式占位（返回降级），等实板到货接入 rknn-toolkit2 后才真正启用 NPU。

## 目录结构

```
engine/
├── config.py              # dev/edge/prod profile、秒级阶段预算
├── ingest/                # 采集：解析、去重、凭据掩码、日志尾随
├── detect/                # 规则引擎（16 类攻击特征，可从 rules/*.json 热载）
├── adjudicate/            # 小模型研判（Ollama 已实现，RKNN 占位）
├── respond/               # 处置计划（防御动作目录、目标校验、干跑命令、审批状态机）
├── audit.py               # 本地审计（只记元数据）
├── pipeline.py            # 四阶段编排，按预算计时
└── main.py                # CLI：单批研判 / --follow 常驻
rules/                     # 攻击特征规则库（JSON，可热载）
models/                    # 模型清单、量化与 NPU 转换（待实板）
bench/                     # 评测台：真实告警集 + 延迟基线（待建立）
deploy/                    # systemd 单元 + 离线包 + 边缘板部署
tests/                     # 单测
```

## 配置

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `EDGE_PROFILE` | `dev` | `dev`（Ollama）/ `edge`（RKNN）/ `prod` |
| `MODEL_BACKEND` | 跟随 profile | `cpu` / `ollama` / `rknn` |
| `MODEL_PATH` | `models` | 模型权重目录 |
| `SECAI_PROTECTED_NETS` | 未设置 | 禁止自动处置的资产网段（逗号分隔 CIDR） |
| `SECAI_DRY_RUN` | `1` | `0` 关闭干跑标记（真执行仍需适配器 + 授权） |
| `ADJUDICATE_TIMEOUT_MS` | `600` | 研判超预算阈值，超时标降级 |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | `127.0.0.1:11434` / `qwen2.5-coder:1.5b` | dev 研判后端 |
| `AUDIT_LOG_DIR` / `AUDIT_RETENTION_DAYS` | `data/audit` / `180` | 审计目录与留存天数 |

完整列表见 `engine/config.py`。

## 边界与未验证项

- **处置只干跑**：引擎不执行任何封禁/锁定/隔离命令，只生成命令文本。真执行需院内系统适配与
  书面授权。处置层不导入 `subprocess`/`os`，单测用 AST 断言守住这一点。
- **只做防御动作**：封禁 IP / 锁账号 / 隔离主机 / 杀进程 / 开单 / 通知。不构建攻击能力
  （利用链、payload、爆破、反弹 shell）。
- **默认 L1 人工确认**，L3 全自动不做（医疗/生产场景误杀代价不可承担）。
- **未在 RK3588 / Jetson 实机运行**：所有延迟/内存数字是设计预算或 x86 实测，
  边缘实测需实板。RKNN 后端当前是占位。
- **未用真实告警样本校准**：检测/研判需真实分布样本复测，否则是自证循环。
- **渗透辅助（B 线）未开工**：等目标系统书面授权。

## 许可

未定。版权归属与对外分发以委托合同为准；未经书面同意，不得公开、转售或再分发。
第三方组件（Ollama、Qwen 模型等）按各自许可证使用。
