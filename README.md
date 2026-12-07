# Sec-AI

![Sec-AI 研判管线](docs/pipeline.svg)

一个面向离线边缘环境的威胁研判引擎：规则检测 → 小模型研判 → 出处置建议（只出命令文本，
不执行）→ 人工确认。部署目标是 RK3588（首选）和 Jetson。

它也能查代码漏洞：semgrep、bandit 粗筛出候选，再让小模型判断候选是不是真的。

**当前状态**：只在 x86 Linux 开发机上验证，没上过 RK3588/Jetson 实板。下文所有延迟数字
都是设计预算，不是实测；实板跑过之前不要对外承诺。

## 它是什么

- 盯着告警日志做初筛与研判，回答"是不是攻击、像哪一类、建议怎么处置"，结果交给值班的人；
- 处置永远停在"命令文本 + 审批"，真正执行要另写适配器，还要书面授权；
- 代码漏洞扫描走同一条研判链路，输出候选与判定，不自动修复。

## 不是什么（非目标）

- **不自动处置**：不做 L3 全自动，最低也要人工确认（L1）。
- **不用模型做检测**：检测层是规则与粗筛工具，模型只做轻量研判。
- **不联网运行**：模型权重、规则、运行时都要能打进离线包，能校验能回滚。
- **不是生产成品**：没有实板验证，没有接入真实客户流量，评测证据等级见下文。

## 快速开始（开发机）

要 Python 3.10+。下面三条命令分别用 `--backend cpu`、`--no-llm`，不装 Ollama 也能跑通。

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-codescan.txt
```

单批研判示例告警（cpu = 纯规则后端）：

```bash
python3 -m engine.main examples/sample-alerts.jsonl --backend cpu
```

预期输出（节选）：

```text
[auth] attack · 暴力破解 · rule · 0ms
  处置建议：限时封禁源 IP (L1)
    干跑：iptables -I INPUT -s 10.0.0.1 -j DROP -m comment --comment edge-secai
[web] attack · SQL 注入 · rule · 0ms
[ssh] benign · 正常公钥登录 · rule · 0ms
```

常驻盯日志：

```bash
python3 -m engine.main /var/log/app.log --follow
```

扫描示例代码（漏洞版命中，`_fixed` 版不命中）：

```bash
python3 -m engine.main scan examples/vulnerable --no-llm
```

预期输出（节选）：

```text
[1/4] command_injection.py  候选 1 · 确认 0 · 降级 1
[3/4] sql_injection.py  候选 1 · 确认 0 · 降级 1
扫描 4 个文件：确认 0 · 降级 2 · 误报/排除 0 · 未研判 0 · 执行错误 0
```

扫描会在当前目录写报告文件（运行产物，不入库）。

边缘板：

```bash
pip install -r requirements-edge.txt
EDGE_PROFILE=edge python3 -m engine.main /var/log/app.log --follow
```

> 边缘命令沿用同一套代码，但 NPU 后端与实板行为**未验证**。

## 能力线与证据状态

证据等级：E1 单测/静态检查，E2 合成数据或 fixture，E3 真实样本 + 人工复核（本仓库真实集
标签未经逐条复核，记 E3-），E4 用户验收。**目前没有任何一项到 E4。**

| 线 | 做什么 | 现状 | 证据 | 不能声称 |
| --- | --- | --- | --- | --- |
| 防御研判线 | 采集 → 规则检测 → 小模型研判 → 干跑处置 → 人工确认 | `engine/` 主干在开发机跑通 | E1/E2（单测 + 示例告警） | 真实告警上的效果、板端延迟 |
| 代码漏洞线 | semgrep、bandit 粗筛 → 小模型判候选 | 已接统一 CLI（`engine/main scan`） | E1/E2；真实 CVE 集 E3-（弱标签） | 真实项目上的准确率、已人工复核 |
| 模型底座线 | 1–2B 安全微调 + int8/NPU + 离线包 + 评测台 | 数据管道通了；微调/量化/实板未做 | E2（合成与探针） | 板端性能、量化后精度 |
| 渗透辅助线 | 授权环境里辅助人工验证，不做自动化利用 | 未开工，等书面授权 | — | 任何效果 |

## 架构与数据流

防御研判线四阶段串成一条流水线（见上图）：

- **采集** `engine/ingest/`：流式读取、去重、脱敏、日志尾随；
- **检测** `engine/detect/`：规则引擎，跑 CPU，毫秒级，规则可热载；
- **研判** `engine/adjudicate/`：注册表装配后端（Ollama / RKNN / GBDT / cpu），路由层规则优先、可选置信带升级（默认关）；cpu 后端只走规则兜底，不调模型；
- **处置** `engine/respond/`：目标校验、干跑命令、L1 审批状态机。

审计 `engine/audit.py` 只落元数据，不记录告警或日志原文。

## 硬约束

1. **检测不交给模型。** 规则和粗筛工具跑 CPU，毫秒级；模型只做轻量判定，不拿它做检测。
2. **处置不执行。** `respond/` 只出命令文本（干跑），相关测试用 AST 断言防止引入
   `subprocess` 这类执行手段。
3. **不做全自动。** 默认人工确认（L1）；没有明确任务要求，不把审批链改成自动执行。
4. **离线优先。** 新增依赖或模型要考虑能否打进离线包，不默认联网可用。
5. **审计日志不记原文。** 只记录元数据，不写告警或日志正文。

## 目录地图

```text
engine/     常驻服务：采集 → 检测 → 研判 → 处置（干跑）
codescan/   代码漏洞线与 semgrep 规则库
bench/      评测台：合成题、真实 CVE 集（real/）、CIC-IDS2018 基准、微调管道（finetune/）、本机 spike（spike/）
examples/   可扫示例：漏洞版与修复版成对
scripts/    离线包、探针、目录扫描、告警研判 CLI
tests/      单测（当前 705 项，默认 discover 全跑）
docs/       新蓝图、里程碑、技术调研；legacy/ 是旧项目历史，不代表本项目现状
```

完整开发约定（硬约束的实施方式、提交与测试要求）见 [AGENTS.md](AGENTS.md)。

## 评测与证据

- **合成题集**（`bench/cases.json`，200 题 / 满分 2050）：防回退基线。只证明规则与模型能命中
  自己生成的写法，不能当真实效果。
- **真实 CVE 集**（[bench/real/README.md](bench/real/README.md)）：OSV 公告 + 修复提交的
  弱标签集。当前 1.5B 判定不伤召回，但在这批真实代码上不降噪，准确率仍取决于规则。
- **CIC-IDS2018 研判层基准**（[bench/real/ids-manifest.json](bench/real/ids-manifest.json)）：
  同一测试集、同 FPR 口径下 GBDT 明显强于零样本 0.5B LLM（LLM AUC 0.616）；覆盖限制与切分
  口径写在清单里，全部 E3-。
- 评测数字随规则、模型、语料变化；引用时同时给版本或指纹与日期。

## 已知边界与未验证项

- **未上板**：RK3588/Jetson 上的线程安全、NPU 量化精度、延迟都没实测，文中延迟是预算。
- **数据覆盖有限**：CIC 基准目前 5 个日文件，temporal 切分下没有一次多攻击类型同时进测试；
  Web 类测试正例仅 73 个，结果只能当乐观上界。
- **真实 CVE 集标签是弱的**：候选级自动标注，还没有组织双人复核。
- `docs/legacy/` 是旧项目积累的调研与踩坑，供查阅，不是本项目的现状或已验证结论。

## 延伸阅读

- [docs/新蓝图.md](docs/新蓝图.md)：方向、取舍、A4 判据与当前进展
- [docs/新蓝图-受控自动处置.md](docs/新蓝图-受控自动处置.md)：从干跑到受控执行的阶段边界与验收（设计稿）
- [docs/新蓝图-安全智能体.md](docs/新蓝图-安全智能体.md)：智能体方向的硬件/模型可行性、分档路线与阶段门槛（调研稿）
- [docs/A4-证据汇总.md](docs/A4-证据汇总.md)：GBDT vs 零样本 LLM 的全部证据与复现口径
- [docs/复盘.md](docs/复盘.md)：关键决策与踩坑（含检测层 ReDoS 防护的边界）
- [docs/里程碑.md](docs/里程碑.md)：已开发的版本与完成判据
- [docs/数据源调研.md](docs/数据源调研.md)：数据源与评测口径
- [AGENTS.md](AGENTS.md)：给编码代理的约定

## 许可

本项目按 [MIT](LICENSE) 发布。这是研究原型，代码可自由使用、修改、分发。

第三方组件（Ollama、Qwen、semgrep、bandit 等）按各自许可证使用，本仓库不代为重新授权。
OSV 公告数据来自 [osv.dev](https://osv.dev)，按 CC BY 4.0 使用；引用本仓库的真实 CVE
评测集时请保留 OSV 与各仓库的署名（见 `bench/real/README.md`）。CIC-IDS2018 语料不入库，
使用须遵守数据集页的研究用途声明。
