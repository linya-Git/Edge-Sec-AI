# Sec-AI

**当前版本：V1.0**

![Sec-AI 研判管线](docs/pipeline.svg)

**离线安全研判与评测方法原型（x86 开发机）**：规则检测 → 小模型研判（experimental）→
出处置建议（只出命令文本，不执行）→ 人工确认。

它也能查代码漏洞：semgrep、bandit 粗筛出候选，再让小模型判断候选是不是真的。

**当前状态**：只在 x86 Linux 开发机上验证。边缘部署（RK3588 / Jetson）与真实客户/医院
数据验证当前挂起，是待验证的未来目标（见「未来工作（未验证）」），不是现状；文中延迟数字
都是 x86 实测或设计预算，不是板端实测。AI/模型部分标为 experimental（代码漏洞线推荐
`--no-llm`；模型底座线仅有数据管道与评测台，微调/量化/实板未做）。

## 产品定位

智能安全 = **可插拔的域检测平台 + 垂直包**。

- **平台**负责采集适配、检测编排、证据与关联、权限与策略、处置与报告，不绑定具体场景；
- **垂直包**按场景选择域组合，例如医院边缘包（主机日志 + Web 日志 + 医疗设备被动发现 +
  代码）、代码安全包（SAST/密钥）、通用企业包（身份 + 云 + 网络）；
- 广度来自 connector 与域包，不来自把模型做大或堆规则；**覆盖面按已验证的域计数**，
  一个域必须同时有数据源、检测方式、证据形态、处置动作和固定评测集，才算覆盖。

域清单、四件套判定、当前状态与推进顺序见 [docs/能力覆盖矩阵.md](docs/能力覆盖矩阵.md)。

## 它是什么

- 盯着告警日志做初筛与研判，回答"是不是攻击、像哪一类、建议怎么处置"，结果交给值班的人；
- 处置永远停在"命令文本 + 审批"，真正执行要另写适配器，还要书面授权；
- 代码漏洞扫描走同一条研判链路，输出候选与判定，不自动修复。

## 不是什么（非目标）

- **不自动处置**：不做 L3 全自动，最低也要人工确认（L1）。
- **不用模型做检测**：检测层是规则与粗筛工具，模型只做轻量研判。
- **不联网运行**：模型权重、规则、运行时都要能打进离线包，能校验能回滚。
- **不是生产成品**：没有实板验证，没有接入真实客户流量，评测证据等级见下文。

## 评测方法学（当前最有把握的产出）

本仓库最扎实的部分不是边缘叙事，而是离线评测方法学，均在 `bench/real/` 有脚本与报告：

- **去指纹消融**：CSIC 2010 上排除数据集生成器指纹后再报指标；
- **留一小时交叉验证**：Security-Gym 7 天流按整小时分组做 7 折，避免时间泄漏；
- **验证折选阈值与漂移分析**：阈值只在验证折选，报告普通/保守/目标域校准/无监督分位多种协议，
  并把“换验证折划分后 FPR 仍超目标”的负结果留在表里；
- **Wilson 95% 区间**与**流行率敏感性**：给小样本比率加区间，报告假设流行率偏离时的召回/FPR 变化。

引用时必须贴着数据局限：CSIC 单应用单年代，Security-Gym 标签未经人工复核，真实 CVE 集是
弱标签；**目前无 E3、无 E4**。

## 快速开始（开发机）

> 本机：i7-13700HX / 15G 内存 / RTX 5060 Laptop。

要 Python 3.10+。下面三条命令分别用 `--backend cpu`、`--no-llm`，不装 Ollama 也能跑通。

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

最简单的一步体验：`python3 -m engine demo` 会用 `examples/` 下的合成数据跑通全部域，在当前目录生成 `sec-ai-demo.html`，并打印域数与候选发现数（只读、离线、不执行处置）。

```bash
python3 -m engine demo
```

如果使用桌面环境，也可以双击仓库根目录的 `启动Sec-AI演示.sh`（或运行 `python3 -m engine gui`），在弹出的窗口里点击“开始演示”按钮；完成后会自动打开 HTML 报告。`--no-browser` 只是不自动打开浏览器，仍需点击按钮生成报告。

想自己放“高危行为”做检测？用最小检测靶场：它在隔离 Docker 容器里跑，按顺序执行 `lab/behaviors/*.sh`，采集容器监听端口与 Nginx 访问日志，再交给平台离线检测出报告。只影响一次性容器，用后自动销毁。

不用写代码也可以：双击仓库根目录的 `Sec-AI靶场.desktop`（或运行 `python3 lab/webui.py`），浏览器会打开本地操控台，勾选场景、点“运行检测”、再点“打开报告”。

```bash
bash lab/run.sh
```

行为脚本怎么写、覆盖哪些检测、安全边界见 [lab/README.md](lab/README.md) 与 [lab/behaviors/README.md](lab/behaviors/README.md)。首次构建需要能访问 Docker 镜像源（可用 `BASE_IMAGE=...` 指定本地镜像或镜像站）。

先看全部命令（`python3 -m engine` 与 `python3 -m engine.main` 等价）：



```bash
python3 -m engine help
python3 -m engine.main help falco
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

单条告警生成带证据链的案件（默认 cpu，不接模型；`--trace` 落 JSONL，`--replay` 回放）：

```bash
python3 -m engine.main case examples/sample-alerts.jsonl --trace /tmp/case-trace.jsonl
python3 -m engine.main case --replay /tmp/case-trace.jsonl
```

平台自检（只读，不跑检测）：

```bash
python3 -m engine.main capabilities
python3 -m engine.main doctor --log-file examples/sample-alerts.jsonl --code-root examples
```

`capabilities` 末尾输出检测规则条数与规则指纹，报告/审计引用规则批次时用同一个指纹。

生成元数据报告（JSON/HTML/Markdown，只含元数据与契约证据摘要，不含告警原文）：

```bash
python3 -m engine.main report examples/sample-alerts.jsonl --out-html /tmp/report.html
```

医疗设备/OT 被动发现快照检测（只读离线快照，不主动探测；候选发现固定 UNCONFIRMED）：

```bash
python3 -m engine.main inventory examples/passive-devices.jsonl
```

预期输出（节选）：

```text
案件 case-5cab92597ff1762b｜来源 auth｜级别 high｜时间 未知
结论：attack（后端 rule，0ms）；类别=暴力破解。
证据：
- ev-alert：来源=auth；级别=high；时间=未知；内容预览=Failed password for root from 10.0.0.1 port 54321 ssh2
- ev-det：规则 brute_force 命中；类别=暴力破解；级别=high；理由=多次失败认证
- ev-plan：处置建议：限时封禁源 IP（block_ip，L1）；目标=10.0.0.1；干跑，不执行
...
回放通过
```

案件摘要由模板生成，逐条引用 `evidence_id`；trace 只存元数据、摘要值与脱敏截断预览
（≤400 字），不存告警全文或 raw。模型摘要接口默认关，`case` 默认 `--backend cpu`。

## 能力线与证据状态

证据等级：E1 单测/静态检查，E2 合成数据或 fixture，E3 真实样本 + 人工复核，E4 用户验收。
**E3- = 真实数据、弱标签、未人工复核**，不是已验证；**目前无 E3、无 E4。**
E2 固定集门禁 100% 只归位为「防回退」，不再计入能力进展叙事。

| 线 | 做什么 | 现状 | 证据 | 不能声称 |
| --- | --- | --- | --- | --- |
| 防御研判线 | 采集 → 规则检测 → 小模型研判 → 干跑处置 → 人工确认 | `engine/` 主干在开发机跑通 | E1/E2（单测 + 示例告警） | 真实告警上的效果、板端延迟 |
| 代码漏洞线 | semgrep、bandit 粗筛 → 小模型判候选（**模型环节实验性：当前在真实 CVE 集上不降噪**，见技术报告 §5.3；推荐用法 `--no-llm`） | 已接统一 CLI（`engine/main scan`） | E1/E2；真实 CVE 集 E3-（弱标签） | 真实项目上的准确率、已人工复核、模型降噪 |
| 智能体案件工作流（阶段 A） | 单条告警装配 case、只读工具、模板摘要、trace 回放 | `engine/casework/` + `engine/main case`；不接模型 | E1/E2（单测 + 示例告警） | 真实告警上的价值、模型 agent-lite 效果、板端 |
| 智能体案件工作流（阶段 B） | 受约束工具循环：Ollama 对话适配器、最多 3 步取证、引用证据提交结论、回放 | `engine/casework/agent.py`、`ollama.py`、`bench/agent_lite/` | E2 开发集回归通过（盲测待做）；12 条 fixed 与 13 条 holdout 均已用于调参/修复后复跑，已降级为开发集，评测结论不可引用 | 真实告警上的效果、1.7B 结论（未安装）、板端延迟 |
| 模型底座线 | 1–2B 安全微调 + int8/NPU + 离线包 + 评测台 | 数据管道通了；微调/量化/实板未做 | E2（合成与探针） | 板端性能、量化后精度 |
| 渗透辅助线 | 授权环境里辅助人工验证，不做自动化利用 | 未开工，等书面授权 | — | 任何效果 |

## 架构与数据流

防御研判线四阶段串成一条流水线（见上图）：

- **采集** `engine/ingest/`：流式读取、去重、脱敏、日志尾随；单批文件输入经 `LogFileProvider` 有界读取（默认 20,000 行），代码扫描目录经 `CodeTreeProvider` 枚举；
- **检测** `engine/detect/`：规则引擎，跑 CPU，毫秒级，规则可热载；
- **研判** `engine/adjudicate/`：注册表装配后端（Ollama / RKNN / GBDT / cpu），路由层规则优先、可选置信带升级（默认关）；默认 `cpu` 后端对规则未命中的告警返回 unknown，不猜 benign；GBDT/LLM 仅在显式选后端时启用。路由规则见 [设计参考](docs/本机适配支线-设计参考.md)；
- **处置** `engine/respond/`：目标校验、干跑命令、L1 审批状态机。
- **案件工作流** `engine/casework/`：单条告警装配 case、只读工具（schema/路径校验、工具白名单与策略门）、模板摘要、
  版本化 JSONL trace 与回放；默认不接模型，不进入研判热路径。

审计 `engine/audit.py` 只落元数据，不记录告警或日志原文。
NDJSON 事件加 `--contracts`（配合 `--json`）会附带 V1.0 契约对象（Asset/Evidence/Verdict/Finding/Plan），默认输出不变。

## 硬约束

1. **检测不交给模型。** 规则和粗筛工具跑 CPU，毫秒级；模型只做轻量判定，不拿它做检测。
2. **处置不执行。** `respond/` 只出命令文本（干跑），相关测试用 AST 断言防止引入
   `subprocess` 这类执行手段。
3. **不做全自动。** 默认人工确认（L1）；没有明确任务要求，不把审批链改成自动执行。
4. **离线优先。** 新增依赖或模型要考虑能否打进离线包，不默认联网可用。
5. **审计日志不记原文。** 只记录元数据，不写告警或日志正文。

## 目录地图

```text
engine/     常驻服务：采集 → 检测 → 研判 → 处置（干跑）；providers/packs/composition 是平台装配层；contracts/ 是统一契约层
codescan/   代码漏洞线与 semgrep 规则库
bench/      评测台：合成题与探针、真实 CVE 集（real/）、GBDT（gbdt/）、微调管道（finetune/）、阶段 B 回放（agent_lite/）、RKLLM 转换 spike（spike/）
examples/   可扫示例：漏洞版与修复版成对
scripts/    离线包（bundle.py）与旧路径兼容层；扫描/研判走 engine.main scan|triage
tests/      单测（默认 discover 全跑，数量以实际输出为准）
lab/        最小检测靶场：隔离容器 + 可放行为脚本 + 采集转换 + 一键跑 overview
docs/       技术报告、蓝图、里程碑、复盘、数据源调研、能力覆盖矩阵
```

完整开发约定（硬约束的实施方式、提交与测试要求）见 [AGENTS.md](AGENTS.md)。

## 评测与证据

- **合成题集**（`bench/cases.json`，200 题 / 满分 2050）：防回退基线。只证明规则与模型能命中
  自己生成的写法，不能当真实效果。
- **规则固定集门禁**（`python3 -m bench.rule_gate`）：内置规则的最小样例 + 负例（覆盖全部默认规则），
  防规则改动回退；输出规则指纹，便于引用时区分规则批次。
- **Semgrep 规则固定集门禁**（`python3 -m bench.codescan_gate`）：每条内置 Semgrep 规则一个最小正例 + 负例，
  防规则改动回退；输出规则集指纹（`rules_digest`）。
- **覆盖评测台**（`python3 -m bench.coverage` → [bench/coverage_report.md](bench/coverage_report.md)）：只读汇总各域评测报告 JSON 与两条规则门禁，指标直接取报告数字；域覆盖状态以 [docs/能力覆盖矩阵.md](docs/能力覆盖矩阵.md) 为准。
- **阶段 B 智能体消融**（[bench/agent_lite/README.md](bench/agent_lite/README.md)）：12 条开发集
  样例 × 3 次，多步工具循环完成率 100%（加一次纯文本提交提醒后 36/36），单轮内联同等证据 50.0%（加一轮校验修复 58.3%），单轮仅告警 41.7%。**评测集已污染（见 2026-12-21 更正），仅作开发集回归，评测结论不可引用**；盲测协议见 `bench/agent_lite/prereg/phase-b-v2.json`。
- **真实 CVE 集**（[bench/real/README.md](bench/real/README.md)）：OSV 公告 + 修复提交的
  弱标签集。当前 1.5B 判定不伤召回，但在这批真实代码上不降噪，准确率仍取决于规则。
- **Security-Gym 真实评估**（[bench/real/security-gym-report.md](bench/real/security-gym-report.md)）：7 天流、24.9 万事件；规则层与 GBDT（去泄漏文本 + eBPF 结构化特征，留一小时交叉验证 7 折）的真实数字，E3-。
- **CSIC 2010 文本告警评测**（[bench/real/csic_rules_report.md](bench/real/csic_rules_report.md)、[csic_miss_analysis.md](bench/real/csic_miss_analysis.md)、[csic_gbdt_report.md](bench/real/csic_gbdt_report.md)）：request-level 文本形态；规则层信号命中率 36.2%（排除凭证暴露噪音，21 条规则）→ 未命中失败模式分桶 → 研判层结构特征 GBDT 去重口径召回 73.7%/FPR 4.5%（去数据集生成器指纹消融；含指纹口径 88.0%/1.79% 不代表可泛化），补回规则漏检 62.1%；奇偶对调与 hash 80/20 切分接近，按路径分组（未见端点）塌掉（FPR 100%）；AUC 0.926，FPR≤1% 时召回 67.9%（规则 30.7%/FPR 0；阈值按测试集标签选定属乐观上界，训练内切验证折选阈值协议在场景 C 给测试召回 69.0%（95% CI 68.0–70.0）/FPR 1.54%（1.31–1.80），区间整体高于目标 FPR；保守阈值（验证折误报数 Wilson 95% 上界 ≤ 目标）压到 1.21%（1.01–1.44）/召回 67.3%；换 4 个验证折划分重选阈值，普通阈值测试 FPR 1.24–1.94% 全部超 1%，保守阈值 0.76–1.21%（2/4 ≤1%，召回 63.9–67.3%）；验证比例加到 40%/60% 普通阈值测试 FPR 仍 1.10–1.51% 全部超 1%（漂移来自正常流量分布差而非验证集大小）；用目标域正常流量 20% 校准阈值给场景 C 测试召回 66.3%/FPR 1.02%（95% CI 0.82–1.27，含目标 1%），保守校准 63.2%/0.38%；无监督 Top 1% 分位预算在测试集 45% 攻击占比下受召回上限 q/π 限制（召回 2.3%、FPR 0）；按假设流行率 π=1% 重加权校准流后 Top 1% 给场景 C 召回 63.8%/FPR 0.57%（Top 0.5% 36.4%/0.14%），前提是流行率上界可知（假设 π 敏感性：场景 C Top 1% 在 π=0.1% 时 FPR 1.18%/召回 67.3%、π=2% 时 0.14%/44.8%、π=5% 时阈值饱和召回 20.5%，低估换召回但 FPR 超预算、高估压 FPR 但召回塌）；验证目标扫到 0.5% 给测试 FPR 1.08%/召回 66.5%，目标 0% 给 0.30%/61.9%），零误报点 GBDT 18.8% 低于规则，同预算下规则∪GBDT 召回 68.3%（补回规则漏检 54.2%，增益主要来自 GBDT 自身）；逐桶复核（[csic_bucket_report.md](bench/real/csic_bucket_report.md)）显示值尾杂字符/备份扩展名桶 GBDT 几乎全补回、备份扩展名桶规则召回 97.7%，误报集中在值内变异字符桶（正常同桶 292 条、FPR 40.8%）与残余桶（正常 9325 条、FPR 3.3%），A 后缀桶去指纹后只补回 42.6%，E3-（单应用单年代，不可外推）。
- **阶段零指标**（`python3 -m bench.metrics bench/real/ids_report.json`）：从评测报告取 Recall / FPR / P95；报告带混淆矩阵时顺带输出 Recall/FPR 的 95% Wilson 区间；抑制率与升级比例需逐条分数（报告只有聚合值）。
- **CIC-IDS2018 研判层基准**（[bench/real/ids-manifest.json](bench/real/ids-manifest.json)）：
  同一测试集、同 FPR 口径下 GBDT 明显强于零样本 0.5B LLM（LLM AUC 0.616）；覆盖限制与切分
  口径写在清单里，全部 E3-。
- 评测数字随规则、模型、语料变化；引用时同时给版本或指纹与日期。
- **2026-12-21 更正（评测集污染）**：`bench/agent_lite/` 的 12 条固定集（`cases_dev.json`）经过多轮调参，
  13 条留出集（`cases_holdout_burned.json`）被用于发现 bug 并据此修复后同批复跑（提交 `65aa2ee` 同时新增留出集与修复代码）；
  两套均已降级为开发/回归集，旧 36/36、39/39 只表示开发集回归通过（盲测待做）。历史里程碑原文保留并在
  [docs/里程碑.md](docs/里程碑.md) 顶部附更正声明。

## 已知边界与未验证项

- **未上板**：RK3588/Jetson 上的线程安全、NPU 量化精度、延迟都没实测，文中延迟是 x86 实测或设计预算。
- **证据上限**：目前最高 E3-（真实数据、弱标签、未人工复核），无 E3、无 E4。
- **数据覆盖有限**：CIC 基准目前 5 个日文件，temporal 切分下没有一次多攻击类型同时进测试；
  Web 类测试正例仅 73 个，结果只能当乐观上界。
- **真实 CVE 集标签是弱的**：候选级自动标注，还没有组织双人复核。
- **案件 trace 的留存口径未定**：只存脱敏截断预览与摘要值，不存全文；保留期、脱敏范围、
  是否允许短期原文留存仍需拍板（智能体蓝图开放问题 6）。

## 未来工作（未验证）

- **边缘部署（RK3588 / Jetson）**：当前挂起，不属于当前可用能力。代码沿用同一套实现，
  `EDGE_PROFILE=edge` 只是未验证入口，不是快速开始的一部分；NPU 后端、板端延迟/功耗、
  实板 IO 行为均未验证。上板与本地替代验证（arm64 容器、cgroup 长跑、int8 模拟）的计划与
  口径见 [docs/实测计划.md](docs/实测计划.md)，当前均未执行。
- **AI 模型底座（experimental）**：1–2B 安全微调、int8/NPU 量化、离线包仅有部分数据管道与
  评测台；推荐路径仍是 `--no-llm` / `--backend cpu`。
- **盲测集**：按 [bench/agent_lite/prereg/phase-b-v2.json](bench/agent_lite/prereg/phase-b-v2.json)
  预注册协议生成并一次性使用；当前尚未生成。

## 延伸阅读

- [docs/平台结构.md](docs/平台结构.md)：可复用结构特点、providers/packs/composition 与自检命令
- [docs/能力覆盖矩阵.md](docs/能力覆盖矩阵.md)：平台 + 垂直包定位、域覆盖口径与状态
- [docs/技术报告.md](docs/技术报告.md)：按“结论 → 架构 → 选型 → 评测 → 局限”组织的当前技术报告
- [docs/新蓝图.md](docs/新蓝图.md)：方向、取舍、A4 判据与当前进展（附录 A 受控自动处置、附录 B 安全智能体）
- [docs/A4-证据汇总.md](docs/A4-证据汇总.md)：GBDT vs 零样本 LLM 的全部证据与复现口径
- [docs/复盘.md](docs/复盘.md)：关键决策与踩坑（含检测层 ReDoS 防护的边界）
- [docs/里程碑.md](docs/里程碑.md)：已开发的版本与完成判据（含 2026-12-21 评测集污染更正声明）
- [docs/实测计划.md](docs/实测计划.md)：本地 x86 可做的补测与硬件边界（未执行，E0）
- [docs/数据源调研.md](docs/数据源调研.md)：数据源与评测口径
- [AGENTS.md](AGENTS.md)：给编码代理的约定

## 许可

本项目按 [MIT](LICENSE) 发布。这是研究原型，代码可自由使用、修改、分发。

第三方组件（Ollama、Qwen、semgrep、bandit 等）按各自许可证使用，本仓库不代为重新授权。
OSV 公告数据来自 [osv.dev](https://osv.dev)，按 CC BY 4.0 使用；引用本仓库的真实 CVE
评测集时请保留 OSV 与各仓库的署名（见 `bench/real/README.md`）。CIC-IDS2018 语料不入库，
使用须遵守数据集页的研究用途声明。
