# AGENTS.md

给在本仓库动手的编码代理看的。先读这份，再读 [README.md](README.md)、[docs/里程碑.md](docs/里程碑.md)。
[docs/新蓝图.md](docs/新蓝图.md) 是 v2 历史蓝图，只作参考；它与 V1.0 方向冲突时，以 V1.0 为准。

## 项目版本

- **项目版本是 V1.0。** 产品方向、技术方案、代码和文档共用同一个版本号，面向医院等关键基础
  设施的**离线安全研判与漏洞验证**；当前是 x86 开发机上的方法原型，边缘部署（RK3588/Jetson）
  与真实客户/医院数据验证挂起、未验证。核心不是“把扫描器和小模型装进盒子”，而是把多源检测
  结果收敛成**有证据、可复核、可追溯的风险结论**。AI/模型部分标为 experimental。
- `docs/里程碑.md` 里的 v0.1–v0.14 是开发史，保留原编号，不再用于新文档、提交、发布或新
  里程碑编号；后续版本按 V1.x 递增。
- 目标系统书面授权仍是生产交付门禁：没有授权不得对外宣称 V1.0 生产可交付。授权是准入门槛，
  不是第二套版本号。
- 当前已经落地的是：`engine/` 四阶段研判管线、`codescan/` 代码漏洞线、`bench/` 评测台。
  V1.0 里的资产发现、多引擎编排、知识库、漏洞验证、Web 控制台等都**尚未实现**。
- **板端（RK3588/Jetson）与真实客户/医院数据验证当前挂起，不是放弃**：采购、客户接触等
  外部依赖短期不可控，不代表相关风险已解除。挂起期间研发重心转向方法论研究——规则/统计/
  模型研判与评测方法学，在 x86 开发机上推进。恢复条件：板子到手，或接触到可提供真实数据/
  需求确认的对象，任一满足即重新启动对应验证。
- V1.0 的目标结构（contracts / connectors / findings / evidence / policy / reporting）是设计
  方向，已有最小切片的是 contracts / connectors / policy / reporting 与 providers/packs/composition；
  findings / evidence 独立目录与其他域 connector 还没建。不要在代码里 import 尚不存在的路径，
  也不要一次性把仓库改成全家桶。
- 产品定位是**可插拔的域检测平台 + 垂直包**：平台提供采集、检测编排、证据、策略与报告；
  垂直包按场景选择域组合（医院边缘包、代码安全包等）。新增能力按“域包”落地：一个域至少要有
  数据源、检测方式、证据形态、处置动作和固定评测集，缺一项不算覆盖。域清单与状态见
  [docs/能力覆盖矩阵.md](docs/能力覆盖矩阵.md)，不要在其他文档里另维护一份。

## V1.0 目标分层（方向，不是现状）

| 层 | 职责 | 当前对应物 |
| --- | --- | --- |
| 契约层 | 统一 Finding / Evidence / Asset / Verdict / Plan 结构，字段带版本号 | `engine/contracts/` 已建；`Event.contracts()` 已把管线事件映射为契约对象（`contracts/mapping.py`），NDJSON 事件流仍走旧结构 |
| 采集与适配 | 接入扫描器、日志、资产信息；只读、离线优先 | `engine/ingest/`，工具适配未做 |
| 确定性检测 | 规则、粗筛、配置与版本匹配；CPU 毫秒级 | `engine/detect/`、`codescan/` |
| 证据与关联 | 资产—软件—漏洞—事件关联，多源证据交叉 | 未做 |
| 权限与策略 | 工具白名单、授权范围、只读/非破坏/利用分级 | 未做 |
| AI 分析（可选） | 风险分类、解释、减少人工分析；不承担检测与执行 | `engine/adjudicate/`（GBDT / 小模型） |
| 处置与报告 | 干跑计划 + 人工确认；HTML/JSON 报告；元数据审计 | `engine/respond/`、`engine/audit.py` |

统一 `Finding` 至少要包含：`finding_id`、`asset_id`、`source`、`category`、`cve`、`severity`、
`evidence`、`confidence`、`timestamp`、`verification_status`。证据必须能追到工具、版本、
规则版本和输入哈希。

## 当前项目结构

```text
engine/         常驻服务：采集 → 检测 → 研判 → 处置（干跑）。防御研判线主干，已经跑通。
  contracts/    统一契约层：Finding / Evidence / Asset / Verdict / Plan（schema_version 1.0）；mapping.py 把管线事件映射为契约对象（Event.contracts()），NDJSON 输出不变
  providers/    只读数据适配器：能力声明/健康/生命周期（logfile、codetree），write 能力直接拒绝
  packs/        垂直包定义与注册表（医院边缘/代码安全/通用企业），装配期校验 provider 与必需能力
  composition/  平台组合根：build_platform + doctor/capabilities
  casework/     案件工作流：阶段 A 确定性流程（只读工具、case、模板摘要、trace）+ 阶段 B 受约束工具循环（agent.py、ollama.py）
  ingest/       流式采集、去重、脱敏（redact.py）、日志尾随（tailer.py）
  detect/       规则引擎（攻击特征，可热载）
  adjudicate/   研判：registry 装配后端（Ollama / RKNN / GBDT / cpu）；
                router 规则优先 + 可选置信带升级（默认关）
  respond/      处置计划：目标校验、干跑命令、审批状态机（cli.py）
  audit.py      只记元数据的审计日志，不落告警原文
  pipeline.py   四阶段管线串起来
  main.py       CLI 入口
codescan/       代码漏洞线：import 路径已改对（engine.*/codescan.*），单测全绿，CLI 已接进 engine/main scan
  rules/        Semgrep 规则库（代码漏洞线粗筛用，19 条，Scanner 默认读这里）
bench/          评测台：合成/探针评测 + 真实 CVE 评测（real/）+ GBDT 训练/校准（gbdt/）+ 微调管道（finetune/）+ 阶段 B 回放（agent_lite/）+ RKLLM 转换 spike（spike/rkllm/）
examples/       可扫示例代码（漏洞版 + 修复版成对），给 README 快速开始的 scan 命令一个真实目标
scripts/        兼容层与离线包（bundle.py）；扫描=codescan/cli.py，研判=codescan/triage_cli.py，探针=bench/probe.py
tests/          单测，平铺一层。test_*.py 是 engine 主干；test_codescan_*.py 是代码漏洞线；test_gbdt_* 是 GBDT；默认 discover 全跑
                （子目录同名会与顶层包撞名，不要给 tests/ 分子目录，见 2026-12-08 复盘）
docs/           新蓝图（含受控处置/智能体附录）、技术报告、里程碑、复盘、数据源调研、A4、能力覆盖矩阵
```

## 怎么跑、怎么测

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python3 -m engine.main examples/sample-alerts.jsonl --backend cpu  # 单批研判（cpu=纯规则，不需要 Ollama）
python3 -m engine.main /var/log/app.log --follow    # 常驻盯日志
python3 -m engine.main case examples/sample-alerts.jsonl --trace /tmp/case.jsonl  # 案件 + trace（默认 cpu）
python3 -m engine.main case --replay /tmp/case.jsonl  # 回放 trace，校验摘要可复算
python3 -m engine.main scan examples/vulnerable --no-llm  # 代码漏洞线
python3 -m engine.main capabilities                 # 平台能力与垂直包（只读）
python3 -m engine.main report examples/sample-alerts.jsonl --out-html /tmp/report.html  # 元数据报告（JSON/HTML）
python3 -m engine.main doctor --log-file examples/sample-alerts.jsonl --code-root examples

python3 -m bench.rule_gate                            # 检测规则固定集回归门禁（改规则后必跑）
python3 -m bench.codescan_gate                        # Semgrep 规则固定集回归门禁（改规则后必跑）
python3 -m bench.coverage                              # 覆盖评测台：汇总各域评测证据与门禁（只读报告，重写 bench/coverage_report.*）
python3 -m unittest discover -s tests -v            # 全量单测；数量以实际输出为准
```

边缘板装同一份 `requirements.txt`（rknn-toolkit2 以瑞芯微官方 wheel 为准），设 `EDGE_PROFILE=edge`。测试数以命令实际输出为准，
不要在多处文档里手工复制。

## 硬约束（动手前必读）

- **检测不交给模型。** 规则、版本匹配、粗筛工具跑 CPU，毫秒级。模型只做轻量研判/解释，
  不承担检测召回，也不能生成后直接生效的检测规则。
- **处置不执行。** `respond/` 只出命令文本（干跑）。真实执行要另写适配器，并有书面授权。
  测试会用 AST 断言检查不引入 `subprocess` 这类执行手段，别绕过。
- **不做全自动。** 默认人工确认（L1）。没有明确任务要求，别把审批链改成自动执行。
- **主动探测必须受控。** 端口扫描、认证审计、漏洞验证都属于主动行为，只能在授权资产、
  授权时间窗、限速和工具白名单内进行；医疗设备默认只做被动发现，不做漏洞利用。
- **漏洞验证分级。** V0 版本/信息匹配、V1 配置与补丁检查、V2 非破坏性协议验证、
  V3 隔离环境复现。医院生产环境默认只允许 V0–V2；V3 不得在生产系统执行。
- **AI 不能直接执行工具。** LLM 只能提交结构化任务，由独立策略层检查授权、目标和风险；
  禁止 LLM 直接跑任意 Shell 命令。
- **离线优先。** 新增依赖或模型要考虑能否打进离线包；更新包要能校验、能回滚。别默认联网可用。
- **审计不记原文。** `audit.py` 只落元数据；告警/日志原文、患者数据、证据正文不进审计。
  需要留证时存哈希与受控证据文件，不把敏感原文提交进仓库。
- **证据优先于结论。** 不能仅凭扫描器返回的版本字符串断言漏洞存在；必须结合 CPE、补丁、
  配置或验证证据，并明确 `CONFIRMED / LIKELY / UNCONFIRMED / NOT_AFFECTED / UNKNOWN`。

## 干活前注意

- 改动前先 `ls` / `grep` / `read` 实际看一遍目标文件和相关测试。别凭文件名猜内容。
- 重构按**最小垂直切片**推进：先统一契约，再迁一层能力，保持单测全绿和旧行为可回退；
  不要一次重写整条产品线。
- `bench/agent_lite/cases_dev.json` 与 `cases_holdout_burned.json` 都已是开发/回归集
  （已用于调参或修复后复跑），不得当作评测结论引用；盲测按
  `bench/agent_lite/prereg/phase-b-v2.json` 预注册、一次性、跑完退役。同一次提交/同一变更
  范围不要同时改评测样例与评测逻辑（`scripts/check_eval_change.py` 会拦）。
- `codescan/` 的扫描参数只有一处定义：`codescan/cli.py` 的 `add_scan_args()`；
  `engine.main scan` 与 `python3 -m codescan.cli` 都调它。加参数只改这一处。
- 规则/模型/评分改动要在固定数据集上复跑，记录前后分数与延迟；不同数据集的结果不可互相推断。
- 新增安全能力按域包落地：数据源、检测、证据、处置、评测集五件套齐全才算覆盖；状态只更新
  [docs/能力覆盖矩阵.md](docs/能力覆盖矩阵.md)，不在别处手工复制覆盖结论。
- 别往仓库加历史过程记录文件（迭代批次说明、开工流水账、`项目记忆.md` 那类）。确实要存档
  就放 `docs/`，标清楚是参考资料，别和当前状态混在一起。
- `docs/里程碑.md` 只登记实际已经开发的版本；v0.1–v0.14 保留为开发史原编号，后续按 V1.x
  连续递增，不预占、不跳号。
- 修 bug 或加功能后，跑一遍 `python3 -m unittest discover -s tests -v`，确认没引入新的失败。
- 改 `engine/detect/detector.py` 的默认规则后，跑 `python3 -m bench.rule_gate`（单测也会跑）：
  新增/改名规则要同步补 `bench/rule_gate_cases.jsonl` 的样例与负例；规则指纹统一由
  `engine.detect.detector.rules_fingerprint` 生成，`capabilities`、门禁与评测报告引用同一个值。
- 改 `codescan/rules/` 下的 Semgrep 规则后，跑 `python3 -m bench.codescan_gate`（单测也会跑）：
  新增/改名规则要同步补 `bench/codescan_gate_cases.jsonl` 的正例（每条规则至少一条）与负例；
  规则指纹由 `codescan.scanner.rules_digest` 生成，门禁与扫描报告引用同一个值。
- 不提交密钥、令牌、真实患者数据、内网地址、运行产物；提交前看 `git diff --cached`。

## 分支与工作区（2026-12-20 定稿）

- **main 是唯一开发主线**，长期分支只有它。特性开发直接在 main 上做最小提交，
  不开长期并行分支；确需分支（如有风险的重构），合入后当天删除。
- **历史路线归档用 tag，不用分支**：旧路线分叉内容值得留的，打
  `archive/<名字>` tag 后删分支（现有先例：`archive/v1.0-contracts`）。
  tag 不参与开发，只是考古入口；禁止在 archive tag 上继续开发。
- **worktree/临时目录用完即删**：`.claude/worktrees/` 下的会话 worktree 在
  会话结束后不保留；`/tmp` 抓取与实验文件不进仓库目录。
- **运行产物不入库也不囤积**：`data/`（审计、微调产物）、扫描报告落盘后
  只留近期需要的；`data/finetune/` 等可再生产物用完可整目录删除。
- 清理前先核对三件事：worktree 无未提交改动、分支 `git rev-list --count main..<分支>`
  为 0（或已归档 tag）、被删目录不在 git 跟踪里。

## 证据分级

| 等级 | 证据 | 能说 |
| --- | --- | --- |
| E0 | 设计、推断、未运行 | “可能”“待验证” |
| E1 | 单测、静态检查 | “逻辑正确”“回归通过” |
| E2 | 合成数据、fixture、mock | “在本题库通过” |
| E3 | 真实样本 + 人工复核 | “初步有效” |
| E4 | 用户验收 / 生产指标 | “可进入验收/发布讨论” |

对外只引用 E3/E4，注明样本量、口径与未复核项。E2 满分不等于真实效果。