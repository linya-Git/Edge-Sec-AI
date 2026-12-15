# AGENTS.md

给在本仓库动手的编码代理看的。先读这份，再读 [README.md](README.md)、[docs/里程碑.md](docs/里程碑.md)。
[docs/新蓝图.md](docs/新蓝图.md) 是 v2 历史蓝图，只作参考；它与 V1.0 方向冲突时，以 V1.0 为准。

## 项目版本

- **项目版本是 V1.0。** 产品方向、技术方案、代码和文档共用同一个版本号，面向医院等关键基础
  设施的**离线边缘安全检测与漏洞验证**。核心不是“把扫描器和小模型装进盒子”，而是把多源检测
  结果收敛成**有证据、可复核、可追溯的风险结论**。
- `docs/里程碑.md` 里的 v0.1–v0.14 是开发史，保留原编号，不再用于新文档、提交、发布或新
  里程碑编号；后续版本按 V1.1、V1.2… 递增。
- 目标系统书面授权仍是生产交付门禁：没有授权不得对外宣称 V1.0 生产可交付。授权是准入门槛，
  不是第二套版本号。
- 下一步工作顺序与验收见 [docs/版本路线.md](docs/版本路线.md)。它是计划，
  不是里程碑；不预分配版本号，某一步完成并验收后才登记 V1.1、V1.2……。
- 当前已经落地的是：`engine/` 四阶段研判管线、`codescan/` 代码漏洞线、`bench/` 评测台。
  V1.0 里的资产发现、多引擎编排、知识库、漏洞验证、Web 控制台等都**尚未实现**。
- V1.0 的目标结构中 `engine/contracts/` 已建，并带 `adapter.py` 把检测/研判输出映射成契约对象；
  管线默认路径尚未调用。`engine/policy/` 已建授权与结构化任务判定（只判断、不执行），
  `engine/findings/` 已建账本（引用完整性、去重、跨源关联、证据优先检查），
  `engine/connectors/` 已建资产清单只读接入（assets.py），`engine/evidence/` 已建证据
  ID 完整性与验证状态聚合（book.py）。扫描器适配与证据正文存储仍是设计方向
  （契约报告由 contracts/reporting.py 提供）。
  不要 import 不存在的路径，也不要一次性把仓库改成全家桶。

## V1.0 目标分层（方向，不是现状）

| 层 | 职责 | 当前对应物 |
| --- | --- | --- |
| 契约层 | 统一 Finding / Evidence / Asset / Verdict / Plan 结构，字段带版本号 | `engine/contracts/` 契约 + `adapter.py` 映射；管线尚未默认接入 |
| 采集与适配 | 接入扫描器、日志、资产信息；只读、离线优先 | `engine/ingest/`；资产清单接入 `engine/connectors/assets.py`；扫描器适配未做 |
| 确定性检测 | 规则、粗筛、配置与版本匹配；CPU 毫秒级 | `engine/detect/`、`codescan/` |
| 证据与关联 | 资产—软件—漏洞—事件关联，多源证据交叉 | `engine/findings/` 账本 + `engine/evidence/`（ID 完整性、状态聚合）；尚不接采集 |
| 权限与策略 | 工具白名单、授权范围、只读/非破坏/利用分级 | `engine/policy/`：Authorization + TaskRequest/PlanAction 判定（含授权网段）；`policy check/check-plan` CLI；告警线与 `--follow` 的 `--authorization` 附策略判定（不执行） |
| AI 分析（可选） | 风险分类、解释、减少人工分析；不承担检测与执行 | `engine/adjudicate/`（GBDT / 小模型） |
| 处置与报告 | 干跑计划 + 人工确认；HTML/JSON 报告；元数据审计 | `engine/respond/`、`engine/audit.py` |

统一 `Finding` 至少要包含：`finding_id`、`asset_id`、`source`、`category`、`cve`、`severity`、
`evidence`、`confidence`、`timestamp`、`verification_status`。证据必须能追到工具、版本、
规则版本和输入哈希。

## 当前项目结构

```text
engine/         常驻服务：采集 → 检测 → 研判 → 处置（干跑）。防御研判线主干，已经跑通。
  contracts/    统一契约层：Finding / Evidence / Asset / Verdict / Plan（schema_version 1.0；adapter.py 供映射，管线尚未默认调用）
  policy/       策略层：Authorization（资产/工具/时间窗/利用授权/授权网段）+ TaskRequest/PlanAction 判定（放行/需审批/拒绝，只判断不执行）；cli.py = policy check / check-plan
  findings/     账本：Asset/Evidence/Finding/Verdict 引用完整性、去重、跨源分组、CONFIRMED 需 CONFIRMED 证据
  connectors/   采集与适配：assets.py 只读载入资产清单（JSON/NDJSON→Asset）；扫描器适配未做
  evidence/     证据层：book.py 校验证据 ID 与内容一致、按证据聚合验证状态、比对 finding 声明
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
bench/          评测台：合成/探针评测 + 真实 CVE 评测（real/）+ 微调管道（finetune/）+ 本机 spike（spike/）+ 阶段 B 回放（agent_lite/）
examples/       可扫示例代码（漏洞版 + 修复版成对），给 README 快速开始的 scan 命令一个真实目标
scripts/        离线包（bundle.py）、探针、目录扫描、告警研判四个 CLI
tests/          单测。test_*.py 是 engine 主干（防御研判线）；test_codescan_*.py 是代码漏洞线；已接入默认 discover
docs/           新蓝图、里程碑、技术调研。legacy/ 是旧项目历史参考，不代表本项目现状
```

## 怎么跑、怎么测

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-codescan.txt

python3 -m engine.main examples/sample-alerts.jsonl --backend cpu  # 单批研判（cpu=纯规则，不需要 Ollama）
python3 -m engine.main /var/log/app.log --follow    # 常驻盯日志
python3 -m engine.main case examples/sample-alerts.jsonl --trace /tmp/case.jsonl  # 案件 + trace（默认 cpu）
python3 -m engine.main case --replay /tmp/case.jsonl  # 回放 trace，校验摘要可复算
python3 -m engine.main policy check --authorization auth.json --task task.json  # 授权内任务判定（只判断不执行）
python3 -m engine.main scan examples/vulnerable --no-llm  # 代码漏洞线

python3 -m unittest discover -s tests -v            # 全量单测；数量以实际输出为准
python3 -m compileall -q engine codescan bench scripts tests  # 语法自检（无 mypy/ruff 时的静态兜底）
```

边缘板额外装 `requirements-edge.txt`，设 `EDGE_PROFILE=edge`。测试数以命令实际输出为准，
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
- `codescan/` 的扫描参数定义在 `codescan/cli.py` 的 `add_scan_arguments()`，`engine.main scan`
  子命令与 `python3 -m codescan.cli` 共用同一份；加参数只改这一处。`scripts/scan_dir.py` 只是
  兼容转发，不含实现。
- 规则/模型/评分改动要在固定数据集上复跑，记录前后分数与延迟；不同数据集的结果不可互相推断。
- 别往仓库加历史过程记录文件（迭代批次说明、开工流水账、`项目记忆.md` 那类）。确实要存档
  就放 `docs/`，标清楚是参考资料，别和当前状态混在一起。
- `docs/里程碑.md` 只登记实际已经开发的版本；v0.1–v0.14 保留为开发史原编号，后续按 V1.1、
  V1.2… 连续递增，不跳号；版本号只在完成并验收后登记，计划见 `docs/版本路线.md`。
- 修 bug 或加功能后，跑一遍 `python3 -m unittest discover -s tests -v`，确认没引入新的失败。
- 不提交密钥、令牌、真实患者数据、内网地址、运行产物；提交前看 `git diff --cached`。

## 证据分级

| 等级 | 证据 | 能说 |
| --- | --- | --- |
| E0 | 设计、推断、未运行 | “可能”“待验证” |
| E1 | 单测、静态检查 | “逻辑正确”“回归通过” |
| E2 | 合成数据、fixture、mock | “在本题库通过” |
| E3 | 真实样本 + 人工复核 | “初步有效” |
| E4 | 用户验收 / 生产指标 | “可进入验收/发布讨论” |

对外只引用 E3/E4，注明样本量、口径与未复核项。E2 满分不等于真实效果。