# CLAUDE.md

给 Claude Code 的会话入口。**完整约定见 [AGENTS.md](AGENTS.md)**；这里只列每次都不能忘的
红线和当前焦点。两份冲突时，以 AGENTS.md 为准。

## 先读什么

1. [AGENTS.md](AGENTS.md) —— 硬约束、项目结构、命令、证据分级
2. [README.md](README.md) —— 产品定位、非目标、快速开始
3. [docs/里程碑.md](docs/里程碑.md) —— 实际已开发的版本与状态

## 不可忘的红线

- **检测不交给模型。** 规则/粗筛跑 CPU；模型只做研判和解释。
- **处置不执行。** 只出干跑命令文本；真正执行要另写适配器并取得书面授权。不要引入
  `subprocess` 一类执行手段，AST 测试会拦。
- **不做全自动。** 默认 L1 人工确认；没有明确任务，不改审批链。
- **主动探测必须受控。** 只在授权资产、授权时间窗、限速和工具白名单内进行；医疗设备默认
  被动发现，不做漏洞利用；V3 复现只能在隔离环境。
- **AI 不能直接执行工具。** LLM 只提交结构化任务，由策略层校验授权、目标和风险。
- **审计不记原文。** 只落元数据；告警/日志原文、患者数据不进审计和仓库。
- **证据优先于结论。** 版本字符串不等于漏洞存在；结论必须带证据与验证状态。

## 项目版本

- 项目版本是 **Edge Security AI V1.0**：离线边缘安全检测与漏洞验证平台；产品、方案、代码、
  文档共用同一个版本号。
- v0.1–v0.14 是开发史，保留在 [docs/里程碑.md](docs/里程碑.md) 原编号；不再用于新文档、提交
  或发布，后续按 V1.x 递增。
- 目标系统书面授权仍是生产交付门禁；没有授权不得宣称生产可交付，但授权不是第二套版本号。

## 当前仓库

```text
engine/      采集 → 检测 → 研判 → 处置（干跑）四阶段管线；adjudicate 有 registry + router；contracts 是统一契约层；policy 是授权/任务判定；findings 是契约账本；connectors 是资产接入；evidence 是证据完整性
codescan/    代码漏洞线；CLI = python3 -m engine.main scan <目录>
bench/       评测台（合成 / 真实 CVE / 微调）
tests/       全量单测，默认 discover
docs/        蓝图、里程碑、技术调研、结构图
```

V1.0 的 `engine/contracts/` 已建结构，并提供 `adapter.py`（映射契约，含 respond 计划→Plan）、`reporting.py`（只读
Markdown 汇总）、`store.py`（NDJSON 持久化，含 Plan/PolicyDecision）；CLI 用 `--json --contracts` 或
`--contracts-report / --contracts-store` 显式启用，默认路径不启用。`engine/policy/` 提供
授权范围与结构化任务/处置动作判定（`policy check` / `check-plan`，只判断、不执行），并可通过
`--authorization` 给告警线与 `--follow` 的处置计划附策略判定；`engine/findings/`、`engine/evidence/`
把契约对象做账本与证据校验（已接报告的可选段落）；`engine/connectors/` 只读载入资产清单
（`--assets` 供报告）。服务层常驻编排、扫描器适配与证据正文存储 **尚未实现**。
不要 import 不存在的目录，也不要一次性重写整条产品线。

## 常用命令

```bash
python3 -m unittest discover -s tests -v        # 全量单测，改动后必跑
python3 -m engine.main examples/sample-alerts.jsonl --backend cpu
python3 -m engine.main examples/sample-alerts.jsonl --backend cpu --json --contracts   # 附带 V1.0 契约
python3 -m engine.main examples/sample-alerts.jsonl --backend cpu --contracts-report /tmp/secai-contracts.md
python3 -m engine.main examples/sample-alerts.jsonl --backend cpu --contracts-report /tmp/secai-contracts.md --assets /tmp/assets.json  # 报告带资产名/覆盖率
python3 -m engine.main examples/sample-alerts.jsonl --backend cpu --contracts-store /tmp/secai-contracts.ndjson  # 契约对象 NDJSON
python3 -m engine.main policy check --authorization auth.json --task task.json   # 授权内任务判定（只判断不执行）
python3 -m engine.main policy check-plan --authorization auth.json --plan plan.json  # 处置动作目标网段校验
python3 -m engine.main examples/sample-alerts.jsonl --backend cpu --json --authorization auth.json  # 事件附带处置策略判定
python3 -m engine.main /var/log/app.log --follow
python3 -m engine.main scan examples/vulnerable --no-llm
```

测试数、延迟、分数以命令实际输出为准，不在文档里多手维护。

## 工作方式

- 先读目标文件和相关测试，再动手；别凭文件名猜。
- 一次只做一件事，最小 diff；重构先统一契约，再迁一层，保持单测全绿、可回退。
- 修 bug 先写复现；行为变更先写失败测试。
- 规则/模型改动在固定数据集复跑，记录前后数字；不同数据集不可互推。
- 文档、版本、测试数同步；事实只写一处，其余链接过去。
- 不提交密钥、真实患者数据、内网地址、运行产物。
- 提交用 `type(scope): 摘要`，说明改了什么、为什么、验证了什么、没验证什么。