# AGENTS.md

给在本仓库动手的编码代理看的。先读这份，再看 [README.md](README.md) 和 [docs/新蓝图.md](docs/新蓝图.md)。

## 项目结构

```
engine/         常驻服务：采集 → 检测 → 研判 → 处置（干跑）。防御研判线主干，已经跑通。
  casework/     案件工作流：阶段 A 确定性流程（只读工具、case、模板摘要、trace）+ 阶段 B 受约束工具循环（agent.py、ollama.py）
  ingest/       流式采集、去重、脱敏（redact.py）、日志尾随（tailer.py）
  detect/       规则引擎（攻击特征，可热载）
  adjudicate/   小模型研判（registry 插件装配后端：Ollama / RKNN / GBDT / cpu；router 规则优先 + 可选置信带升级，默认关）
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

python3 -m unittest discover -s tests -v            # 单测，防御研判线 + 代码漏洞线 + 案件工作流 + agent-lite 全跑（当前 825 项）
```

边缘板额外装：`pip install -r requirements-edge.txt`，设 `EDGE_PROFILE=edge`。

## 硬约束（动手前必读）

和 README 那五条一致，这里再说一遍，因为容易踩：

- **检测不交给模型。** 规则和粗筛工具跑 CPU，毫秒级。模型只做轻量判定，不拿它做检测。
- **处置不执行。** `respond/` 只出命令文本（干跑）。真正执行要另写适配器，还要书面授权。相关测试会用 AST 断言检查不引入 `subprocess` 这类执行手段，别绕过它。
- **不做全自动。** 默认人工确认（L1）。没有明确任务要求，别把审批链改成自动执行。
- **离线优先。** 新增依赖或模型要考虑能不能打进离线包。别默认联网可用。
- **审计日志不记原文。** `audit.py` 只落元数据。改审计逻辑时别把告警/日志原文写进去。

## 干活前注意

- 改动前先 `ls`/`grep`/`read` 实际看一遍目标文件和相关测试。别凭文件名猜内容。
- `codescan/` 是从旧项目搬来的代码漏洞线模块：import 路径已经改成 `engine.*/codescan.*`，单测全绿，
  CLI 已接进 `engine/main.py`（`python -m engine.main scan <目录>`）。参数在 engine/main.py 的
  `_add_scan_args()` 里，与 `scripts/scan_dir.py` 同步，加新参数时两处都要改。
- 别往仓库加历史过程记录文件（迭代批次说明、开工流水账、`项目记忆.md` 那类）。确实要存档就放 `docs/`，标清楚是参考资料，别和当前状态混在一起。
- 改 `docs/里程碑.md` 前记住：它只登记实际已经开发的版本，按开发顺序连续编号（v0.1、v0.2、v0.3……）。不预先占位没开工的版本号，不留编号空隙。
- 版本号：v1.0 的前置条件是目标系统书面授权确认，不是排期。没确认别往 v1.0 靠。开发阶段统一按 v0.x 连续走。
- 修 bug 或加功能后，跑一遍 `python3 -m unittest discover -s tests -v`，确认没引入新的失败。
