# AGENTS.md

给在本仓库动手的编码代理看的。先读这份，再看 [README.md](README.md) 和 [docs/新蓝图.md](docs/新蓝图.md)。

## 项目结构

```
engine/         常驻服务：采集 → 检测 → 研判 → 处置（干跑）。A 线主干，已经跑通。
  ingest/       流式采集、去重、脱敏（redact.py）、日志尾随（tailer.py）
  detect/       规则引擎（攻击特征，可热载）
  adjudicate/   小模型研判（Ollama / RKNN 后端）
  respond/      处置计划：目标校验、干跑命令、审批状态机（cli.py）
  audit.py      只记元数据的审计日志，不落告警原文
  pipeline.py   四阶段管线串起来
  main.py       CLI 入口
codescan/       代码漏洞发现（D 线）：从旧项目搬过来的，import 路径还没改，暂时跑不了
  rules/        Semgrep 规则库
rules/          攻击特征规则库（A 线用）
models/         模型清单、量化与 NPU 转换（C 线）
bench/          评测台：规则/研判评测 + 历史 CVE 评测参考（real_cve_legacy/）
deploy/         systemd 单元、离线包
tests/          单测。test_*.py 是 engine 主干（A 线）测试；test_codescan_*.py 是 D 线（codescan）测试，已接入默认 discover
docs/           新蓝图、里程碑、技术调研。legacy/ 是旧项目历史参考，不代表本项目现状
archive/        旧项目（edge-secai、sec-ai-demo）的完整归档包，已从工作区移出，只供回查
```

## 怎么跑、怎么测

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python3 -m engine.main alerts.jsonl                 # 单批研判
python3 -m engine.main /var/log/app.log --follow    # 常驻盯日志

python3 -m unittest discover -s tests -v            # 单测，A 线 + D 线全跑（当前 500 项；3 项因 bandit 未装 skip）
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
- `codescan/` 下的文件是从旧项目直接复制的，import 路径还指着旧包名。整合时改成当前包结构，别假设它们已经能跑。
- 别往仓库加历史过程记录文件（迭代批次说明、开工流水账、`项目记忆.md` 那类）。确实要存档就放 `docs/`，标清楚是参考资料，别和当前状态混在一起。
- 改 `docs/里程碑.md` 前记住：它只登记实际已经开发的版本，按开发顺序连续编号（v0.1、v0.2、v0.3……）。不预先占位没开工的版本号，不留编号空隙。
- 版本号：v1.0 的前置条件是目标系统书面授权确认，不是排期。没确认别往 v1.0 靠。开发阶段统一按 v0.x 连续走。
- 修 bug 或加功能后，跑一遍 `python3 -m unittest discover -s tests -v`，确认没引入新的失败。
