# Sec-AI

![Sec-AI 研判管线](docs/pipeline.svg)

一个跑在边缘硬件上的威胁研判引擎。离线运行，秒级出结果，部署目标是 RK3588（首选）和 Jetson。
它盯着告警日志，判断是不是攻击，给出处置建议（只出命令文本，不执行），等人确认。

它也能查代码漏洞：先用 semgrep、bandit 这类工具粗筛，再让小模型判断候选是不是真的。

方向和硬约束是按客户需求推出来的，完整推导见 [docs/新蓝图.md](docs/新蓝图.md)。

## 能力线

| 线 | 做什么 | 进度 |
| --- | --- | --- |
| A 防御研判 | 规则查攻击特征 → 小模型判真伪 → 出处置建议（干跑） → 人确认 | 主干跑通了（`engine/`） |
| D 代码漏洞发现 | 粗筛工具查候选 → 小模型判真假 | 已接进统一 CLI，单测全绿（`codescan/`、`engine/main scan`） |
| B 渗透辅助 | 授权环境里帮人工做验证，不搞自动化利用 | 第二阶段，等授权 |
| C 边缘模型底座 | 1–2B 安全微调模型 + NPU int8 + 离线包 + 评测台 | 数据管道通了，实板/量化未做（`bench/finetune/`） |

## 硬约束

- **检测不交给模型。** 规则和粗筛工具跑在 CPU 上，毫秒级；模型只做轻量判定，不拿它做检测。
- **处置不执行。** 只出命令文本。真执行要另写适配器，还要书面授权。
- **不做全自动。** 默认人工确认（L1）。低风险动作可以 L2，L3 全自动不做。
- **离线。** 模型权重、规则、运行时都要能打进离线包，能校验能回滚。

### 检测层信任边界（规则 ReDoS 防护的两条线）

标准库 `re` 没有运行期超时抢占，检测层对自定义规则做**两层独立把关**，
不能合并成一句"已加固"：

1. **规则目录来源需要人工/流程把关。** 只有 `Detector.from_dir` 路径会做隔离子进程
   有限样本探测（经典回溯爆炸模式 + 对齐 `MAX_ALERT_CHARS` 的长输入）；`reload()`
   直接接受已编译 Rule，**绕过探测**，只信任调用方已做过安全校验。
2. **即便来源可信，探测覆盖也只到当前探测语料。** 探测能拦的是"触发了语料里那几种
   攻击串"的规则，不是全部 ReDoS 模式；语料需长期维护扩充，不是一次性写完。

完整推导见 [docs/新蓝图.md](docs/新蓝图.md)，取舍记录见 [docs/复盘.md](docs/复盘.md)。

## 目录

```
engine/         常驻服务：采集 → 检测 → 研判 → 处置（干跑）
  ingest/       流式采集、去重、脱敏（redact.py）、日志尾随
  detect/       规则引擎（攻击特征，可热载）
  adjudicate/   小模型研判（Ollama / RKNN 后端）
  respond/      处置计划：目标校验、干跑命令、审批状态机
codescan/       代码漏洞发现（D 线）：粗筛结果判定、静态安全证明、报告导出。CLI 已接进 engine/main scan
  rules/        Semgrep 规则库
bench/          评测台：合成/探针评测 + 真实 CVE 评测（real/）+ 微调管道（finetune/）
examples/       可扫示例代码：漏洞版 + 修复版成对，给快速开始一个真实目标
scripts/        离线包、探针、目录扫描、告警研判四个 CLI
tests/          单测。engine 主干测试在根目录；codescan_*.py 是 D 线测试，已接入默认 discover
docs/           新蓝图、里程碑、技术调研。legacy/ 是旧项目历史参考，不代表本项目现状
```

## 快速开始

要 Python 3.10+。开发机装 Ollama，边缘板换成 RKNN 运行时。

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-codescan.txt

python3 -m engine.main examples/sample-alerts.jsonl --backend cpu  # A线：单批研判（cpu=纯规则，不需要 Ollama）
python3 -m engine.main /var/log/app.log --follow                   # A线：常驻盯日志
python3 -m engine.main scan examples/vulnerable --no-llm           # D线：扫描示例（漏洞版命中、_fixed 排除）

python3 -m unittest discover -s tests -v            # 单测
```

边缘板：

```bash
pip install -r requirements-edge.txt
EDGE_PROFILE=edge python3 -m engine.main /var/log/app.log --follow
```

## 现状和边界

A 线跑通了，详细现状和已知问题看 [docs/新蓝图.md](docs/新蓝图.md) 和 `engine/` 里的模块。

D 线的模块放进了 `codescan/`，依赖已理清（`requests`，外加 semgrep/bandit 两个扫描器，
都写在 `requirements-codescan.txt` 里），单测全绿。已接进统一 CLI：`python3 -m engine.main scan <目录>`，跟 A 线共用一套研判后端；
旧的 `scripts/scan_dir.py` 入口保留，两者走同一份实现。

只在开发机（Linux）上验证过，没上过 RK3588/Jetson 实板。所以文档里所有延迟数字都是设计预算，
不是实测。实板跑过之前，别拿这些数字对外承诺。

`docs/legacy/` 是旧项目攒下的调研和踩坑记录，供查阅，不代表本项目的现状，也不是已验证的结论。
`bench/real/` 有两套互相独立的真实评测：一套是本项目自己的真实 CVE 集（OSV 公告 +
GitHub 修复提交），结果随规则和语料变；另一套是 CIC-IDS2018 研判层基准（数值 flow 特征，
评 GBDT 与零样本 LLM，E3-，指标不可外推），清单见 `bench/real/ids-manifest.json`。

## 许可

本项目按 [MIT](LICENSE) 发布。这是研究原型，代码可自由使用、修改、分发。

若后续签了委托合同，**归属和分发的商业条款以合同为准**——MIT 只覆盖代码本身的授权，
不覆盖合同约定的交付范围、知识产权归属或保密义务。

第三方组件（Ollama、Qwen、semgrep、bandit 等）按各自许可证使用，本仓库不代为重新授权。
OSV 公告数据来自 [osv.dev](https://osv.dev)，按 CC BY 4.0 使用；引用本仓库的真实 CVE
评测集时请保留 OSV 与各仓库的署名（见 `bench/real/README.md`）。
