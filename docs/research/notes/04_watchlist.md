# 第二阶段深潜名单（15 项）

选择标准：能提供可复用工件（代码/数据/评测）、与边缘或主机侧相关、且不是纯教程仓库。
不按 star 排序；低 star 但技术独特的项目优先保留。

| # | 项目 | 深潜问题 | 预期产出 |
|---|---|---|---|
| 1 | `ubc-provenance/PIDSMaker` | 17 系统/17 数据集实际覆盖？最小可运行实验是什么？内存/时间成本？ | 可复现的最小管线；边缘裁剪点 |
| 2 | `lorenzo9uerra/theseus` | 评测协议具体改变了哪些结论？哪些基线被高估？ | 评测协议清单；可复用脚本 |
| 3 | `zyjOwO/mimigen` | 攻击如何生成？对检测器的实际降幅？ | 对抗鲁棒性测试方案 |
| 4 | `j-klawson/security-gym` | 7 天流字段/事件率/攻击分布？持续学习基线？ | 数据加载与统计复核；流式基线 |
| 5 | `thc1006/SpikeIDS-MCU` | 模型结构/量化/内存？四数据集结果能否复现？ | MCU 基线评估；板端测量计划 |
| 6 | `aquasecurity/tracee` | 事件类型/开销/过滤能力？能否只输出轻量特征？ | 边缘采集器设计参考 |
| 7 | `falcosecurity/falco` | 规则引擎的误报治理？能否接入学习型评分？ | 规则 + 模型的分层设计 |
| 8 | `cilium/tetragon` | 单机（非 K8s）可用性？事件 schema？ | 轻量部署评估 |
| 9 | `OISF/suricata` | 规则集规模/吞吐/ARM 表现？ | 网络侧基线 |
| 10 | `zeek/zeek` | 脚本层能做什么行为分析？ARM 资源占用？ | 协议行为特征参考 |
| 11 | `ymirsky/Kitsune-py` | 特征工程与模型体量？跨数据集表现？ | 浅层/无监督基线 |
| 12 | `beenuar/AiSOC` | 证据账本/结构化输出如何实现？资源下限？ | “结构化证据”设计借鉴 |
| 13 | `viksit/lmbpf` | 内核污点 + logits 的耦合是否可移植？ | 智能体运行时安全思路 |
| 14 | `rockchip-linux/rknn-toolkit2` | 2024 后是否兼容新内核/新模型？算子覆盖？ | RK3588 可行性结论 |
| 15 | `Asbatel/ContainerHIDS` | 系统调用上下文建模方法？数据集/评估？ | 主机侧异常检测基线 |

## 长尾检索计划（避免只搜到高 star）

GitHub code search 关键词组合（需认证）：

- `conformal` + `ebpf` / `syscall`
- `open-set` + `intrusion` + `embedded`
- `mW` / `energy` + `anomaly detection` + `arm`
- `provenance` + `streaming` + `bounded memory`
- `auditd` + `autoencoder` / `transformer`
- `TinyML` + `network intrusion`
- `RISC-V` + `security` + `monitor`
- `P4` + `IDS` / `anomaly`
- `firmware` + `SBOM` + `vulnerability` + `offline`
- `MCP` + `security` + `runtime`

筛选规则：有可运行代码、有数据/评测、有明确 license；排除课程作业与纯 notebook 复现。

## 撞车核查对象（必须读原文）

- Agentic Small Language Models for Closed-Loop Provenance-Based IDS（AAAI Symposium 2026）
- Sometimes Less is More: Minimalist Neighborhood-Level Provenance-Based IDS（Springer 2026）
- Alert Analysis and Contextualization in Provenance-Based IDS（ACM 2026）
- Evaluation protocol and decision thresholds matter more than meta-learner architecture（Zenodo 2026）
- eBPF Anomaly Detection Baselines（IEEE 2026）
- Enforcement of In-Kernel Stateful Security Policies via eBPF（ACM CCS 2026）