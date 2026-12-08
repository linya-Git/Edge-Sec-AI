# 历史候选名称与关键项目核验记录

**检索时间**：2026-12-08
**方法**：GitHub `search/repositories`（已认证 API）+ Bing HTML 前 10 条 + OpenAlex 元数据；不采用记忆。
**判定规则**：只有能在官方仓库/论文/厂商页面定位到的，才记为“存在”；否则记为“本次检索范围内未发现”。

## 1. 历史候选

| 名称 | 检索式/来源 | 结果 | 判定 |
|---|---|---|---|
| AiSOC-Lite | GitHub `AiSOC-Lite`；Bing `AiSOC-Lite` | 无同名仓库；Bing 返回 `beenuar/AiSOC`、商业 `aisoc.cloud` | **未找到**；此前可能指 `beenuar/AiSOC` 的轻量设想，但无公开实现 |
| Kestrel | GitHub `Kestrel edge inference` | 仅 `kestrel-llm`（2 stars，C11 ARM LLM 推理引擎），与边缘安全推理不符 | **指向不明**，不可引用 |
| SpikeIDS-MCU | GitHub `SpikeIDS` | `thc1006/SpikeIDS-MCU`，Apache-2.0，2 stars，2026-09-30；README：STM32N6570-DK / Neural-ART 600 GOPS / 四数据集 / INT8 0.29–0.46 ms | **真实存在**（预印本级证据） |
| Security-Gym | GitHub `Security-Gym` | `j-klawson/security-gym`，Apache-2.0，11 stars，2026-12-06；trace-driven、eBPF 事件、HF/Zenodo | **真实存在**；注意与 `Kim-Hammar/gym-idsgame`（88 stars，马尔可夫博弈）不是同一项目 |
| Koda IDS Frontier | GitHub + Bing | 无相关结果（仅灯具/公司/迪士尼等噪声） | **未找到** |
| Laya | GitHub `Laya security model`；Bing `BeatAI Laya model` | 仅第三方仓库提及 “BeatAI 的 Jev 与 Laya 决策模型”；无官方仓库/论文/文档 | **未核实**，不可作为选型依据 |

## 2. 关键项目核验（用于第二阶段深潜）

### 2.1 `ubc-provenance/PIDSMaker`

- 元数据：157 stars，Apache-2.0，最后 push 2026-12-06，Python。
- README 自述：“The first framework to build and experiment with deep learning intrusion detection systems, on host provenance (PIDSs) and network events (NIDSs). A single codebase and pipeline runs 17 state-of-the-art systems on 17 datasets.”
- 论文：KDD'26（README 声称，未读原文）。
- 用途：作为溯源/网络两族的统一实验底座；需核验“17 × 17”的实际覆盖与复现成本。

### 2.2 `lorenzo9uerra/theseus`

- 元数据：9 stars，Apache-2.0，2026-09-05，Python。
- README：论文 “How Benchmarks and Evaluation Protocols Shape Conclusions in Provenance-Based Intrusion Detection”，NDSS 2027 录用（声称），arXiv 2608.01454；提供处理后的 Parquet/CSV 与复现产物（Zenodo）。
- 用途：评测协议与基准批判的直接依据；第二阶段优先读原文并跑最小复现。

### 2.3 `zyjOwO/mimigen`

- 元数据：3 stars，无 license，2026-08-26，Jupyter Notebook。
- 主题：针对溯源 IDS 的生成式模仿攻击（MimiGen）。
- 用途：对抗鲁棒性评估；无许可证是再分发风险。

### 2.4 `thc1006/SpikeIDS-MCU`

- 元数据：2 stars，Apache-2.0，2026-09-30，Python（训练）/ C（部署，推断）。
- README 关键数字（论文声称，非本团队实测）：
  - NSL-KDD 5 类：Acc 78.57±1.28%，Macro-F1 58.91±2.80%，INT8 0.46 ms；
  - UNSW-NB15 10 类：Acc 64.67±0.55%，Macro-F1 40.18±1.02%，0.29 ms；
  - CICIDS2017 15 类：Acc 91.89±1.21%，Macro-F1 56.35±2.80%，0.42 ms；
  - IoT-23 5 类：Acc 75.59±2.71%，Macro-F1 66.41±1.50%，0.38 ms；
  - CPU FP32 延迟 1.04–1.24 ms。
- 价值：目前最可信的“MCU + NPU + 多数据集”公开基线；同时暴露真实难度（UNSW Macro-F1 40%）。
- 风险：预印本、2 stars、无第三方复现；STM32N6570-DK 开发板成本与工具链需核实。

### 2.5 `j-klawson/security-gym`

- 元数据：11 stars，Apache-2.0，2026-12-06，Python。
- 数据卡（HF，Apache-2.0）：7d 流 4,891,541 事件 / 25,980 攻击；30d 21,511,208 / 609,520；90d 63,212,997 / 549,787；365d 仅 Zenodo（8.1 GB 压缩）。
- 数据形态：文本日志 + 固定宽度 float32 eBPF 数组；事件含 execve/exit、connect/accept、文件访问。
- 机制：trace-driven 回放 + 防御动作（blocklist/throttle/isolation）遮蔽后续观测；**攻击者不会改变战术**（README 明确）。
- 价值：持续学习、非回合制流、防御动作反馈的少有好基准。
- 风险：新（2026-03 创建）、小社区；“闭环”只在观测层，不在对手行为层。

### 2.6 `beenuar/AiSOC`

- 元数据：9,745 stars，AGPL-3.0，2026-12-08，Python。
- README：Docker Compose v2，**8 GB 内存 + 20 GB 磁盘**，首次运行下载 ~2 GB 模型；本地模型做分诊；证据账本（Investigation Ledger）；OCSF 1.9.0；签名证据包。
- 价值：AI SOC 的“证据/审计”设计值得借鉴（不是自由文本）。
- 风险：资源需求与边缘目标冲突；AGPL 对商用集成有约束；赛道拥挤。

### 2.7 `viksit/lmbpf`

- 元数据：5 stars，MIT，2026-12-05，Python。
- 思路：eBPF 探针 → cgroup 污点 → 接入 LLM logits，阻止敏感信息在生成过程中输出；声称 1.83 µs/token、20/20 拦截。
- 价值：**“内核控制面 + 模型解码层”**的耦合方式很新，属于“智能体运行时安全”而非传统 IDS。
- 风险：场景窄（自托管模型）、依赖具体推理栈、证据为作者自测。

### 2.8 `aquasecurity/tracee` / `falcosecurity/falco` / `cilium/tetragon`

- 三者均为 Apache-2.0、活跃（2026-12）、生产级 eBPF 运行时安全。
- 共同点：检测逻辑以规则/行为签名/策略为主，不是学习模型；事件量、误报治理、规则维护是主要成本。
- 用途：作为“边缘主机侧”的数据源与工程参照；不是创新点本身。

## 3. 核验中的方法论问题

- GitHub 搜索对缩写/通用词（Koda、Kestrel、Laya）噪声极大；需要结合组织名、论文作者、域名再搜。
- Bing 对中文/小众项目覆盖有限；后续应补 GitHub code search、Google Scholar 作者检索、厂商文档站内搜索。
- “未找到”只能写成“本次检索范围内未发现”，不能写成“不存在”。