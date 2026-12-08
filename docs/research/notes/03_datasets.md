# 数据集矩阵与许可证风险

**核验时间**：2026-12-08
**来源**：官方项目页 + GitHub 仓库元数据 + Hugging Face 数据卡 + DataCite/Zenodo 元数据。
**注意**：许可证结论只基于公开页面文本；正式使用前需法务复核。

## 1. 矩阵

| 数据集 | 官方入口 | 模态/规模 | 攻击类别 | 许可状态 | 真实攻击 | 边缘适配 | 主要风险 |
|---|---|---|---|---|---|---|---|
| CICIDS2017 | https://www.unb.ca/cic/datasets/ids-2017.html | PCAP + CICFlowMeter CSV；12 台受害机 | Brute Force FTP/SSH、DoS、Heartbleed、Web、Infiltration、Botnet、DDoS | 页面：“publicly available for researchers”，需引用；**未见 SPDX** | 是（实验网） | 中 | 时间漂移、近重复、标签噪声；商用不清 |
| CICIDS2018 | https://www.unb.ca/cic/datasets/ids-2018.html | 页面已核验；细节待抓 | 多类 | 同上（待核） | 是（实验网） | 中 | 原项目已量化 99.996% 重复 |
| CICIoT2023 | https://www.unb.ca/cic/datasets/iotdataset-2023.html | 105 台 IoT 设备、33 攻击、7 类 | DDoS/DoS/Recon/Web/Brute Force/Spoofing/Mirai | 页面未给明确许可 | 是（实验床） | 高 | 实验床偏差；设备异构 |
| UNSW-NB15 | https://research.unsw.edu.au/projects/unsw-nb15-dataset | 100 GB 原始包；175,341 训练 / 82,332 测试；49 特征 | Fuzzers、Analysis、Backdoors、DoS、Exploits、Generic、Recon、Shellcode、Worms | **页面未找到明确许可** | 合成攻击（IXIA PerfectStorm） | 中 | 合成流量；零日代表性有限 |
| TON_IoT | https://research.unsw.edu.au/projects/toniot-datasets | 网络流量 + Windows 审计 + Linux 审计 + 遥测（四模态） | DoS、DDoS、ransomware 等 | 页面未找到明确许可 | 是（实验床） | **高**（含主机审计） | 类别不平衡；字段对齐成本 |
| Bot-IoT | https://research.unsw.edu.au/projects/bot-iot-dataset | 69.3 GB PCAP、>72M 记录；流 CSV 16.7 GB；5% 子集 1.07 GB/~3M | DDoS、DoS、扫描、Keylogging、数据外泄 | 页面未找到明确许可 | 是（实验床） | 中 | 高度脚本化；重复流量 |
| DARPA TC (Engagement 5) | https://github.com/darpa-i2o/Transparent-Computing | 6 个 TA1 系统（cadets/clearscope/fivedirections/marple/theia/trace）+ TA3 标注 | APT 场景 | **license=none**；最后 push 2020-04 | 是（红队注入） | 低–中 | 许可证缺失；数据老旧；图规模大 |
| OpTC | https://github.com/FiveDirections/OpTC-data | 主机溯源数据 | APT/渗透 | **license=none**；最后 push 2020-06 | 是 | 低–中 | 同上；维护停滞 |
| Security-Gym v4 | https://huggingface.co/datasets/j-klawson/security-gym-v4 | 日志 + eBPF 事件；7d 4.89M/25,980 攻击；30d 21.5M/609,520；90d 63.2M/549,787；365d Zenodo | 混合攻击；SSH 暴力；eBPF 消融流 | **Apache-2.0**（HF 数据卡 + DataCite） | 录制/混合，非实时对手 | **高** | 2026 新集；独立复现少；对手不改变战术 |
| IoT-23 | （SpikeIDS 使用；官方入口待核） | IoT 流量，5 类 | IoT 恶意软件家族 | 待核 | 是（真实恶意软件捕获） | 高 | 与 CIC/UNSW 分布差异大 |

## 2. 关键结论

1. **“可商用 + 真实攻击 + 主机审计”三者几乎不可兼得。**
   - CIC/UNSW：研究可用，但许可模糊、商用风险。
   - DARPA TC/OpTC：真实 APT，但无许可证，不能随产品分发。
   - Security-Gym：Apache-2.0 清晰，但攻击是录制/混合，对手不响应防御。
2. **TON_IoT 是少有的多模态候选**：同时含网络流量与 Linux/Windows 审计，适合验证“跨模态缺失鲁棒”。需先解决字段对齐与许可。
3. **泄漏是结构性的，不是个别数据集的问题**：原项目在 CIC-IDS2018 上量化到 99.996% 逐字节重复；任何“高分”结论必须先做去重与时间切分。
4. **边缘适配要区分“流量特征”与“事件流”**：CIC 的流特征适合轻量模型；Security-Gym 的 eBPF 事件更接近主机侧边缘，但 90 天流 63M 事件，需要流式/采样设计。

## 3. 第二阶段必做

- 抓取 CICIDS2017/2018、CICIoT2023、UNSW-NB15、TON_IoT、Bot-IoT 的正式使用条款/许可页；记录原文与日期。
- 对 TON_IoT 做字段清单与模态对齐试验（网络流 ↔ Linux audit 时间戳/实体）。
- 对 Security-Gym 7 天流做一次完整加载与统计复核（事件数、攻击数、字段分布）。
- 检查 DARPA TC/OpTC 的论文使用惯例；若产品化，准备替代数据或仅用于内部验证。
- 建立“数据卡”：来源、许可、采集环境、标签生成方式、已知泄漏、适用指标。