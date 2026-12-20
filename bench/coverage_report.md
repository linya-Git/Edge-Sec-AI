# 覆盖评测台：按域汇总的评测证据与门禁

> 自动生成于 2026-12-20T13:36:08-07:00。域覆盖状态与五件套判定见 docs/能力覆盖矩阵.md；本报告只汇总评测证据与门禁结果。

| 域 | 数据集 | 规则/门禁 | 主要指标 | 证据 | 边界 |
| --- | --- | --- | --- | --- | --- |
| Web/日志（请求文本） | CSIC 2010 | 21 条 · `a0481a4f5580968b` | rule_signal_hit_rate=36.2%; rule_benign_fpr=16.7%; rule_recall_dedup=30.7%; gbdt_recall=73.7%; gbdt_fpr=4.5%; gbdt_auc=92.6%; gbdt_val_selected_recall=69.0%; gbdt_val_selected_fpr=1.5% | E3-（真实数据，单应用单年代） | 单应用单年代；规则误报来自凭证暴露噪音类；不可外推生产 |
| 主机/端点（日志 + eBPF） | Security-Gym 7 天流（留一小时交叉验证 7 折） | — | n_events=248697; rule_recall=4.8%; rule_fpr=2.4%; gbdt_hybrid_recall=84.5%; gbdt_hybrid_fpr=1.0% | E3- | 标签非人工复核；跨小时校准不迁移 |
| 网络（flow 数值特征） | CSE-CIC-IDS2018（首日文件） | — | recall=47.8%; fpr=3.4%; accuracy=88.7% | E3- | 数值 flow 形态，不是文本检测层；覆盖的攻击类有限 |
| 代码/供应链（SAST 粗筛） | 真实 CVE 修复对（弱标签）+ 规则固定集 | 19 条 · `1532c30295900fbd` | gate_ok=True; gate_cases=27; gate_passed=27; cve_report_present=True | E2/E3-（弱标签） | 真实 CVE 集为候选级弱标签，未逐条人工复核；模型降噪未验证 |

## 规则门禁

- 检测规则门禁：36/36 通过，21 条规则，指纹 `a0481a4f5580968b`
- Semgrep 规则门禁：27/27 通过，19 条规则，指纹 `1532c30295900fbd`

## 读表提示

- 指标直接取各评测报告 JSON，不在这里二次计算；详细口径与复现命令看对应报告。
- 所有真实数据结论均为 E3-（弱标签/单集），不能外推到生产；固定集门禁只防回退（E2）。
