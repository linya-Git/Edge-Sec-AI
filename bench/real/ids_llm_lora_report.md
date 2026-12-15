# CIC-IDS2018 研判层基线（LLM 腿，A4 对照）

> 自动生成于 2026-12-06T05:18:59-0700。证据级别：E3-（真实数据，单日单类，测试集抽样，LLM 零样本）。
> 零样本 LLM vs 监督 GBDT，同一时间切分的同一测试集（抽样）。不是生产效果。

> **勘误（2026-12-15）**：本报告由旧版脚本生成，上面两行的「零样本」口径写错——本次运行
> 合并了 LoRA adapter（见「模型」节的 `tuning` 字段与 `adapter` 目录）。实际证据等级为
> 「E3-（真实数据，单日单类，测试集抽样，LLM LoRA 微调）」。脚本已修正
> （`bench/real/cic_llm_eval.py` 的 `method_label()` / `evidence_level()`），但未用相同
> 环境重跑本快照；正文指标与结论不受影响。同名 JSON 的 `evidence_level` 已同步更正，
> 并另加 `erratum` 字段记录本次修正。

## 数据

- `bench/real/.cache/cic-ids2018/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv`

- 行数：331100；标签：{"Benign": 238037, "Infilteration": 93063}
- 测试集：66220 行（attack 10758 / benign 55462）
- 抽样评测：攻击 200 + 正常 200 = 400 条（seed=7）

## 模型

`Qwen2.5-Coder-0.5B-Instruct`，float32，LoRA 微调（CIC-IDS2018 temporal 训练侧，见 adapter 的 train_meta.json）。
方法：constrained binary scoring (single forward, ATTACK vs NORMAL token logits)；阈值 0.5。

## 测试集抽样指标

| recall | FPR | precision* | accuracy* |
| --- | --- | --- | --- |
| 0.4650 | 0.1200 | 0.7949 | 0.6725 |

混淆矩阵（抽样集）：TP=93 TN=176 FP=24 FN=107

注：precision/accuracy 依赖抽样时的类别比例，仅作参考；A4 决策看 **recall 与 FPR**（类条件率）。
预测为正类（ATTACK）比例：0.2925；P(attack) 中位（全抽样）0.4469。

## 与 GBDT 腿对照（同集同口径）

| 路线 | recall | FPR |
| --- | --- | --- |
| GBDT 默认工作点 | 0.4781 | 0.0342 |
| GBDT balanced 工作点 | 0.6449 | 0.2277 |
| **LoRA 微调（CIC-IDS2018 temporal 训练侧，见 adapter 的 train_meta.json）（阈值 0.5）** | **0.4650** | **0.1200** |

> 阈值 0.5 下的召回若伴随高 FPR，说明该工作点退化；A4 必须看**同 FPR 下**的
> recall（见下方的阈值扫描），不能拿单点 recall 直接比。

排序能力：LLM 的 P(attack) 对 attack/benign 的 ROC **AUC = 0.6896**（0.5=无区分度）。
在给定 FPR 上限下的最佳 recall（阈值扫描，同口径对照 GBDT 工作点）：

| FPR 上限 | 0.034 | 0.05 | 0.10 | 0.20 |
| --- | --- | --- | --- | --- |
| LLM recall | 0.3850 | 0.4050 | 0.4550 | 0.4850 |

## 耗时（x86 CPU，不代表板端）

- 模型加载 2.1s；400 条推理 721.5s
- 单条前向：P50 1403.3ms，P95 2224.2ms
- prompt token：P50 588，max 772

## 结论边界

- LLM 为 LoRA 微调，训练只用了 CIC temporal 训练侧的平衡抽样子集（规模见 adapter train_meta.json），不是全量训练；属有限算力微调，未验证更大预算
- 特征名用 f1..fN，数值与顺序不变；零样本对照腿须用 --short-names 同格式重跑，否则两条 LLM 腿的 prompt 不同
- 单个日文件、单一攻击类（Infilteration），不能外推全数据集
- 测试集抽样评测，样本量有限，指标有抽样方差；recall/FPR 为类条件率
- LLM prompt 里数值特征未归一化、未做特征工程；0.5B 代码模型零样本数值推理能力有限，属预期
- x86 CPU float32 前向，延迟不代表 RK3588 NPU；本评测不评板端性能
- 只评研判层（数值 flow 特征 → attack/benign），不喂检测层
