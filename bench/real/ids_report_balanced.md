# CIC-IDS2018 研判层基线（GBDT 腿）

> 自动生成于 2026-12-05T11:01:39-0700。证据级别：E3-（真实数据，单日单类）。
> 只评"数值 flow 特征 → attack/benign"的研判层，不喂检测层；不是生产效果。

## 数据

- `bench/real/.cache/cic-ids2018/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv`

- 行数：331100；跳过重复表头 25 行
- 非有限/缺失单元：5838（保留为 NaN，HistGB 原生处理）
- 标签：{"Benign": 238037, "Infilteration": 93063}

## 切分

| | 行数 | attack | 时间范围 |
| --- | --- | --- | --- |
| 训练 | 264880 | 82305 | 2018-03-01T01:00:00 .. 2018-03-01T10:43:52 |
| 测试 | 66220 | 10758 | 2018-03-01T10:43:52 .. 2018-03-01T12:59:59 |

协议：temporal 0.80/0.20

## 模型

`HistGradientBoostingClassifier`，max_iter=200，lr=0.1，
class_weight=balanced，阈值=0.5

## 测试集指标

| accuracy | precision | recall | F1 | FPR |
| --- | --- | --- | --- | --- |
| 0.7516 | 0.3546 | 0.6449 | 0.4576 | 0.2277 |

混淆矩阵：TP=6938 TN=42834 FP=12628 FN=3820

## 耗时（x86 开发机，不代表板端）

- 加载 6.8s；训练 2.3s；
  全测试集预测 0.07s
- 单条推理：P50 1.384ms，P95 1.793ms（n=2000）

## 结论边界

- 单个日文件、单一攻击类（Infilteration），不能外推全数据集
- HistGB 与 v0.6 spike 的 GradientBoostingClassifier 不是同一实现；本评测只问数值 flow 特征上的 GBDT 能力上限，不是生产 GBDT 的复现
- 标签质量沿用数据集原始标注，未人工复核
- 时间切分防泄漏，但同一天内训练/测试分布仍可能高度相关
- 只评研判层；引擎检测层输入是文本告警，形态不同，不可比
