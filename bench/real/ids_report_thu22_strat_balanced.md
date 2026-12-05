# CIC-IDS2018 研判层基线（GBDT 腿）

> 自动生成于 2026-12-05T14:06:17-0700。证据级别：E3-（真实数据，单日单类）。
> 只评"数值 flow 特征 → attack/benign"的研判层，不喂检测层；不是生产效果。

## 数据

- `bench/real/.cache/cic-ids2018/Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv`

- 行数：1048575；跳过重复表头 0 行
- 非有限/缺失单元：11220（保留为 NaN，HistGB 原生处理）
- 标签：{"Benign": 1048213, "Brute Force -Web": 249, "Brute Force -XSS": 79, "SQL Injection": 34}

## 切分

| | 行数 | attack | 时间范围 |
| --- | --- | --- | --- |
| 训练 | 838859 | 289 | 1970-01-10T03:04:26 .. 2018-02-22T12:59:59 |
| 测试 | 209716 | 73 | 1970-01-12T09:18:52 .. 2018-02-22T12:59:58 |

协议：stratified 0.80/0.20 (seed=42)

## 模型

`HistGradientBoostingClassifier`，max_iter=200，lr=0.1，
class_weight=balanced，阈值=0.5

## 测试集指标

| accuracy | precision | recall | F1 | FPR |
| --- | --- | --- | --- | --- |
| 1.0000 | 0.9589 | 0.9589 | 0.9589 | 0.0000 |

混淆矩阵：TP=70 TN=209640 FP=3 FN=3

## 耗时（x86 开发机，不代表板端）

- 加载 21.4s；训练 7.7s；
  全测试集预测 0.64s
- 单条推理：P50 1.389ms，P95 1.536ms（n=2000）

## 结论边界

- stratified 分层随机切分：让稀有类进入测试集、recall 可算，但同一 campaign 的近重复流可能同时进训练/测试 → 指标偏乐观、不代表时序真实场景；严格时序结论请用 temporal
- 单个日文件，攻击类：Brute Force -Web, Brute Force -XSS, SQL Injection；不能外推全数据集
- HistGB 与 v0.6 spike 的 GradientBoostingClassifier 不是同一实现；本评测只问数值 flow 特征上的 GBDT 能力上限，不是生产 GBDT 的复现
- 标签质量沿用数据集原始标注，未人工复核
- 时间切分防泄漏，但同一天内训练/测试分布仍可能高度相关
- 只评研判层；引擎检测层输入是文本告警，形态不同，不可比
