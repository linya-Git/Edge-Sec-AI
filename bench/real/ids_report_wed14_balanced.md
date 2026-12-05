# CIC-IDS2018 研判层基线（GBDT 腿）

> 自动生成于 2026-12-05T13:34:28-0700。证据级别：E3-（真实数据，单日单类）。
> 只评"数值 flow 特征 → attack/benign"的研判层，不喂检测层；不是生产效果。

## 数据

- `bench/real/.cache/cic-ids2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`

- 行数：1048575；跳过重复表头 0 行
- 非有限/缺失单元：7648（保留为 NaN，HistGB 原生处理）
- 标签：{"Benign": 667626, "FTP-BruteForce": 193360, "SSH-Bruteforce": 187589}

## 切分

| | 行数 | attack | 时间范围 |
| --- | --- | --- | --- |
| 训练 | 838860 | 302679 | 1970-01-05T03:01:17 .. 2018-02-14T11:31:13 |
| 测试 | 209715 | 78270 | 2018-02-14T11:31:13 .. 2018-02-14T12:59:59 |

协议：temporal 0.80/0.20

## 模型

`HistGradientBoostingClassifier`，max_iter=200，lr=0.1，
class_weight=balanced，阈值=0.5

## 测试集指标

| accuracy | precision | recall | F1 | FPR |
| --- | --- | --- | --- | --- |
| 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

混淆矩阵：TP=78270 TN=131445 FP=0 FN=0

## 耗时（x86 开发机，不代表板端）

- 加载 21.8s；训练 10.2s；
  全测试集预测 0.51s
- 单条推理：P50 3.495ms，P95 3.625ms（n=2000）

## 结论边界

- 单个日文件，攻击类：FTP-BruteForce, SSH-Bruteforce；不能外推全数据集
- HistGB 与 v0.6 spike 的 GradientBoostingClassifier 不是同一实现；本评测只问数值 flow 特征上的 GBDT 能力上限，不是生产 GBDT 的复现
- 标签质量沿用数据集原始标注，未人工复核
- 时间切分防泄漏，但同一天内训练/测试分布仍可能高度相关
- 只评研判层；引擎检测层输入是文本告警，形态不同，不可比
